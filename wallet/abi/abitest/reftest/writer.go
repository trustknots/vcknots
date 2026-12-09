//go:build vcknots_admission_candidate && !wasip1

package reftest

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

type writerStore interface {
	storage.AdmissionRepository
	Close() error
	SealNextWriter(context.Context) error
}

// WriterStores supplies native protected stores to the binding contract.
type WriterStores[R writerStore] struct {
	Create   func(context.Context, string, func() time.Time) (R, error)
	Seal     func(string, string) error
	Activate func(context.Context, string, string, uint64) error
	Open     func(context.Context, string, string, uint64, func() time.Time) (R, error)
}

func TestProtectedWriterCallbacks[R writerStore](t *testing.T, bind func(*testing.T, map[string]abi.HostFunc) abi.OpCallFunc, stores WriterStores[R]) {
	for _, mutation := range []struct {
		op, callback string
	}{
		{"credentials.delete", "repository.retire_credential"},
		{"issuances.allocate_admission", "repository.allocate_admission"},
	} {
		t.Run(mutation.callback, func(t *testing.T) {
			ctx := t.Context()
			start := time.Now().UTC()
			clock := func() time.Time { return start }
			dir := t.TempDir()
			source, target := filepath.Join(dir, "source.db"), filepath.Join(dir, "target.db")
			base, err := stores.Create(ctx, source, clock)
			if err != nil {
				t.Fatal(err)
			}
			ns, err := base.AdmissionNamespace(ctx)
			if err != nil {
				t.Fatal(err)
			}
			record := repotest.Record(t, "writer-target")
			if _, err := base.Add(ctx, []credential.Record{record}, storage.GrantWrite{}, ""); err != nil {
				t.Fatal(err)
			}
			if err := base.Close(); err != nil {
				t.Fatal(err)
			}
			if err := stores.Seal(source, target); err != nil {
				t.Fatal(err)
			}
			openStore := func(generation uint64) R {
				t.Helper()
				if err := stores.Activate(ctx, target, ns, generation); err != nil {
					t.Fatal(err)
				}
				repo, err := stores.Open(ctx, target, ns, generation, clock)
				if err != nil {
					t.Fatal(err)
				}
				return repo
			}
			old := openStore(1)
			before, err := old.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			oldHost, err := abi.ReferenceHost(old, abi.CandidateRevision)
			if err != nil {
				t.Fatal(err)
			}
			var newHost abi.HostFunc
			entered, resume := make(chan struct{}), make(chan struct{})
			h := scenario.NewHost(t)
			c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{
				"old-writer": func(ctx context.Context, method string, input []byte) ([]byte, error) {
					if !strings.HasPrefix(method, "repository.") {
						return h.Serve(ctx, method, input)
					}
					if method == mutation.callback {
						close(entered)
						<-resume
					}
					return oldHost(ctx, method, input)
				},
				"new-writer": func(ctx context.Context, method string, input []byte) ([]byte, error) {
					if !strings.HasPrefix(method, "repository.") {
						return h.Serve(ctx, method, input)
					}
					return newHost(ctx, method, input)
				},
			})}
			openWallet := func(port string) uint64 {
				t.Helper()
				ports := map[string]string{"repository": port, "keys": port, "http": port, "roots": port}
				return c.Handle(c.Must(0, "open", map[string]any{"repository_version": abi.CandidateRevision, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": port}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
			}
			var input any = map[string]any{"id": credential.IDFromRaw(record.Raw)}
			if mutation.op == "issuances.allocate_admission" {
				input = map[string]any{"request": map[string]any{"namespace": ns, "retry_id": repotest.RetryID(1), "not_after": start.Add(time.Hour), "kind": "initial", "dataset": ""}}
			}
			oldRef := openWallet("old-writer")
			done := make(chan error, 1)
			go func() {
				_, err := c.Invoke(ctx, oldRef, mutation.op, input)
				done <- err
			}()
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("operation returned without entering callback: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			sealed := old.SealNextWriter(ctx)
			close(resume)
			if err := <-done; err == nil {
				t.Fatal("stale operation succeeded")
			} else {
				var refusal *abi.Error
				if !errors.As(err, &refusal) || !slices.Contains(refusal.Codes, "stale_writer") {
					t.Fatalf("stale writer error lost in guest: %v", err)
				}
			}
			if sealed != nil {
				t.Fatal(sealed)
			}
			if after, err := old.List(ctx); err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("refusal changed the stored records: %v, %v", after, err)
			}
			c.Must(oldRef, "release", struct{}{})
			if err := old.Close(); err != nil {
				t.Fatal(err)
			}
			current := openStore(2)
			defer func() {
				if err := current.Close(); err != nil {
					t.Error(err)
				}
			}()
			newHost, err = abi.ReferenceHost(current, abi.CandidateRevision)
			if err != nil {
				t.Fatal(err)
			}
			newRef := openWallet("new-writer")
			out := c.Must(newRef, mutation.op, input)
			if mutation.op == "credentials.delete" {
				if after, err := current.List(ctx); err != nil || len(after) != 0 {
					t.Fatalf("current delete left %v, %v", after, err)
				}
			} else {
				var result struct {
					Admission struct {
						Generation uint64 `json:"generation"`
					} `json:"admission"`
				}
				if err := json.Unmarshal(out[0], &result); err != nil || result.Admission.Generation != 2 {
					t.Fatalf("a stale allocation wrote a creation memo: %s, %v", out[0], err)
				}
			}
			c.Must(newRef, "release", struct{}{})
		})
	}
}

func TestProtectedReferenceEntry[R writerStore](t *testing.T, bind func(*testing.T, map[string]abi.HostFunc) abi.OpCallFunc, entry ReferenceCallFunc, stores WriterStores[R]) {
	ctx := t.Context()
	dir := t.TempDir()
	source, target := filepath.Join(dir, "admission-candidate.db"), filepath.Join(dir, "indexed.db")
	base, err := stores.Create(ctx, source, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := base.AdmissionNamespace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	member := repotest.Record(t, "selected")
	member.Dataset = "selected"
	if _, err := base.Add(ctx, []credential.Record{member}, storage.GrantWrite{ID: "selected-grant", Value: []byte("data")}, ""); err != nil {
		t.Fatal(err)
	}
	unrelated := repotest.Record(t, "unrelated")
	unrelated.Dataset = "unrelated"
	if _, err := base.Add(ctx, []credential.Record{unrelated}, storage.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stores.Seal(source, target); err != nil {
		t.Fatal(err)
	}
	const openProtected = "reference.open_protected"
	r := referenceClient{t, entry}
	store := map[string]any{"kind": "bolt", "path": target}
	clock := map[string]any{"kind": "host"}
	cfg := referenceConfig(abi.CandidateRevision, store, clock)
	if _, err := r.call(0, openProtected, cfg); err == nil {
		t.Fatal("missing trusted identity was accepted")
	}
	cfg["namespace"], cfg["writer_generation"] = ns, 1
	refuseStale := func() {
		t.Helper()
		_, err := r.call(0, openProtected, cfg)
		var refusal *abi.Error
		if !errors.As(err, &refusal) || !slices.Contains(refusal.Codes, "stale_writer") {
			t.Fatalf("expected encoded stale_writer, got %v", err)
		}
	}
	refuseStale()
	if err := stores.Activate(ctx, target, ns, 1); err != nil {
		t.Fatal(err)
	}
	cfg["namespace"] = "00000000000000000000000000000000"
	refuseStale()
	cfg["namespace"], cfg["writer_generation"] = ns, 2
	refuseStale()
	cfg["writer_generation"] = 1
	store["path"] = source
	if _, err := r.call(0, openProtected, cfg); err == nil {
		t.Fatal("protected reference accepted the admission candidate")
	}
	store["path"] = target
	for _, version := range []string{abi.RepositoryWireVersion, abi.CandidateRevision} {
		if _, err := r.call(0, "reference.open", referenceConfig(version, store, clock)); err == nil {
			t.Fatalf("existing version %s opener accepted the protected layout", version)
		}
	}
	ref := r.openWith(openProtected, cfg)
	host := r.port(ref, map[string]int{})
	if _, err := abi.NewRepository(host).List(ctx); err == nil {
		t.Fatal("an ordinary peer queried the candidate reference")
	}
	proxy, err := abi.NewCandidateRepository(host)
	if err != nil {
		t.Fatal(err)
	}
	reader, ok := proxy.(interface {
		LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
	})
	if !ok {
		t.Fatalf("candidate repository %T does not support indexed grant member lookup", proxy)
	}
	grant, rows, ok, err := reader.LookupGrantMembers(ctx, "selected")
	if err != nil || !ok || grant.ID != "selected-grant" || len(rows) != 1 || rows[0].Dataset != "selected" {
		t.Fatalf("protected indexed lookup: %v, %v, %t, %v", grant, rows, ok, err)
	}
	if inventory, err := proxy.List(ctx); err != nil || len(inventory) != 2 {
		t.Fatalf("inventory: %v, %v", inventory, err)
	}
	h := scenario.NewHost(t)
	c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{"protected": func(ctx context.Context, method string, data []byte) ([]byte, error) {
		if strings.HasPrefix(method, "repository.") {
			return host(ctx, method, data)
		}
		return h.Serve(ctx, method, data)
	}})}
	ports := map[string]string{"repository": "protected", "keys": "protected", "http": "protected", "roots": "protected"}
	wallet := c.Handle(c.Must(0, "open", map[string]any{"repository_version": abi.CandidateRevision, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "protected"}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
	creation := map[string]any{"namespace": ns, "retry_id": repotest.RetryID(1), "not_after": time.Now().UTC().Add(time.Hour), "kind": "initial", "dataset": ""}
	c.Must(wallet, "issuances.allocate_admission", map[string]any{"request": creation})
	c.Must(wallet, "release", struct{}{})
}
