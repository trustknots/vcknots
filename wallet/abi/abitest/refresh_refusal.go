package abitest

import (
	"context"
	"crypto/ecdsa"
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
)

// RefusalCase names how the grant write after a classified invalid_grant ends.
type RefusalCase string

// The cases of TestOpRefreshRefusal.
const (
	RefusalWritten   RefusalCase = "written"
	RefusalRefused   RefusalCase = "grant write refused"
	RefusalLost      RefusalCase = "grant write reply lost"
	RefusalDeadline  RefusalCase = "deadline passes after classification"
	RefusalCancelled RefusalCase = "caller cancels after classification"
)

// TestOpRefreshRefusal drives oid4vci.begin_refresh through bind against the
// refresh host, whose token endpoint answers invalid_grant. Each case
// returns the partial Flow and the refusal after exactly one failed-end write
// and one grant write for the captured Dataset and version, with no pass over
// the cleanup queues; a failed grant write adds its own error and leaves the
// grant. The grant keys keep signing until wallet.reconcile_key_cleanup.
// RefusalDeadline lets the request's deadline_ms pass inside the failed-end
// write, which a guest honours without a Go context; RefusalCancelled needs a
// binding that carries the caller's context. Each binding runs the cases its
// transport and test time allow.
func TestOpRefreshRefusal(t *testing.T, bind OpBindingFunc, cases ...RefusalCase) {
	t.Helper()
	for _, name := range cases {
		t.Run(string(name), func(t *testing.T) { testOpRefreshRefusal(t, bind, name) })
	}
}

func testOpRefreshRefusal(t *testing.T, bind OpBindingFunc, name RefusalCase) {
	h := &scenario.RefreshHost{Host: scenario.NewHost(t), Signers: map[string]*ecdsa.PrivateKey{}, RefreshToken: "original", Identifiers: []string{"a", "b"}}
	type grantDelete struct {
		dataset  credential.DatasetID
		expect   uint64
		deadline bool
	}
	var (
		refusing         bool
		deadline         time.Time
		classifiedInTime bool
		cancelCaller     context.CancelFunc
		tokens, ends     int
		deletes          []grantDelete
		passes           int
	)
	host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
		if !refusing {
			return h.Call(ctx, method, data)
		}
		switch method {
		case "repository.list_pending_key_deletions", "repository.list_key_releases":
			passes++
		case "http.round_trip":
			r, err := scenario.Decode[abi.Request](data)
			if err != nil {
				return nil, err
			}
			in, err := scenario.Decode[struct {
				Method string              `json:"method"`
				URL    string              `json:"url"`
				Header map[string][]string `json:"header"`
				Body   []byte              `json:"body"`
			}](r.Input)
			if err != nil {
				return nil, err
			}
			if !strings.HasSuffix(in.URL, "/token") {
				break
			}
			tokens++
			classifiedInTime = deadline.IsZero() || time.Now().Before(deadline)
			return scenario.Respond(struct {
				Status int                 `json:"status_code"`
				Header map[string][]string `json:"header"`
				Body   []byte              `json:"body"`
			}{400, map[string][]string{"Content-Type": {"application/json"}}, []byte(`{"error":"invalid_grant"}`)}, nil)
		case "repository.put_issuance_end":
			ends++
			switch name {
			case RefusalCancelled:
				cancelCaller()
			case RefusalDeadline:
				time.Sleep(time.Until(deadline) + 10*time.Millisecond)
			}
		case "repository.delete_grant":
			var request abi.RepositoryRequest
			if err := abi.Unmarshal(data, &request); err != nil {
				return nil, err
			}
			target, err := scenario.Decode[struct {
				Dataset credential.DatasetID `json:"dataset"`
				Expect  uint64               `json:"expect"`
			}](request.Input)
			if err != nil {
				return nil, err
			}
			deletes = append(deletes, grantDelete{target.Dataset, target.Expect, request.DeadlineMS != 0})
			if name == RefusalRefused {
				return scenario.Respond(nil, fmt.Errorf("%w: grant write refused", wallet.ErrUnavailable))
			}
			out, err := h.Call(ctx, method, data)
			if name == RefusalLost && err == nil {
				return scenario.Respond(nil, fmt.Errorf("%w: storage reply did not arrive", wallet.ErrUnavailable))
			}
			return out, err
		}
		return h.Call(ctx, method, data)
	}
	c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{"host": host})}
	empty := struct{}{}
	ports := map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host", "wallet_attester": "host", "key_attester": "host", "log": "host"}
	walletRef := c.Handle(c.Must(0, "open", map[string]any{"repository_version": abi.RepositoryWireVersion, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host"}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
	t.Cleanup(func() {
		if _, err := c.Invoke(context.Background(), walletRef, "release", empty); err != nil {
			t.Error(err)
		}
	})
	initial := c.Handle(c.Must(walletRef, "oid4vci.receive_offer", map[string]any{"offer_url": `openid-credential-offer://?credential_offer={"credential_issuer":"https://issuer.example","credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"code"}}}`}))
	c.Must(initial, "flow.request_token", map[string]any{"tx_code": ""})
	c.Must(initial, "flow.request_credentials", empty)
	c.Must(initial, "release", empty)
	stored := func() []credential.DatasetID {
		t.Helper()
		var records []struct {
			ID      credential.ID               `json:"id"`
			Record  credential.Record           `json:"record"`
			Parsed  credential.ParsedCredential `json:"parsed"`
			Display []credential.Display        `json:"display"`
		}
		if err := abi.Unmarshal(c.Must(walletRef, "credentials.list", empty)[0], &records); err != nil {
			t.Fatal(err)
		}
		datasets := make([]credential.DatasetID, len(records))
		for n, r := range records {
			datasets[n] = r.Record.Dataset
		}
		slices.Sort(datasets)
		return datasets
	}
	lookup := func(dataset credential.DatasetID) (wallet.Grant, bool) {
		t.Helper()
		out := c.Must(walletRef, "issuances.lookup_refresh_grant", map[string]any{"dataset": dataset})
		var grant wallet.Grant
		var live bool
		if err := abi.Unmarshal(out[0], &grant); err != nil {
			t.Fatal(err)
		}
		if err := abi.Unmarshal(out[1], &live); err != nil {
			t.Fatal(err)
		}
		return grant, live
	}
	members := stored()
	original, live := lookup(members[0])
	if !live || !slices.Equal(original.Datasets, members) || original.KeyID == "" {
		t.Fatalf("issued shared grant = %+v, %t", original, live)
	}
	grantKeys := []key.Ref{h.Keys[original.KeyID]}
	if original.ClientInstanceKeyID != "" {
		grantKeys = append(grantKeys, h.Keys[original.ClientInstanceKeyID])
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cancelCaller = cancel
	request := abi.Request{}
	if name == RefusalDeadline {
		deadline = time.Now().Add(5 * time.Second)
		request.DeadlineMS = deadline.UnixMilli()
	}
	refusing = true
	var err error
	request.Input, err = abi.Marshal(map[string]any{"dataset": members[0]})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := abi.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := c.Call(ctx, walletRef, "oid4vci.begin_refresh", raw)
	refusing = false
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Output []jsontext.Value `json:"output"`
		Error  *abi.Error       `json:"error"`
	}
	if err := abi.Unmarshal(reply, &response); err != nil {
		t.Fatal(err)
	}
	if !classifiedInTime {
		t.Fatal("the token request arrived after the deadline; the case did not reach classification in time")
	}
	writeFailed := name == RefusalRefused || name == RefusalLost
	if response.Error == nil || !hasCode(response.Error, "oid4vci_refused") || hasCode(response.Error, "unavailable") != writeFailed {
		t.Fatalf("refresh error = %v; a failed grant write, and only that, joins unavailable", response.Error)
	}
	if len(response.Output) != 1 {
		t.Fatalf("refusal lost the partial Flow: %s", response.Output)
	}
	c.Must(c.Handle(response.Output), "release", empty)
	if tokens != 1 || ends != 1 {
		t.Fatalf("refresh made %d token requests and %d failed-end writes, want 1 and 1", tokens, ends)
	}
	if len(deletes) != 1 || deletes[0] != (grantDelete{members[0], original.Version, false}) {
		t.Fatalf("grant writes = %+v, want one for %s at %d with no deadline", deletes, members[0], original.Version)
	}
	if passes != 0 {
		t.Fatalf("refresh passed over the cleanup queues %d times", passes)
	}
	if got := stored(); !slices.Equal(got, members) {
		t.Fatalf("refusal changed credentials %v -> %v", members, got)
	}
	for _, member := range members {
		grant, live := lookup(member)
		if name == RefusalRefused && (!live || grant.Version != original.Version) || name != RefusalRefused && live {
			t.Fatalf("Dataset %s grant after %s = %+v, %t", member, name, grant, live)
		}
	}
	requireSigning(t, h.Call, true, grantKeys...)
	c.Must(walletRef, "wallet.reconcile_key_cleanup", empty)
	requireSigning(t, h.Call, name == RefusalRefused, grantKeys...)
}
