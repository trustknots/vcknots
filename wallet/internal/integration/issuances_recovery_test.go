package integration_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

func TestStaleCheckpointFailKeepsLiveKeys(t *testing.T) {
	for _, byUser := range []bool{false, true} {
		t.Run(map[bool]string{false: "Fail", true: "FailByUser"}[byUser], func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			repo := &batchRepository{Repository: o.Repository}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, batch := issuanceBatch(t, w, 2)
			recovered, err := issuance.Restore(is.Record())
			if err != nil {
				t.Fatal(err)
			}
			if events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); err != nil || len(events.Events) != 2 {
				t.Fatalf("Receive=%v,%v", events, err)
			}
			reason := errors.New("recovered after crash")
			var event issuance.Failed
			if byUser {
				event, err = w.Issuances().FailByUser(t.Context(), recovered, reason)
			} else {
				event, err = w.Issuances().Fail(t.Context(), recovered, reason)
			}
			if !errors.Is(err, issuance.ErrTransition) || recovered.State() != issuance.StateStarted || event.ID != "" {
				t.Fatalf("recovered Fail=%+v,%v,%v", event, err, recovered.State())
			}
			records, err := repo.Repository.List(t.Context())
			if err != nil || len(records) != 2 {
				t.Fatalf("stored=%v,%v", records, err)
			}
			assertKeys(t, o.Keys, refs, 2)
			if repo.lists != 0 || repo.deletes != 0 {
				t.Fatalf("stale recovery performed List/Delete=%d/%d", repo.lists, repo.deletes)
			}
		})
	}
}

type contextFormat struct{ *scenario.SignedFormat }

func (f contextFormat) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	if err := ctx.Err(); err != nil {
		return credential.ParsedCredential{}, err
	}
	return f.SignedFormat.Parse(ctx, raw)
}

func TestTransientVerificationKeepsIssuance(t *testing.T) {
	for _, kind := range []string{"unavailable resolver", "cancelled parse"} {
		t.Run(kind, func(t *testing.T) {
			o, f, r := scenario.Options(t)
			repo := &batchRepository{Repository: o.Repository}
			o.Repository = repo
			ctx := t.Context()
			cause := wallet.ErrUnavailable
			if kind == "unavailable resolver" {
				r.ResolveFunc = func(credential.ResolveRequest) (credential.ResolvedKeys, error) {
					return credential.ResolvedKeys{}, cause
				}
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				cause = context.Canceled
				o.Formats = []wallet.Format{contextFormat{f}}
			}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, batch := issuanceBatch(t, w, 2)
			if events, err := w.Issuances().ReceiveIssuedBatch(ctx, is, batch); !errors.Is(err, cause) || len(events.Events) != 0 || is.State() != issuance.StateStarted {
				t.Fatalf("transient Receive=%v,%v,%v", events, err, is.State())
			}
			assertKeys(t, o.Keys, refs, 2)
			if repo.adds != 0 || repo.lists != 0 {
				t.Fatalf("transient Add/List=%d/%d", repo.adds, repo.lists)
			}
			r.ResolveFunc = nil
			if events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); err != nil || len(events.Events) != 2 || is.State() != issuance.StateCompleted {
				t.Fatalf("retry=%v,%v,%v", events, err, is.State())
			}
			assertKeys(t, o.Keys, refs, 2)
		})
	}
}

func TestReceiveReconcileIdentity(t *testing.T) {
	for _, field := range []string{"Dataset", "BoundKey", "PolicyDigest"} {
		t.Run(field, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			repo := &batchRepository{Repository: o.Repository}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, batch := issuanceBatch(t, w, 2)
			batch.Credentials = batch.Credentials[:1]
			event, err := receiveFor(t, o, is, batch.Credentials[0], batch.Format, credential.Expectation{Dataset: is.Dataset(batch.CredentialIdentifier), Types: is.Types(), BoundKeys: refs, Issuance: credential.IssuanceSnapshot{CredentialIssuer: is.CredentialIssuer()}})
			if err != nil {
				t.Fatal(err)
			}
			foreign, err := repo.Repository.Get(t.Context(), event.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.Repository.Delete(t.Context(), event.ID, foreign.AddedVersion); err != nil {
				t.Fatal(err)
			}
			live := 0
			switch field {
			case "Dataset":
				foreign.Dataset = "foreign"
			case "BoundKey":
				foreign.BoundKey = refs[1].ID
				live = 1
			case "PolicyDigest":
				other := o.CredentialPolicy.Clone()
				other.ClockSkew += time.Second
				foreign.PolicyDigest, err = other.Digest()
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := repo.Repository.Add(t.Context(), []credential.Record{foreign}, wallet.GrantWrite{}, ""); err != nil {
				t.Fatal(err)
			}
			events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
			if !errors.Is(err, wallet.ErrConflict) || len(events.Events) != 0 || is.State() != issuance.StateFailed {
				t.Fatalf("identity %s=%v,%v,%v", field, events, err, is.State())
			}
			kept, err := repo.Repository.Get(t.Context(), event.ID)
			if err != nil || kept.Dataset != foreign.Dataset || kept.BoundKey != foreign.BoundKey || kept.PolicyDigest != foreign.PolicyDigest {
				t.Fatalf("foreign identity changed: %+v,%v", kept, err)
			}
			for n, ref := range refs {
				_, err := o.Keys.Sign(t.Context(), ref.ID, ref.Algorithm, nil)
				if n == live && err != nil || n != live && !errors.Is(err, key.ErrInvalidated) {
					t.Fatalf("identity key %d=%v, live=%d", n, err, live)
				}
			}
		})
	}
}
