package integration_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

type batchRepository struct {
	wallet.Repository
	adds, lists, deletes, ends int
	outcome                    error
	commit                     bool
	listError                  bool
	beforeAdd                  func(context.Context) error
	lookupError                error
}

func (r *batchRepository) Add(ctx context.Context, records []credential.Record, grant wallet.GrantWrite, id issuance.ID) (uint64, error) {
	r.adds++
	if r.beforeAdd != nil {
		if err := r.beforeAdd(ctx); err != nil {
			return 0, err
		}
	}
	if r.outcome == nil || r.commit {
		version, err := r.Repository.Add(ctx, records, grant, id)
		if err != nil {
			return 0, err
		}
		if r.outcome == nil {
			return version, nil
		}
	}
	return 0, r.outcome
}

func (r *batchRepository) List(ctx context.Context) ([]credential.Record, error) {
	r.lists++
	if r.listError {
		return nil, wallet.ErrUnavailable
	}
	return r.Repository.List(ctx)
}

func (r *batchRepository) Delete(ctx context.Context, id credential.ID, added uint64) error {
	r.deletes++
	return r.Repository.Delete(ctx, id, added)
}

func issuanceBatch(t *testing.T, w *wallet.Wallet, count int) (*issuance.Issuance, []key.Ref, wallet.Batch) {
	t.Helper()
	is, err := w.Issuances().Begin("https://issuer.example", []string{"type"})
	if err != nil {
		t.Fatal(err)
	}
	refs, err := w.Issuances().BindKeys(t.Context(), is, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: count, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	batch := wallet.Batch{Format: "signed", CredentialIdentifier: "configuration", Grant: []byte("first grant")}
	for n, ref := range refs {
		batch.Credentials = append(batch.Credentials, scenario.Sign(t, scenario.Payload{Name: string(rune('A' + n)), Types: []string{"type"}, Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: ref.Public}}))
	}
	return is, refs, batch
}

func assertKeys(t *testing.T, store key.Store, refs []key.Ref, live int) {
	t.Helper()
	for n, ref := range refs {
		_, err := store.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("key state"))
		if n < live && err != nil || n >= live && !errors.Is(err, key.ErrInvalidated) {
			t.Fatalf("key %d = %v, want live=%t", n, err, n < live)
		}
	}
}

func TestIssuancesAcceptRecords(t *testing.T) {
	o, _, _ := scenario.Options(t)
	keys := &useCaseKeys{AllocatingStore: o.Keys}
	o.Keys = keys
	repo := &batchRepository{Repository: o.Repository}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs, batch := issuanceBatch(t, w, 3)
	batch.Credentials = batch.Credentials[:2]
	events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if err != nil || len(events.Events) != 2 || is.State() != issuance.StateCompleted {
		t.Fatalf("Receive = %v,%v,state=%v", events, err, is.State())
	}
	if keys.generates != 1 || repo.adds != 1 || repo.lists != 0 {
		t.Fatalf("Generate/Add/List = %d/%d/%d", keys.generates, repo.adds, repo.lists)
	}
	assertKeys(t, keys, refs, 2)
	for _, event := range events.Events {
		stored, err := w.Credentials().Get(t.Context(), event.ID)
		if err != nil || stored.Dataset() != is.Dataset(batch.CredentialIdentifier) {
			t.Fatalf("stored = %v,%v", stored.Record(), err)
		}
	}
	if g, ok, err := repo.LookupGrant(t.Context(), events.Events[0].Dataset); err != nil || !ok || string(g.Value) != "first grant" {
		t.Fatalf("grant = %v,%t,%v", g, ok, err)
	}
}

func TestIssuancesRefuseHolderBindingWithoutKeys(t *testing.T) {
	o, _, _ := scenario.Options(t)
	repo := &batchRepository{Repository: o.Repository}
	o.Repository = repo
	refs, err := o.Keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, err := w.Issuances().Begin("https://issuer.example", []string{"type"})
	if err != nil {
		t.Fatal(err)
	}
	raw := scenario.Sign(t, scenario.Payload{Name: "Ada", Types: []string{"type"}, Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[0].Public}})
	events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, wallet.Batch{Format: "signed", Credentials: [][]byte{raw}})
	if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, credential.ErrKeyBinding) || len(events.Events) != 0 || is.State() != issuance.StateFailed {
		t.Fatalf("Receive = %v, %v, state=%v; want key-binding refusal", events, err, is.State())
	}
	records, err := repo.Repository.List(t.Context())
	if err != nil || len(records) != 0 || repo.adds != 0 {
		t.Fatalf("stored = %+v, %v; adds=%d; want no credential", records, err, repo.adds)
	}
}

func TestIssuancesReceivePolicy(t *testing.T) {
	o, _, _ := scenario.Options(t)
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, _, batch := issuanceBatch(t, w, 1)
	original, err := is.Policy().Digest()
	if err != nil {
		t.Fatal(err)
	}
	o.CredentialPolicy.Status.RequireReference = true
	other, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	events, err := other.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if err != nil || len(events.Events) != 1 {
		t.Fatalf("Receive with current policy changed = %v,%v", events, err)
	}
	record, err := o.Repository.Get(t.Context(), events.Events[0].ID)
	if err != nil || record.PolicyDigest != original {
		t.Fatalf("policy = %q,%v; want issuance policy", record.PolicyDigest, err)
	}
}

func TestPartialBatchStoresNothing(t *testing.T) {
	o, _, _ := scenario.Options(t)
	repo := &batchRepository{Repository: o.Repository}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs, batch := issuanceBatch(t, w, 2)
	batch.Credentials[1] = []byte("bad signature")
	events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if !errors.Is(err, credential.ErrRefused) || len(events.Events) != 0 || is.State() != issuance.StateFailed {
		t.Fatalf("Receive = %v,%v,state=%v", events, err, is.State())
	}
	records, listErr := repo.Repository.List(t.Context())
	if listErr != nil || len(records) != 0 || repo.adds != 0 || repo.ends != 1 {
		t.Fatalf("partial batch stored %d,err=%v,Add/List=%d/%d", len(records), listErr, repo.adds, repo.lists)
	}
	assertKeys(t, o.Keys, refs, 0)
}

func TestReceiveUnknownOutcome(t *testing.T) {
	for _, name := range []string{"stored", "not stored", "read fails"} {
		t.Run(name, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			repo := &batchRepository{Repository: o.Repository, outcome: wallet.ErrUnavailable, commit: name != "not stored", listError: name == "read fails"}
			if name == "read fails" {
				repo.outcome = wallet.ErrConflict
			}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, batch := issuanceBatch(t, w, 3)
			batch.Credentials = batch.Credentials[:2]
			events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
			if !errors.Is(err, wallet.ErrUnavailable) || len(events.Events) != 0 || is.State() != issuance.StateStarted {
				t.Fatalf("unknown=%v,%v,%v", events, err, is.State())
			}
			assertKeys(t, o.Keys, refs, 3)
			if name == "not stored" {
				repo.outcome = nil
			}
			repo.listError = false
			events, err = w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
			if err != nil || len(events.Events) != 2 || is.State() != issuance.StateCompleted {
				t.Fatalf("retry=%v,%v,%v", events, err, is.State())
			}
			assertKeys(t, o.Keys, refs, 2)
		})
	}
}

func TestReceiveConflictKeepsLiveKeys(t *testing.T) {
	for _, name := range []string{"repeated batch", "mixed conflict", "taken key"} {
		t.Run(name, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			repo := &batchRepository{Repository: o.Repository}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, batch := issuanceBatch(t, w, 3)
			batch.Credentials = batch.Credentials[:2]
			seed := func(raw []byte, dataset credential.DatasetID) {
				t.Helper()
				if _, err := receiveFor(t, o, is, raw, "signed", credential.Expectation{Dataset: dataset, Types: is.Types(), BoundKeys: refs, Issuance: credential.IssuanceSnapshot{CredentialIssuer: is.CredentialIssuer()}}); err != nil {
					t.Fatal(err)
				}
			}
			if name != "taken key" {
				seed(batch.Credentials[0], is.Dataset(batch.CredentialIdentifier))
			}
			if name == "repeated batch" {
				seed(batch.Credentials[1], is.Dataset(batch.CredentialIdentifier))
			} else {
				seed(scenario.Sign(t, scenario.Payload{Name: "C", Types: is.Types(), Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[1].Public}}), "other")
			}
			events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
			switch name {
			case "repeated batch":
				if err != nil || len(events.Events) != 2 || is.State() != issuance.StateCompleted {
					t.Fatalf("repeat = %v,%v,%v", events, err, is.State())
				}
				assertKeys(t, o.Keys, refs, 2)
			case "mixed conflict":
				if !errors.Is(err, wallet.ErrConflict) || len(events.Events) != 0 || is.State() != issuance.StateFailed {
					t.Fatalf("mixed = %v,%v,%v", events, err, is.State())
				}
				assertKeys(t, o.Keys, refs, 2)
				if repo.ends != 1 {
					t.Fatalf("terminal snapshot = %d", repo.ends)
				}
			case "taken key":
				if !errors.Is(err, issuance.ErrBoundKey) || !errors.Is(err, credential.ErrRefused) || is.State() != issuance.StateFailed {
					t.Fatalf("taken key = %v,%v", err, is.State())
				}
				for n, ref := range refs {
					_, signErr := o.Keys.Sign(t.Context(), ref.ID, ref.Algorithm, nil)
					if n == 1 && signErr != nil || n != 1 && !errors.Is(signErr, key.ErrInvalidated) {
						t.Fatalf("key %d = %v", n, signErr)
					}
				}
				if repo.ends != 1 {
					t.Fatalf("taken-key terminal snapshot=%d", repo.ends)
				}
			}
			if repo.deletes != 0 {
				t.Fatalf("deleted existing records: %d", repo.deletes)
			}
		})
	}
}

func TestFirstGrantVersions(t *testing.T) {
	o, _, _ := scenario.Options(t)
	repo := &batchRepository{Repository: o.Repository}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	for n := range 3 {
		is, refs, batch := issuanceBatch(t, w, 1)
		batch.Credentials[0] = scenario.Sign(t, scenario.Payload{Name: string(rune('A' + n)), Types: is.Types(), Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[0].Public}})
		batch.Grant = []byte{byte('0' + n)}
		if n == 2 {
			repo.beforeAdd = func(ctx context.Context) error {
				repo.beforeAdd = nil
				g, ok, err := repo.Repository.LookupGrant(ctx, is.Dataset(batch.CredentialIdentifier))
				if err != nil || !ok {
					return errors.New("missing previous grant")
				}
				_, err = repo.Repository.PutGrant(ctx, wallet.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("newer")})
				return err
			}
		}
		events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
		if n < 2 && (err != nil || len(events.Events) != 1) {
			t.Fatalf("later issuance %d = %v,%v", n, events, err)
		}
		if n == 2 && (!errors.Is(err, wallet.ErrConflict) || len(events.Events) != 0 || is.State() != issuance.StateFailed) {
			t.Fatalf("newer grant = %v,%v,%v", events, err, is.State())
		}
		g, ok, getErr := repo.LookupGrant(t.Context(), is.Dataset(batch.CredentialIdentifier))
		want := batch.Grant
		if n == 2 {
			want = []byte("newer")
			assertKeys(t, o.Keys, refs, 0)
		}
		if getErr != nil || !ok || !reflect.DeepEqual(g.Value, want) {
			t.Fatalf("grant %d = %+v,%t,%v", n, g, ok, getErr)
		}
	}
}

func TestPartialBatchAddConflictStoresNothing(t *testing.T) {
	o, _, _ := scenario.Options(t)
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs, batch := issuanceBatch(t, w, 2)
	second, err := receiveFor(t, o, is, batch.Credentials[1], batch.Format, credential.Expectation{Dataset: is.Dataset(batch.CredentialIdentifier), Types: is.Types(), BoundKeys: refs, Issuance: credential.IssuanceSnapshot{CredentialIssuer: is.CredentialIssuer()}})
	if err != nil {
		t.Fatal(err)
	}
	events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if !errors.Is(err, wallet.ErrConflict) || len(events.Events) != 0 || is.State() != issuance.StateFailed {
		t.Fatalf("Receive = %v,%v,%v", events, err, is.State())
	}
	records, err := o.Repository.List(t.Context())
	if err != nil || len(records) != 1 || !reflect.DeepEqual(records[0].Raw, batch.Credentials[1]) {
		t.Fatalf("partial batch added a new record: %d,%v", len(records), err)
	}
	if _, err := o.Repository.Get(t.Context(), second.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Keys.Sign(t.Context(), refs[1].ID, refs[1].Algorithm, nil); err != nil {
		t.Fatalf("existing key deleted: %v", err)
	}
	if _, err := o.Keys.Sign(t.Context(), refs[0].ID, refs[0].Algorithm, nil); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("unused key = %v", err)
	}
}

func TestFailUnknownKeepsUnrelatedRecord(t *testing.T) {
	o, _, _ := scenario.Options(t)
	repo := &batchRepository{Repository: o.Repository, listError: true}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	raw := scenario.Sign(t, scenario.Payload{Name: "existing"})
	existing, err := w.Credentials().Receive(t.Context(), raw, "signed", credential.Expectation{Dataset: "unrelated"})
	if err != nil {
		t.Fatal(err)
	}
	is, err := w.Issuances().Begin("https://issuer.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.Issuances().ReceiveIssuedBatch(t.Context(), is, wallet.Batch{Format: "signed", Credentials: [][]byte{raw}})
	if !errors.Is(err, wallet.ErrUnavailable) || is.State() != issuance.StateStarted {
		t.Fatalf("unknown setup=%v,%v", err, is.State())
	}
	repo.listError = false
	if _, err := w.Issuances().Fail(t.Context(), is, errors.New("give up")); err != nil || is.State() != issuance.StateFailed {
		t.Fatalf("Fail unrelated=%v,%v", err, is.State())
	}
	if _, err := repo.Repository.Get(t.Context(), existing.ID); err != nil {
		t.Fatalf("Fail deleted an unrelated preexisting record: %v", err)
	}
}

func (r *batchRepository) LookupGrant(ctx context.Context, d credential.DatasetID) (wallet.Grant, bool, error) {
	if r.lookupError != nil {
		return wallet.Grant{}, false, r.lookupError
	}
	return r.Repository.LookupGrant(ctx, d)
}

func TestRetryableAddKeepsIssuance(t *testing.T) {
	for _, cause := range []error{wallet.ErrUnavailable, context.Canceled, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			repo := &batchRepository{Repository: o.Repository, outcome: cause}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, batch := issuanceBatch(t, w, 2)
			_, err = w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
			if err != cause || is.State() != issuance.StateStarted || repo.lists != 0 { //nolint:errorlint // The original error instance must be returned unchanged.
				t.Fatalf("err=%v state=%v List=%d", err, is.State(), repo.lists)
			}
			assertKeys(t, o.Keys, refs, 2)
			repo.outcome = nil
			if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); err != nil || is.State() != issuance.StateCompleted {
				t.Fatalf("retry err=%v state=%v", err, is.State())
			}
		})
	}
}

func (r *batchRepository) PutIssuanceEnd(ctx context.Context, request wallet.IssuanceEndRequest) (wallet.IssuanceEnd, error) {
	r.ends++
	if r.listError {
		return wallet.IssuanceEnd{}, wallet.ErrUnavailable
	}
	return r.Repository.PutIssuanceEnd(ctx, request)
}

// issuanceAddRepository names id on every independent save, as an earlier
// attempt of that issuance does, so a record it stores adopts the
// issuance's holder allocation.
type issuanceAddRepository struct {
	wallet.Repository
	id issuance.ID
}

func (r issuanceAddRepository) Add(ctx context.Context, records []credential.Record, grant wallet.GrantWrite, id issuance.ID) (uint64, error) {
	if id == "" {
		id = r.id
	}
	return r.Repository.Add(ctx, records, grant, id)
}

// receiveFor stores raw as a record of is that an earlier attempt stored,
// holding keys is allocated. An independent save cannot hold them.
func receiveFor(t *testing.T, o wallet.Options, is *issuance.Issuance, raw []byte, format string, e credential.Expectation) (credential.StorageEvent, error) {
	t.Helper()
	o.Repository = issuanceAddRepository{Repository: o.Repository, id: is.ID()}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return w.Credentials().Receive(t.Context(), raw, format, e)
}
