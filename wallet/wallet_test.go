package wallet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage"
	"pgregory.net/rapid"
)

func TestWalletFieldsUnexported(t *testing.T) {
	typ := reflect.TypeFor[Wallet]()
	for i := range typ.NumField() {
		if field := typ.Field(i); field.IsExported() {
			t.Errorf("Wallet.%s is an exported field", field.Name)
		}
	}
}

func TestUnconstructedPresentations(t *testing.T) {
	for name, p := range map[string]Presentations{
		"nil wallet":  (*Wallet)(nil).Presentations(),
		"zero wallet": new(Wallet).Presentations(),
		"zero group":  {},
	} {
		t.Run(name, func(t *testing.T) {
			for operation, call := range map[string]func() error{
				"StartSession": func() error {
					_, err := p.StartSession(t.Context(), presentation.Request{})
					return err
				},
				"RestoreSession": func() error {
					_, err := p.RestoreSession(t.Context(), presentation.Request{}, SessionInput{})
					return err
				},
				"BuildPresentations": func() error {
					_, err := p.BuildPresentations(t.Context(), nil)
					return err
				},
				"ValidateVerifier": func() error { return p.ValidateVerifier(presentation.Request{}) },
			} {
				t.Run(operation, func(t *testing.T) {
					if err := call(); !errors.Is(err, ErrConfig) {
						t.Fatalf("unconstructed presentation operation = %v, want ErrConfig", err)
					}
				})
			}
		})
	}
}

func validOptions() Options {
	return Options{
		Repository: &casRepository{}, Formats: []Format{configuredFormat("test")},
		IssuerKeys:         []PublicKeyResolver{fixedResolver(credential.KeyResolutionX5C)},
		CredentialPolicy:   credential.Policy{Formats: []string{"test"}, Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}},
	}
}

func TestNewRefusals(t *testing.T) {
	for name, alter := range map[string]func(*Options){
		"nil Repository":                 func(o *Options) { o.Repository = nil },
		"typed nil Repository":           func(o *Options) { o.Repository = (*casRepository)(nil) },
		"typed nil Keys":                 func(o *Options) { o.Keys = (*struct{ key.Store })(nil) },
		"typed nil resolver":             func(o *Options) { o.IssuerKeys = []PublicKeyResolver{(*fixedResolver)(nil)} },
		"typed nil Status":               func(o *Options) { o.Status = []StatusResolver{(*fixedStatus)(nil)} },
		"CredentialPolicy.Validate":      func(o *Options) { o.CredentialPolicy.Issuers[0].KeyResolution = "unknown" },
		"PresentationPolicy.Validate":    func(o *Options) { o.PresentationPolicy.Prefixes = nil },
		"missing Format":                 func(o *Options) { o.Formats = nil },
		"duplicate Format ID":            func(o *Options) { o.Formats = append(o.Formats, configuredFormat("test")) },
		"missing resolver":               func(o *Options) { o.IssuerKeys = nil },
		"duplicate resolver":             func(o *Options) { o.IssuerKeys = append(o.IssuerKeys, fixedResolver(credential.KeyResolutionX5C)) },
		"RefuseUnchecked without Status": func(o *Options) { o.CredentialPolicy.Status.RefuseUnchecked = true },
		"key binding without Keys":       func(o *Options) { o.CredentialPolicy.RequireKeyBinding = true },
		"nil Format":                     func(o *Options) { o.Formats = []Format{nil} },
		"typed nil Format":               func(o *Options) { o.Formats = []Format{(*configuredFormat)(nil)} },
		"empty Format ID":                func(o *Options) { o.Formats = []Format{configuredFormat("")} },
		"nil resolver":                   func(o *Options) { o.IssuerKeys = []PublicKeyResolver{nil} },
		"nil Status":                     func(o *Options) { o.Status = []StatusResolver{nil} },
		"duplicate Status":               func(o *Options) { o.Status = []StatusResolver{fixedStatus{}, fixedStatus{}} },
	} {
		t.Run(name, func(t *testing.T) {
			o := validOptions()
			alter(&o)
			w, err := New(o)
			if w != nil || !errors.Is(err, ErrConfig) {
				t.Fatalf("New = %v, %v; want nil, ErrConfig", w, err)
			}
			for _, expected := range []error{ErrNotFound, ErrConflict, ErrUnavailable, credential.ErrRefused, presentation.ErrRefused} {
				if errors.Is(err, expected) {
					t.Errorf("configuration error also matches %v", expected)
				}
			}
		})
	}
	t.Run("nil Now defaults to time.Now", func(t *testing.T) {
		before := time.Now()
		w, err := New(validOptions())
		if err != nil {
			t.Fatal(err)
		}
		now := w.settings.Now()
		if now.Before(before) || now.After(time.Now()) {
			t.Fatalf("default Now = %v", now)
		}
		if w.settings.Logger.Enabled(t.Context(), -100) {
			t.Fatal("nil Logger must discard")
		}
	})
	t.Run("injected values and configuration isolation", func(t *testing.T) {
		o := validOptions()
		fixed := time.Unix(123, 0)
		o.Now = func() time.Time { return fixed }
		o.Status = []StatusResolver{fixedStatus{}}
		o.CredentialPolicy.Status.RefuseUnchecked = true
		w, err := New(o)
		if err != nil || !w.settings.Now().Equal(fixed) {
			t.Fatalf("New with clock and Status = %v", err)
		}
		o.CredentialPolicy.Formats[0] = "changed"
		o.CredentialPolicy.Issuers[0].KeyResolution = "changed"
		o.PresentationPolicy.Prefixes[0] = "changed"
		o.Formats[0] = nil
		o.IssuerKeys[0] = nil
		o.Status[0] = nil
		if w.settings.CredentialPolicy.Formats[0] != "test" || w.settings.CredentialPolicy.Issuers[0].KeyResolution != credential.KeyResolutionX5C ||
			w.settings.PresentationPolicy.Prefixes[0] != presentation.PrefixX509Hash || w.findFormat("test") == nil || w.issuerKeyResolvers[credential.KeyResolutionX5C] == nil || w.statusResolvers[fixedStatus{}.Mechanism()] == nil {
			t.Fatal("mutating caller configuration changed the wallet")
		}
	})
}

func TestFormatRegistrationProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		ids := rapid.SliceOfNDistinct(rapid.StringMatching(`[a-z]{1,8}`), 1, 12, func(id string) string { return id }).Draw(t, "format IDs")
		o := validOptions()
		o.CredentialPolicy.Formats = ids
		o.Formats = make([]Format, len(ids))
		for i, id := range ids {
			f := configuredFormat(id)
			o.Formats[len(ids)-1-i] = &f
		}
		w, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		for i, id := range ids {
			got, err := w.format(id)
			if err != nil || got != o.Formats[len(ids)-1-i] {
				t.Fatalf("format(%q) = %v, %v", id, got, err)
			}
		}
		if _, err := w.format("unregistered!"); !errors.Is(err, credential.ErrFormat) {
			t.Fatalf("unknown format = %v, want ErrFormat", err)
		}
		o.Formats = append(o.Formats, o.Formats[rapid.IntRange(0, len(ids)-1).Draw(t, "duplicate")])
		if _, err := New(o); !errors.Is(err, ErrConfig) {
			t.Fatalf("duplicate format = %v, want ErrConfig", err)
		}
	})
}

type configuredFormat string

func (f configuredFormat) ID() string { return string(f) }
func (configuredFormat) Parse(context.Context, []byte) (credential.ParsedCredential, error) {
	return credential.ParsedCredential{}, credential.ErrRefused
}

func (configuredFormat) VerifyProof(context.Context, []byte, []credential.IssuerKey) (credential.ProofVerification, error) {
	return credential.ProofVerification{}, credential.ErrRefused
}

func (configuredFormat) Present(context.Context, presentation.PresentInput, key.Store) (presentation.Presentation, error) {
	return presentation.Presentation{}, key.ErrInvalidated
}

type fixedResolver credential.KeyResolution

func (r fixedResolver) KeyResolution() credential.KeyResolution { return credential.KeyResolution(r) }

func (fixedResolver) Resolve(context.Context, credential.ResolveRequest) (credential.IssuerKey, error) {
	return credential.IssuerKey{}, credential.ErrRefused
}

type fixedStatus struct{}

func (fixedStatus) Mechanism() credential.StatusMechanism {
	return credential.StatusMechanismTokenStatusList
}

func (fixedStatus) Resolve(_ context.Context, _ string, _ credential.VerificationTime, queries []StatusQuery) ([]StatusOutcome, error) {
	outcomes := make([]StatusOutcome, len(queries))
	for n := range outcomes {
		outcomes[n].Err = ErrUnavailable
	}
	return outcomes, nil
}

type refusedStatusList struct{}

func (refusedStatusList) ResolveKey(context.Context, credential.KeyLocator, string) (credential.IssuerKey, error) {
	return credential.IssuerKey{}, credential.ErrRefused
}

func (refusedStatusList) VerifyCredential(context.Context, []byte, string) (credential.ParsedCredential, credential.Verification, error) {
	return credential.ParsedCredential{}, credential.Verification{}, credential.ErrRefused
}

var _ StatusListTrust = refusedStatusList{}

func TestUnconstructedCredentialAndIssuanceAccessors(t *testing.T) {
	for name, w := range map[string]*Wallet{"nil": nil, "zero": new(Wallet)} {
		t.Run(name, func(t *testing.T) {
			if w.Credentials() != (Credentials{}) || w.Issuances() != (Issuances{}) {
				t.Fatal("unconstructed accessor is nonzero")
			}
		})
	}
}

type casRepository struct {
	Repository
	mu     sync.Mutex
	record credential.Record
	gets   atomic.Int32
	gate   chan struct{}
}

func (r *casRepository) Get(context.Context, credential.ID) (credential.Record, error) {
	r.mu.Lock()
	if r.record.Version == 0 {
		r.mu.Unlock()
		return credential.Record{}, ErrNotFound
	}
	record := r.record
	record.Raw = bytes.Clone(record.Raw)
	record.Status = slices.Clone(record.Status)
	r.mu.Unlock()
	if r.gate != nil {
		switch r.gets.Add(1) {
		case 1:
			<-r.gate
		case 2:
			close(r.gate)
		}
	}
	return record, nil
}

func (r *casRepository) List(ctx context.Context) ([]credential.Record, error) {
	record, err := r.Get(ctx, "")
	return []credential.Record{record}, err
}

func (r *casRepository) Put(_ context.Context, record credential.Record, expect uint64) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.record.Version != expect {
		return 0, ErrConflict
	}
	record.Version = expect + 1
	r.record = record
	return record.Version, nil
}

func (r *casRepository) Delete(context.Context, credential.ID, uint64) error {
	return errors.New("unexpected Delete")
}

func TestPutConflictRetried(t *testing.T) {
	repo := &casRepository{record: credential.Record{Version: 1, Raw: []byte("credential")}, gate: make(chan struct{})}
	presentedAt := time.Unix(123, 0).UTC()
	check := credential.StatusCheck{
		Reference: credential.StatusReference{URI: "https://status.example/1", Mechanism: credential.StatusMechanismTokenStatusList},
		Meaning:   credential.MeaningValid, CheckedAt: presentedAt,
	}
	results := make(chan error, 2)
	for _, change := range []func(*credential.Record) error{
		func(r *credential.Record) error { r.Status = append(r.Status, check); return nil },
		func(r *credential.Record) error { r.LastPresented = presentedAt; return nil },
	} {
		go func() {
			_, err := storage.UpdateRecord(t.Context(), repo, "credential", change)
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	record, err := repo.Get(t.Context(), "credential")
	if err != nil || record.Version != 3 || !record.LastPresented.Equal(presentedAt) || !slices.EqualFunc(record.Status, []credential.StatusCheck{check}, func(a, b credential.StatusCheck) bool {
		return a.Reference.Equal(b.Reference) && a.Value == b.Value && a.Meaning == b.Meaning && a.Final == b.Final && a.Message == b.Message && a.ValidUntil.Equal(b.ValidUntil) && a.RecheckAfter.Equal(b.RecheckAfter) && a.CheckedAt.Equal(b.CheckedAt)
	}) {
		t.Fatalf("racing writes lost an update: %+v, %v", record, err)
	}
}

type conflictingRepository struct {
	Repository
	puts      int
	conflicts int
	afterPut  func(int)
}

func (r *conflictingRepository) Put(ctx context.Context, record credential.Record, expect uint64) (uint64, error) {
	r.puts++
	if r.afterPut != nil {
		r.afterPut(r.puts)
	}
	if r.puts <= r.conflicts {
		return 0, ErrConflict
	}
	return r.Repository.Put(ctx, record, expect)
}

func TestPutConflictEndsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	repo := &conflictingRepository{
		Repository: &casRepository{record: credential.Record{Version: 1}}, conflicts: 5,
		afterPut: func(n int) {
			if n == 5 {
				cancel()
			} else if n > 5 {
				t.Errorf("Put %d after cancellation", n)
			}
		},
	}
	_, err := storage.UpdateRecord(ctx, repo, "id", func(*credential.Record) error { return nil })
	if !errors.Is(err, ErrConflict) || !errors.Is(err, context.Canceled) || repo.puts != 5 {
		t.Fatalf("update = %v after %d Puts, want ErrConflict and Canceled after 5", err, repo.puts)
	}
	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(t.Context(), time.Unix(0, 0))
		defer cancel()
		_, err := storage.UpdateRecord(ctx, repo, "id", func(*credential.Record) error { return nil })
		if errors.Is(err, ErrConflict) || !errors.Is(err, context.DeadlineExceeded) || repo.puts != 5 {
			t.Fatalf("expired update = %v after %d Puts", err, repo.puts)
		}
	})
}

func TestPutConflictBoundedOnlyByContext(t *testing.T) {
	repo := &conflictingRepository{Repository: &casRepository{record: credential.Record{Version: 1}}, conflicts: 32}
	changes := 0
	record, err := storage.UpdateRecord(t.Context(), repo, "id", func(r *credential.Record) error {
		changes++
		r.PolicyDigest = "new policy"
		return nil
	})
	if err != nil || repo.puts != 33 || changes != 33 || record.Version != 2 || record.PolicyDigest != "new policy" {
		t.Fatalf("update = %+v, %v after %d puts and %d changes", record, err, repo.puts, changes)
	}
}

func TestPutContextEndsDuringStorage(t *testing.T) {
	for _, duringGet := range []bool{true, false} {
		t.Run(fmt.Sprintf("duringGet=%t", duringGet), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			repo := &cancellingRepository{Repository: &casRepository{record: credential.Record{Version: 1}}, cancel: cancel, duringGet: duringGet}
			_, err := storage.UpdateRecord(ctx, repo, "id", func(*credential.Record) error { return nil })
			if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) || errors.Is(err, ErrConflict) {
				t.Fatalf("update cancelled during storage = %v, want ErrUnavailable and Canceled without ErrConflict", err)
			}
		})
	}
}

type cancellingRepository struct {
	Repository
	cancel    context.CancelFunc
	duringGet bool
}

func (r *cancellingRepository) Get(ctx context.Context, id credential.ID) (credential.Record, error) {
	if r.duringGet {
		r.cancel()
		return credential.Record{}, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
	}
	return r.Repository.Get(ctx, id)
}

func (r *cancellingRepository) Put(ctx context.Context, _ credential.Record, _ uint64) (uint64, error) {
	r.cancel()
	return 0, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
}

func TestUpdateRefusesRawChange(t *testing.T) {
	for name, change := range map[string]func(*credential.Record) error{
		"replace": func(r *credential.Record) error { r.Raw = []byte("different"); return nil },
		"mutate":  func(r *credential.Record) error { r.Raw[0] ^= 1; return nil },
	} {
		t.Run(name, func(t *testing.T) {
			repo := &conflictingRepository{Repository: &casRepository{record: credential.Record{Version: 1, Raw: []byte("original")}}}
			_, err := storage.UpdateRecord(t.Context(), repo, "id", change)
			if err == nil || repo.puts != 0 {
				t.Fatalf("update raw = %v after %d Puts; want immediate refusal", err, repo.puts)
			}
			for _, sentinel := range []error{ErrNotFound, ErrConflict, ErrUnavailable, ErrConfig, credential.ErrRefused, credential.ErrMalformed} {
				if errors.Is(err, sentinel) {
					t.Errorf("argument fault matches %v", sentinel)
				}
			}
		})
	}
}

func TestUpdateErrorsKeepCause(t *testing.T) {
	cause := errors.New("storage unavailable")
	for _, repo := range []Repository{
		&errorRepository{getErr: fmt.Errorf("%w: %w", ErrUnavailable, cause)},
		&errorRepository{putErr: fmt.Errorf("%w: %w", ErrUnavailable, cause)},
	} {
		_, err := storage.UpdateRecord(t.Context(), repo, "id", func(*credential.Record) error { return nil })
		if !errors.Is(err, cause) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("update = %v, lost cause", err)
		}
	}
	_, err := storage.UpdateRecord(t.Context(), &casRepository{record: credential.Record{Version: 1}}, "id", func(*credential.Record) error { return cause })
	if !errors.Is(err, cause) {
		t.Fatalf("change error lost cause: %v", err)
	}
}

type errorRepository struct {
	casRepository
	getErr, putErr error
}

func (r *errorRepository) Get(context.Context, credential.ID) (credential.Record, error) {
	return credential.Record{Version: 1}, r.getErr
}

func (r *errorRepository) Put(context.Context, credential.Record, uint64) (uint64, error) {
	return 0, r.putErr
}

func TestWalletVerifiesLegacyClientIDEncoding(t *testing.T) {
	w, err := New(validOptions())
	if err != nil {
		t.Fatal(err)
	}
	req := presentation.Request{
		Channel: presentation.ChannelRedirect,
		Verifier: presentation.Verifier{Authentications: []presentation.Authentication{{
			Prefix: presentation.PrefixX509Hash, ClientID: "opaque-identifier",
		}}},
	}
	if err := w.Presentations().ValidateVerifier(req); !errors.Is(err, presentation.ErrMalformed) {
		t.Fatalf("legacy request = %v, want ErrMalformed", err)
	}
	req.ProofAudience = "opaque-identifier"
	if err := w.Presentations().ValidateVerifier(req); err != nil {
		t.Fatalf("translated verifier identifier = %v", err)
	}
}
