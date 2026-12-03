package integration_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/testkit"

	"github.com/trustknots/vcknots/wallet/storage/bolt"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/formattest"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"
)

type signedPayload struct {
	Name       string
	Issuer     string
	Types      []string
	Holder     *credential.KeyBinding
	Status     []credential.StatusReference
	ProofCount int
}

type signedToken struct {
	Payload   json.RawMessage
	Signature []byte
}

type signedFormat struct {
	trace  *[]string
	refuse string
}

func (f *signedFormat) record(step string) {
	if f.trace != nil {
		*f.trace = append(*f.trace, step)
	}
}

func (*signedFormat) ID() string { return "signed" }

func (f *signedFormat) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	f.record("Parse")
	if f.refuse == "Parse" {
		return credential.ParsedCredential{}, credential.ErrRefused
	}
	var token signedToken
	if err := json.Unmarshal(raw, &token); err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	var payload signedPayload
	if err := json.Unmarshal(token.Payload, &payload); err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	locators := make([]credential.KeyLocator, max(1, payload.ProofCount))
	for n := range locators {
		locators[n].KeyID = strconv.Itoa(n)
	}
	return credential.NewParsedCredential(raw, credential.ParsedCredential{
		Format: f.ID(), ClaimedIssuer: payload.Issuer, Types: payload.Types,
		Claims: credential.Claims{"name": payload.Name}, KeyBinding: payload.Holder,
		Status: payload.Status, KeyLocators: locators,
	})
}

func (f *signedFormat) VerifyProof(_ context.Context, raw []byte, keys []credential.IssuerKey) (credential.ProofVerification, error) {
	f.record("VerifyProof")
	if f.refuse == "VerifyProof" {
		return credential.ProofVerification{}, credential.ErrRefused
	}
	var token signedToken
	if err := json.Unmarshal(raw, &token); err != nil {
		return credential.ProofVerification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	var payload signedPayload
	if err := json.Unmarshal(token.Payload, &payload); err != nil {
		return credential.ProofVerification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	if len(keys) != max(1, payload.ProofCount) {
		return credential.ProofVerification{}, credential.ErrRefused
	}
	candidates := make([]int, len(keys))
	for i, resolved := range keys {
		valid := false
		for n, candidate := range resolved.Candidates {
			public, err := candidate.CryptoKey()
			if err != nil {
				return credential.ProofVerification{}, err
			}
			if public, ok := public.(ed25519.PublicKey); ok && ed25519.Verify(public, token.Payload, token.Signature) {
				valid = true
				candidates[i] = n
				break
			}
		}
		if !valid {
			return credential.ProofVerification{}, credential.ErrRefused
		}
	}
	r, err := credential.NewParsedCredential(raw, credential.ParsedCredential{Format: f.ID(), KeyLocators: []credential.KeyLocator{{}}})
	if err != nil {
		return credential.ProofVerification{}, err
	}
	return credential.ProofVerification{
		Candidates: candidates, RawDigest: r.Digest(), Algorithm: string(key.AlgorithmEdDSA), At: fixture.Now,
	}, nil
}

func (f *signedFormat) Present(ctx context.Context, in presentation.PresentInput, store key.Store) (presentation.Presentation, error) {
	r, err := f.Parse(ctx, in.Raw)
	if err != nil {
		return presentation.Presentation{}, err
	}
	token, err := json.Marshal(r.Claims)
	if err != nil {
		return presentation.Presentation{}, err
	}
	if in.Holder != nil {
		if _, err := store.Sign(ctx, in.Holder.ID, in.Holder.Algorithm, token); err != nil {
			return presentation.Presentation{}, err
		}
	}
	return presentation.Presentation{Token: token, Disclosed: []credential.ClaimPath{{"name"}}, KeyBound: in.Holder != nil}, nil
}

type issuerResolver struct {
	key     credential.IssuerKey
	trace   *[]string
	resolve func(credential.ResolveRequest) (credential.IssuerKey, error)
}

func (r *issuerResolver) KeyResolution() credential.KeyResolution { return r.key.KeyResolution }
func (r *issuerResolver) Resolve(_ context.Context, request credential.ResolveRequest) (credential.IssuerKey, error) {
	if r.trace != nil {
		*r.trace = append(*r.trace, "Resolve:"+request.Locator.KeyID)
	}
	if r.resolve != nil {
		resolved, err := r.resolve(request)
		return resolved.Clone(), err
	}
	return r.key.Clone(), nil
}

func signedRaw(t *testing.T, payload signedPayload) []byte {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	private := testkit.RequireType[ed25519.PrivateKey](t, fixture.Key(t, jose.EdDSA))
	raw, err := json.Marshal(signedToken{Payload: encoded, Signature: ed25519.Sign(private, encoded)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testOptions(t *testing.T) (wallet.Options, *signedFormat, *issuerResolver) {
	t.Helper()
	public := testkit.RequireType[ed25519.PublicKey](t, fixture.Key(t, jose.EdDSA).Public())
	jwk := fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":%q}`, base64.RawURLEncoding.EncodeToString(public))
	parsed, err := key.ParsePublicKey([]byte(jwk))
	if err != nil {
		t.Fatal(err)
	}
	f := &signedFormat{}
	r := &issuerResolver{key: credential.IssuerKey{
		KeyResolution: credential.KeyResolutionX5C, Root: "root",
		Issuer:     credential.IssuerID{Kind: credential.IssuerKindX509Subject, Value: "CN=Issuer", DNSNames: []string{"issuer.example"}},
		Candidates: []key.PublicKey{parsed},
	}}
	return wallet.Options{
		Repository: mem.New(), Keys: &soft.Store{},
		Formats: []wallet.Format{f}, IssuerKeys: []wallet.PublicKeyResolver{r},
		CredentialPolicy: credential.Policy{
			Formats: []string{f.ID()}, SigningAlgorithms: []string{string(key.AlgorithmEdDSA)},
			Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}},
		},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}},
		Now:                func() time.Time { return fixture.Now },
	}, f, r
}

func seedCredential(t *testing.T, o wallet.Options, f *signedFormat, r *issuerResolver, payload signedPayload) credential.Credential {
	t.Helper()
	raw := signedRaw(t, payload)
	parsed, err := f.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]credential.IssuerKey, len(parsed.KeyLocators))
	for n := range keys {
		keys[n] = r.key
	}
	proof, err := f.VerifyProof(t.Context(), raw, keys)
	if err != nil {
		t.Fatal(err)
	}
	v := credential.Verification{KeyResolution: r.key.KeyResolution, Issuer: r.key.Issuer, Root: r.key.Root, Algorithm: proof.Algorithm, RawDigest: proof.RawDigest, At: proof.At}
	c, err := credential.Accept(parsed, v, nil, o.CredentialPolicy, credential.Expectation{Dataset: credential.DatasetID(parsed.Digest())}, fixture.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Repository.Add(t.Context(), []credential.Record{c.Record()}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCredentialsRead(t *testing.T) {
	o, f, r := testOptions(t)
	repo := &countingRepository{Repository: o.Repository}
	o.Repository = repo
	stored := seedCredential(t, o, f, r, signedPayload{Name: "Ada"})
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	got, err := w.Credentials().Get(t.Context(), stored.ID())
	if err != nil || got.ParsedCredential().Claims["name"] != "Ada" || got.Version() != 1 {
		t.Fatalf("Get = %+v, %v", got.Record(), err)
	}
	listed, err := w.Credentials().List(t.Context())
	if err != nil || len(listed) != 1 || !reflect.DeepEqual(listed[0].Record(), got.Record()) {
		t.Fatalf("List = %+v, %v", listed, err)
	}
	if _, err := w.Credentials().Get(t.Context(), "missing"); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	if repo.puts.Load() != 1 {
		t.Fatalf("read methods wrote records: puts=%d, want only the seed", repo.puts.Load())
	}
}

func TestBoundaryFormatContract(t *testing.T) {
	o, f, r := testOptions(t)
	refs, err := o.Keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	raw := signedRaw(t, signedPayload{Name: "Ada"})
	formattest.TestFormat(t, f, formattest.Fixture{
		Raw: raw, Keys: []credential.IssuerKey{r.key}, WrongKeys: []credential.IssuerKey{{}},
		Store: o.Keys, PortCalls: func() int { return 0 },
		PresentInput: presentation.PresentInput{Raw: raw, Holder: &refs[0]},
		Disclosed: func(token []byte) ([]credential.ClaimPath, error) {
			var claims map[string]any
			if err := json.Unmarshal(token, &claims); err != nil {
				return nil, err
			}
			var paths []credential.ClaimPath
			for name := range claims {
				paths = append(paths, credential.ClaimPath{name})
			}
			return paths, nil
		},
	})
}

type countingRepository struct {
	wallet.Repository
	trace  *[]string
	puts   atomic.Int64
	failAt int64
}

func (r *countingRepository) Add(ctx context.Context, records []credential.Record, grant wallet.GrantWrite, id issuance.ID) (uint64, error) {
	if r.trace != nil {
		*r.trace = append(*r.trace, "Add")
	}
	if r.puts.Add(1) == r.failAt {
		return 0, wallet.ErrUnavailable
	}
	return r.Repository.Add(ctx, records, grant, id)
}

type statusResolver struct {
	mechanism credential.StatusMechanism
	resolve   func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error)
	outcomes  func(context.Context, string, credential.VerificationTime, []wallet.StatusQuery) ([]wallet.StatusOutcome, error)
}

func (r statusResolver) Mechanism() credential.StatusMechanism { return r.mechanism }
func (r statusResolver) Resolve(ctx context.Context, uri string, at credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
	if r.outcomes != nil {
		return r.outcomes(ctx, uri, at, queries)
	}
	outcomes := make([]wallet.StatusOutcome, len(queries))
	for n, query := range queries {
		outcomes[n].Check, outcomes[n].Err = r.resolve(ctx, query.Reference, query.Trust)
	}
	return outcomes, nil
}

func TestReceiveStatusBatches(t *testing.T) {
	for _, outcome := range []string{"valid", "unavailable", "one query unavailable", "config", "query config", "query failure", "short", "long", "wrong reference", "interleaved refusal"} {
		t.Run(outcome, func(t *testing.T) {
			o, f, _ := testOptions(t)
			o.CredentialPolicy.ClockSkew = 45 * time.Second
			refs := []credential.StatusReference{
				{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example/a", Index: 0},
				{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example/b", Index: 0},
				{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example/a", Index: 1},
			}
			calls := make(map[string]int)
			cause := errors.New("status source")
			o.Status = []wallet.StatusResolver{statusResolver{mechanism: refs[0].Mechanism, outcomes: func(_ context.Context, uri string, at credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
				if !at.Now.Equal(fixture.Now) || at.ClockSkew != o.CredentialPolicy.ClockSkew {
					t.Fatalf("status verification time: %+v", at)
				}
				calls[uri]++
				outcomes := make([]wallet.StatusOutcome, len(queries))
				for n, query := range queries {
					if query.Reference.URI != uri || query.Reference.Mechanism != refs[0].Mechanism || query.Trust == nil {
						t.Fatalf("invalid status query: %+v", query)
					}
					meaning := credential.MeaningValid
					if outcome == "interleaved refusal" {
						if query.Reference.Equal(refs[1]) {
							meaning = credential.MeaningRevoked
						}
						if query.Reference.Equal(refs[2]) {
							meaning = credential.MeaningSuspended
						}
					}
					outcomes[n].Check = credential.StatusCheck{Reference: query.Reference, Meaning: meaning, CheckedAt: fixture.Now}
				}
				if uri == refs[0].URI {
					switch outcome {
					case "unavailable":
						for n := range outcomes {
							outcomes[n] = wallet.StatusOutcome{Err: fmt.Errorf("%w: %w", wallet.ErrUnavailable, cause)}
						}
					case "one query unavailable":
						outcomes[0] = wallet.StatusOutcome{Err: fmt.Errorf("%w: %w", wallet.ErrUnavailable, cause)}
					case "config":
						return nil, fmt.Errorf("%w: %w", wallet.ErrConfig, cause)
					case "query config":
						outcomes[0] = wallet.StatusOutcome{Err: fmt.Errorf("%w: %w: %w", wallet.ErrConfig, wallet.ErrUnavailable, cause)}
					case "query failure":
						outcomes[0] = wallet.StatusOutcome{Err: cause}
					case "short":
						return outcomes[:len(outcomes)-1], nil
					case "long":
						return append(outcomes, outcomes[0]), nil
					case "wrong reference":
						outcomes[0], outcomes[1] = outcomes[1], outcomes[0]
					}
				}
				return outcomes, nil
			}}}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			event, err := w.Credentials().Import(t.Context(), signedRaw(t, signedPayload{Name: "Ada", Status: refs}), f.ID())
			if outcome == "interleaved refusal" {
				if !errors.Is(err, credential.ErrRevoked) || errors.Is(err, credential.ErrSuspended) {
					t.Fatalf("reference-order refusal: %v", err)
				}
				return
			}
			if outcome != "valid" && outcome != "unavailable" && outcome != "one query unavailable" {
				want := wallet.ErrConfig
				if outcome == "query failure" {
					want = cause
				}
				if !errors.Is(err, want) || (outcome == "config" || outcome == "query config") && !errors.Is(err, cause) {
					t.Fatalf("resolver contract violation = %v", err)
				}
				records, listErr := o.Repository.List(t.Context())
				if listErr != nil || len(records) != 0 {
					t.Fatalf("refused resolver result was stored: %+v, %v", records, listErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			stored, err := w.Credentials().Get(t.Context(), event.ID)
			wantChecks := 3
			if outcome == "unavailable" {
				wantChecks = 1
				if len(stored.Status()) != 1 || !stored.Status()[0].Reference.Equal(refs[1]) {
					t.Fatalf("unavailable URI survivor: %+v", stored.Status())
				}
			} else if outcome == "one query unavailable" {
				wantChecks = 2
				if len(stored.Status()) != 2 || !stored.Status()[0].Reference.Equal(refs[1]) || !stored.Status()[1].Reference.Equal(refs[2]) {
					t.Fatalf("unavailable query affected sibling: %+v", stored.Status())
				}
			}
			if err != nil || len(stored.Status()) != wantChecks || calls[refs[0].URI] != 1 || calls[refs[1].URI] != 1 {
				t.Fatalf("status batches: checks=%+v calls=%v err=%v", stored.Status(), calls, err)
			}
		})
	}
}

func TestReceiveOrder(t *testing.T) {
	for _, stop := range []string{"", "Parse", "RuleFor", "Resolve:0", "Resolve:1", "VerifyProof", "Status:0", "Status:1", "Accept", "Add"} {
		t.Run(stop, func(t *testing.T) {
			o, f, r := testOptions(t)
			var trace []string
			f.trace, r.trace = &trace, &trace
			if stop == "Parse" || stop == "VerifyProof" {
				f.refuse = stop
			}
			r.resolve = func(request credential.ResolveRequest) (credential.IssuerKey, error) {
				if stop == "Resolve:"+request.Locator.KeyID {
					return credential.IssuerKey{}, credential.ErrRefused
				}
				return r.key, nil
			}
			o.CredentialPolicy.Issuers[0].CredentialIssuer = "https://issuer.example"
			e := credential.Expectation{Dataset: "dataset", Issuance: credential.IssuanceSnapshot{CredentialIssuer: "https://issuer.example"}}
			if stop == "RuleFor" {
				e.Issuance.CredentialIssuer = "https://other.example"
			}
			if stop == "Accept" {
				e.Types = []string{"missing"}
			}
			refs := []credential.StatusReference{{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example", Index: 0}, {Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example", Index: 1}}
			o.Status = []wallet.StatusResolver{statusResolver{mechanism: credential.StatusMechanismTokenStatusList, resolve: func(_ context.Context, ref credential.StatusReference, _ wallet.StatusListTrust) (credential.StatusCheck, error) {
				step := "Status:" + strconv.Itoa(ref.Index)
				trace = append(trace, step)
				if stop == step {
					return credential.StatusCheck{}, wallet.ErrConfig
				}
				return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now}, nil
			}}}
			repo := &countingRepository{Repository: o.Repository, trace: &trace}
			if stop == "Add" {
				repo.failAt = 1
			}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			event, err := w.Credentials().Receive(t.Context(), signedRaw(t, signedPayload{Name: "Ada", Status: refs, ProofCount: 2}), f.ID(), e)
			want := []string{"Parse", "Resolve:0", "Resolve:1", "VerifyProof", "Status:0", "Status:1", "Add"}
			switch stop {
			case "Status:0":
				want = want[:6]
			case "RuleFor":
				want = want[:1]
			case "Accept":
				want = want[:6]
			case "":
			default:
				want = want[:slices.Index(want, stop)+1]
			}
			if !slices.Equal(trace, want) {
				t.Fatalf("calls = %v, want %v", trace, want)
			}
			if stop == "" {
				if err != nil || event.ID == "" || event.Dataset != "dataset" {
					t.Fatalf("Receive = %+v, %v", event, err)
				}
				return
			}
			wantErr := credential.ErrRefused
			if stop == "Add" {
				wantErr = wallet.ErrUnavailable
			} else if stop == "Status:0" || stop == "Status:1" {
				wantErr = wallet.ErrConfig
			}
			if !errors.Is(err, wantErr) || event.ID != "" {
				t.Fatalf("Receive = %+v, %v, want %v", event, err, wantErr)
			}
			records, listErr := repo.Repository.List(t.Context())
			if listErr != nil || len(records) != 0 {
				t.Fatalf("stored = %v, %v", records, listErr)
			}
		})
	}
}

func TestNoMechanismFallThrough(t *testing.T) {
	o, f, r := testOptions(t)
	r.resolve = func(credential.ResolveRequest) (credential.IssuerKey, error) {
		return credential.IssuerKey{}, credential.ErrRefused
	}
	alternative := &issuerResolver{key: r.key}
	alternative.key.KeyResolution = credential.KeyResolutionJWTVCIssuer
	alternative.resolve = func(credential.ResolveRequest) (credential.IssuerKey, error) {
		t.Error("another mechanism was attempted")
		return alternative.key, nil
	}
	o.IssuerKeys = append(o.IssuerKeys, alternative)
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Credentials().Import(t.Context(), signedRaw(t, signedPayload{Name: "Ada"}), f.ID()); !errors.Is(err, credential.ErrRefused) {
		t.Fatalf("Import = %v", err)
	}
}

func TestReceiveAcceptance(t *testing.T) {
	for _, name := range []string{"x5c without iss", "SAN mismatch", "revoked", "unavailable status", "list refused", "unchecked required"} {
		t.Run(name, func(t *testing.T) {
			o, f, _ := testOptions(t)
			payload := signedPayload{Name: "Ada"}
			e := credential.Expectation{Dataset: "dataset"}
			var wantErr error
			if name == "SAN mismatch" {
				o.CredentialPolicy.Issuers[0].Binding = credential.BindingSAN
				e.Issuance.CredentialIssuer = "https://other.example"
				wantErr = credential.ErrBinding
			}
			if name != "x5c without iss" && name != "SAN mismatch" {
				payload.Status = []credential.StatusReference{{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example"}}
				o.Status = []wallet.StatusResolver{statusResolver{mechanism: credential.StatusMechanismTokenStatusList, resolve: func(_ context.Context, ref credential.StatusReference, _ wallet.StatusListTrust) (credential.StatusCheck, error) {
					switch name {
					case "unavailable status", "unchecked required":
						return credential.StatusCheck{}, wallet.ErrUnavailable
					case "list refused":
						return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningListRefused}, nil
					default:
						return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningRevoked, CheckedAt: fixture.Now}, nil
					}
				}}}
				switch name {
				case "revoked":
					wantErr = credential.ErrRevoked
				case "list refused":
					wantErr = credential.ErrListRefused
				case "unchecked required":
					o.CredentialPolicy.Status.RefuseUnchecked = true
					wantErr = credential.ErrUnchecked
				}
			}
			repo := &countingRepository{Repository: o.Repository}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			event, err := w.Credentials().Receive(t.Context(), signedRaw(t, payload), f.ID(), e)
			if wantErr != nil {
				if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, wantErr) || repo.puts.Load() != 0 {
					t.Fatalf("Receive = %v; puts=%d, want %v", err, repo.puts.Load(), wantErr)
				}
				return
			}
			stored, getErr := w.Credentials().Get(t.Context(), event.ID)
			if err != nil || getErr != nil || stored.Verification().Issuer.Value != "CN=Issuer" || len(stored.Status()) != 0 {
				t.Fatalf("Receive = %+v, %v; Get = %+v, %v", event, err, stored.Record(), getErr)
			}
		})
	}
}

func TestBoundKeyUnique(t *testing.T) {
	o, f, _ := testOptions(t)
	repo := &countingRepository{Repository: o.Repository}
	o.Repository = repo
	refs, err := o.Keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	e := credential.Expectation{Dataset: "dataset", BoundKeys: refs}
	for n, name := range []string{"first", "second"} {
		event, err := w.Credentials().Receive(t.Context(), signedRaw(t, signedPayload{Name: name, Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[0].Public}}), f.ID(), e)
		if n == 0 && (err != nil || event.ID == "") || n == 1 && (!errors.Is(err, issuance.ErrBoundKey) || !errors.Is(err, credential.ErrRefused)) {
			t.Fatalf("Receive %d = %+v, %v", n, event, err)
		}
	}
	stored, err := w.Credentials().List(t.Context())
	if err != nil || len(stored) != 1 || stored[0].BoundKey() != refs[0].ID || repo.puts.Load() != 2 {
		t.Fatalf("stored = %+v, %v; puts=%d", stored, err, repo.puts.Load())
	}
}

func TestReceiveStorageErrors(t *testing.T) {
	o, f, _ := testOptions(t)
	repo := &countingRepository{Repository: o.Repository, failAt: 1}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Credentials().Import(t.Context(), signedRaw(t, signedPayload{Name: "Ada"}), f.ID()); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("Import = %v", err)
	}
	records, err := repo.Repository.List(t.Context())
	if err != nil || len(records) != 0 {
		t.Fatalf("stored = %v, %v", records, err)
	}
}

func (r *countingRepository) Put(ctx context.Context, record credential.Record, expect uint64) (uint64, error) {
	r.puts.Add(1)
	return r.Repository.Put(ctx, record, expect)
}

type forgedIssuerFormat struct {
	*signedFormat
	field string
}

func (f forgedIssuerFormat) VerifyProof(ctx context.Context, raw []byte, keys []credential.IssuerKey) (credential.ProofVerification, error) {
	v, err := f.signedFormat.VerifyProof(ctx, raw, keys)
	if err != nil {
		return v, err
	}
	switch f.field {
	case "issuer":
		keys[0].Issuer.Value = "CN=Forged"
	case "DNS SAN":
		keys[0].Issuer.DNSNames[0] = "forged.example"
	case "URI SAN":
		keys[0].Issuer.URIs[0] = "https://forged.example"
	case "root":
		keys[0].Root = "forged-root"
	case "mechanism":
		keys[0].KeyResolution = "host:forged"
	case "authorities":
		keys[0].Authorities["x509_san_dns"][0] = "forged.example"
	case "thumbprint":
		keys[0].Candidates[v.Candidates[0]] = keys[0].Candidates[0]
	}
	return v, err
}

func TestReceiveIssuerComesFromResolvedKey(t *testing.T) {
	for _, field := range []string{"issuer", "DNS SAN", "URI SAN", "root", "mechanism", "authorities", "thumbprint"} {
		t.Run(field, func(t *testing.T) {
			o, f, resolver := testOptions(t)
			resolver.key.Issuer.URIs = []string{"https://issuer.example"}
			resolver.key.Authorities = map[string][]string{"x509_san_dns": {"issuer.example"}}
			seed := [ed25519.SeedSize]byte{1}
			wrong, err := key.ParsePublicKey([]byte(fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":%q}`, base64.RawURLEncoding.EncodeToString(testkit.RequireType[ed25519.PublicKey](t, ed25519.NewKeyFromSeed(seed[:]).Public())))))
			if err != nil {
				t.Fatal(err)
			}
			resolver.key.Candidates = append([]key.PublicKey{wrong}, resolver.key.Candidates...)
			o.Formats = []wallet.Format{forgedIssuerFormat{f, field}}
			wantIssuer := credential.IssuerID{Kind: credential.IssuerKindX509Subject, Value: "CN=Issuer", DNSNames: []string{"issuer.example"}, URIs: []string{"https://issuer.example"}}
			wantAuthorities := map[string][]string{"x509_san_dns": {"issuer.example"}}
			thumb, err := resolver.key.Candidates[1].Thumbprint()
			if err != nil {
				t.Fatal(err)
			}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			event, err := w.Credentials().Import(t.Context(), signedRaw(t, signedPayload{Name: "Ada"}), f.ID())
			if err != nil {
				t.Fatal(err)
			}
			stored, err := w.Credentials().Get(t.Context(), event.ID)
			if err != nil {
				t.Fatal(err)
			}
			v := stored.Verification()
			if !reflect.DeepEqual(v.Issuer, wantIssuer) || v.Root != "root" || v.KeyThumbprint != thumb || v.KeyResolution != credential.KeyResolutionX5C || !reflect.DeepEqual(v.Authorities, wantAuthorities) {
				t.Fatalf("stored issuer fields = %+v; want resolved issuer %v, root %q, thumbprint %q", v, wantIssuer, "root", thumb)
			}
		})
	}
}

type selectedCandidateFormat struct {
	*signedFormat
	candidates []int
}

func (f selectedCandidateFormat) VerifyProof(ctx context.Context, raw []byte, keys []credential.IssuerKey) (credential.ProofVerification, error) {
	proof, err := f.signedFormat.VerifyProof(ctx, raw, keys)
	proof.Candidates = f.candidates
	return proof, err
}

func TestReceiveProofCandidateSelection(t *testing.T) {
	for _, row := range []struct {
		name       string
		candidates []int
	}{
		{"missing all", nil},
		{"missing second locator", []int{0}},
		{"extra locator", []int{0, 0, 0}},
		{"negative candidate", []int{0, -1}},
		{"out of range candidate", []int{0, 1}},
	} {
		t.Run(row.name, func(t *testing.T) {
			o, f, _ := testOptions(t)
			o.Formats = []wallet.Format{selectedCandidateFormat{f, row.candidates}}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			_, err = w.Credentials().Import(t.Context(), signedRaw(t, signedPayload{Name: "Ada", ProofCount: 2}), f.ID())
			if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, credential.ErrKeyResolution) {
				t.Fatalf("Import = %v, want ErrRefused and ErrKeyResolution", err)
			}
			records, err := o.Repository.List(t.Context())
			if err != nil || len(records) != 0 {
				t.Fatalf("stored %d records, %v", len(records), err)
			}
		})
	}
}

func TestReceiveProofsShareResolvedIssuer(t *testing.T) {
	for _, field := range []string{"issuer", "SAN", "mechanism", "root", "authorities", "same issuer"} {
		t.Run(field, func(t *testing.T) {
			o, f, resolver := testOptions(t)
			resolver.resolve = func(request credential.ResolveRequest) (credential.IssuerKey, error) {
				resolved := resolver.key
				if request.Locator.KeyID == "1" {
					switch field {
					case "issuer":
						resolved.Issuer.Value = "CN=Other"
					case "SAN":
						resolved.Issuer.DNSNames = []string{"other.example"}
					case "mechanism":
						resolved.KeyResolution = "host:other"
					case "root":
						resolved.Root = "other-root"
					case "authorities":
						resolved.Authorities = map[string][]string{"etsi_tl": {"other"}}
					}
				}
				return resolved, nil
			}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			_, err = w.Credentials().Import(t.Context(), signedRaw(t, signedPayload{Name: "Ada", ProofCount: 2}), f.ID())
			if field == "same issuer" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, credential.ErrKeyResolution) {
				t.Fatalf("Import = %v, want ErrKeyResolution", err)
			}
		})
	}
}

func TestStatusListProofUsesResolvedIssuer(t *testing.T) {
	o, f, resolver := testOptions(t)
	resolver.key.Authorities = map[string][]string{"x509_san_dns": {"issuer.example"}}
	o.Formats = []wallet.Format{forgedIssuerFormat{f, "issuer"}}
	ref := credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example"}
	o.Status = []wallet.StatusResolver{statusResolver{mechanism: ref.Mechanism, resolve: func(ctx context.Context, ref credential.StatusReference, trust wallet.StatusListTrust) (credential.StatusCheck, error) {
		_, v, err := trust.VerifyCredential(ctx, signedRaw(t, signedPayload{Name: "List"}), f.ID())
		if err != nil {
			return credential.StatusCheck{}, err
		}
		if !reflect.DeepEqual(v.Issuer, resolver.key.Issuer) || v.Root != resolver.key.Root || !reflect.DeepEqual(v.Authorities, resolver.key.Authorities) {
			t.Fatalf("status list issuer = %+v", v)
		}
		return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now}, nil
	}}}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Credentials().Import(t.Context(), signedRaw(t, signedPayload{Name: "Ada", Status: []credential.StatusReference{ref}}), f.ID()); err != nil {
		t.Fatal(err)
	}
}

func TestImportHolderBinding(t *testing.T) {
	for _, name := range []string{"matching key", "no key", "non-matching key", "empty key ID", "DID without key", "bearer"} {
		t.Run(name, func(t *testing.T) {
			o, f, _ := testOptions(t)
			refs, err := o.Keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
			if err != nil {
				t.Fatal(err)
			}
			if name == "DID without key" {
				resolver, err := did.New(did.Options{Methods: []string{"jwk"}})
				if err != nil {
					t.Fatal(err)
				}
				o.IssuerKeys = append(o.IssuerKeys, resolver)
				o.CredentialPolicy.DIDMethods = []string{"jwk"}
			}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			payload := signedPayload{Name: "Ada", Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[0].Public}}
			var boundKeys []key.Ref
			switch name {
			case "matching key":
				boundKeys = []key.Ref{refs[1], refs[0]}
			case "non-matching key":
				boundKeys = refs[1:]
			case "empty key ID":
				boundKeys = []key.Ref{refs[0]}
				boundKeys[0].ID = ""
			case "DID without key":
				payload.Holder = &credential.KeyBinding{Method: credential.KeyBindingMethodDID, ID: "did:jwk:" + base64.RawURLEncoding.EncodeToString(refs[0].Public.JWK()), Public: refs[0].Public}
			case "bearer":
				payload.Holder = nil
			}
			raw := signedRaw(t, payload)
			event, err := w.Credentials().Import(t.Context(), raw, f.ID(), boundKeys...)
			if name == "no key" || name == "non-matching key" || name == "empty key ID" || name == "DID without key" {
				if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, credential.ErrKeyBinding) || event.ID != "" {
					t.Fatalf("Import = %+v, %v; want key-binding refusal", event, err)
				}
				stored, err := w.Credentials().List(t.Context())
				if err != nil || len(stored) != 0 {
					t.Fatalf("stored = %+v, %v; want no credential", stored, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			stored, err := w.Credentials().Get(t.Context(), event.ID)
			if err != nil {
				t.Fatal(err)
			}
			wantKey := ""
			if name == "matching key" {
				wantKey = refs[0].ID
			}
			if stored.BoundKey() != wantKey || string(stored.Record().Raw) != string(raw) || stored.Dataset() != credential.DatasetID(stored.ID()) || stored.Issuance().CredentialIssuer != "" {
				t.Fatalf("imported record = %+v; want key %q and digest Dataset", stored.Record(), wantKey)
			}
		})
	}
}

// corruptBoltBytes edits an existing fixture value without changing its page framing.
func corruptBoltBytes(t *testing.T, path string, needle []byte, detected func() bool) func() {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for start := 0; start < len(raw); {
		relative := bytes.Index(raw[start:], needle)
		if relative < 0 {
			break
		}
		offset := start + relative
		start = offset + len(needle)
		write := func(value byte) {
			file, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, err = file.WriteAt([]byte{value}, int64(offset))
			if err := errors.Join(err, file.Sync(), file.Close()); err != nil {
				t.Fatal(err)
			}
		}
		replacement := byte('x')
		if raw[offset] == replacement {
			replacement = 'y'
		}
		write(replacement)
		if detected() {
			return func() { write(raw[offset]) }
		}
		write(raw[offset])
	}
	t.Fatal("no live fixture value matched corruption")
	return nil
}

func TestMaintenanceRootCredentialEffects(t *testing.T) {
	o, _, _ := testOptions(t)
	path := filepath.Join(t.TempDir(), "store.db")
	repo, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := repo.Close(); err != nil {
			t.Error(err)
		}
	}()
	o.Repository = repo
	keys := &useCaseKeys{Store: o.Keys}
	o.Keys = keys
	a, refA := boundCredential(t, o, signedPayload{Name: "damaged"}, "damaged")
	b, refB := boundCredential(t, o, signedPayload{Name: "healthy"}, "healthy")
	record, err := repo.Get(t.Context(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	needle := []byte(`"Raw":"` + base64.StdEncoding.EncodeToString(record.Raw))
	restore := corruptBoltBytes(t, path, needle, func() bool { _, err := repo.Get(t.Context(), a.ID); return errors.Is(err, credential.ErrSchema) })
	defer restore()
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	before := keys.deleteCalls
	if got, err := w.Credentials().Get(t.Context(), a.ID); !errors.Is(err, credential.ErrSchema) || errors.Is(err, wallet.ErrNotFound) || got.Record().Raw != nil {
		t.Fatal(got, err)
	}
	if _, err := w.Credentials().Delete(t.Context(), a.ID); !errors.Is(err, credential.ErrSchema) || keys.deleteCalls != before {
		t.Fatal("corrupt target caused key deletion", err, keys.deleted)
	}
	if _, err := w.Credentials().Delete(t.Context(), b.ID); !errors.Is(err, credential.ErrSchema) {
		t.Fatal(err)
	}
	if _, err := o.Keys.Sign(t.Context(), refA.ID, refA.Algorithm, nil); err != nil {
		t.Fatal("damaged target key changed", err)
	}
	if _, err := o.Keys.Sign(t.Context(), refB.ID, refB.Algorithm, nil); err != nil || keys.deleteCalls != before {
		t.Fatal("failed full-state Delete affected the healthy key", err, keys.deleted)
	}
	if _, err := repo.Get(t.Context(), b.ID); err != nil {
		t.Fatal("failed full-state Delete removed record", err)
	}
}

func TestMaintenanceRepairRetainsSemanticErrors(t *testing.T) {
	for _, fault := range []string{"parse", "restore"} {
		t.Run(fault, func(t *testing.T) {
			o, f, r := testOptions(t)
			path := filepath.Join(t.TempDir(), "store.db")
			repo, err := bolt.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			o.Repository = repo
			c := seedCredential(t, o, f, r, signedPayload{Name: "semantic"})
			stored, err := repo.Get(t.Context(), c.ID())
			if err != nil {
				t.Fatal(err)
			}
			if fault == "restore" {
				stored.Verification.RawDigest = "different"
				if _, err := repo.Put(t.Context(), stored, stored.Version); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "parse" {
				f.refuse = "Parse"
			}
			beforeWallet, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := beforeWallet.Credentials().Get(t.Context(), c.ID()); err == nil {
				t.Fatal("semantic error fixture was accepted before corruption")
			}
			corruptBoltBytes(t, path, []byte(`"Raw":"`+base64.StdEncoding.EncodeToString(stored.Raw)), func() bool { _, err := repo.Get(t.Context(), c.ID()); return errors.Is(err, credential.ErrSchema) })
			if err := repo.Close(); err != nil {
				t.Fatal(err)
			}
			report, err := bolt.Inspect(path, filepath.Join(t.TempDir(), "incident"))
			if !errors.Is(err, credential.ErrSchema) || len(report.Repairable) != 1 {
				t.Fatal(report, err)
			}
			if _, err := bolt.Repair(path, report.Manifest, string(c.ID())); err != nil {
				t.Fatal(err)
			}
			if err := bolt.Verify(path); err != nil {
				t.Fatal(err)
			}
			repo, err = bolt.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := repo.Close(); err != nil {
					t.Error(err)
				}
			}()
			o.Repository = repo
			if fault == "parse" {
				f.refuse = "Parse"
			}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			got, err := w.Credentials().Get(t.Context(), c.ID())
			if err == nil || got.Record().Raw != nil {
				t.Fatal("exact-copy repair fabricated semantic acceptance", got, err)
			}
			if fault == "parse" && !errors.Is(err, credential.ErrRefused) {
				t.Fatal(err)
			}
			if fault == "restore" && !errors.Is(err, credential.ErrRawDigest) {
				t.Fatal(err)
			}
		})
	}
}
