package presentation_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/format"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"
)

func TestOID4VPWalletConstruction(t *testing.T) {
	f := newPresentationFixture(t)
	for name, w := range map[string]*wallet.Wallet{
		"constructed": f.w,
		"nil":         nil,
		"zero":        new(wallet.Wallet),
	} {
		t.Run(name, func(t *testing.T) {
			client, err := oid4vp.New(w, oid4vp.Options{HTTPClient: &http.Client{}})
			if w == f.w {
				if err != nil || client == nil {
					t.Fatalf("constructed wallet: client=%v err=%v", client, err)
				}
			} else if client != nil || !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("unconstructed wallet: client=%v err=%v, want nil and ErrConfig", client, err)
			}
		})
	}
}

func TestWalletUsesInjectedIDsForIssuanceAndPresentation(t *testing.T) {
	f := newPresentationFixture(t)
	options := f.options()
	ids := []string{"issuance-id", "session-id"}
	options.NewID = func() string {
		id := ids[0]
		ids = ids[1:]
		return id
	}
	w, err := wallet.New(options)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := w.Issuances().Begin("https://issuer.example", nil)
	if err != nil || issued.ID() != "issuance-id" {
		t.Fatalf("issuance ID from injected source: %v, %v", issued, err)
	}
	s, err := w.Presentations().BeginSession(t.Context(), presentationRequest("q"))
	if err != nil || s.ID() != "session-id" || len(ids) != 0 {
		t.Fatalf("session ID from injected source: %v, %v", s, err)
	}
}

type presentationFormat struct {
	inputs         []presentation.TokenInput
	signatures     [][]byte
	createError    error
	parseError     error
	hashAlgorithms []string
	algorithmCalls int
	beforeCreate   func()
}

func (*presentationFormat) ID() string { return "test" }

func (f *presentationFormat) TransactionDataHashAlgorithms() []string {
	f.algorithmCalls++
	return f.hashAlgorithms
}

func (f *presentationFormat) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	if f.parseError != nil {
		return credential.ParsedCredential{}, f.parseError
	}
	var value struct {
		Label  string
		Fields credential.ParsedCredential
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return credential.ParsedCredential{}, err
	}
	return credential.NewParsedCredential(raw, value.Fields)
}

func (*presentationFormat) VerifyProof(context.Context, []byte, []credential.ResolvedKeys, credential.VerificationTime) (credential.ProofVerification, error) {
	return credential.ProofVerification{}, errors.New("unexpected VerifyProof during presentation")
}

func (f *presentationFormat) CreatePresentation(ctx context.Context, in presentation.TokenInput, sign format.HolderSigner) (presentation.Presentation, error) {
	if f.beforeCreate != nil {
		f.beforeCreate()
	}
	f.inputs = append(f.inputs, in)
	if f.createError != nil {
		return presentation.Presentation{}, f.createError
	}
	if in.Holder != nil {
		if sign == nil {
			return presentation.Presentation{}, errors.New("key-bound presentation received no signer")
		}
		signature, err := sign(ctx, []byte("holder proof"))
		if err != nil {
			return presentation.Presentation{}, err
		}
		f.signatures = append(f.signatures, signature)
	}
	return presentation.Presentation{Token: json.RawMessage(`"presentation"`), Disclosed: in.Disclose, KeyBound: in.Holder != nil}, nil
}

type presentationFixture struct {
	w      *wallet.Wallet
	repo   *mem.Repository
	format *presentationFormat
	keys   *soft.Store
	ref    key.Ref
	policy credential.Policy
	now    time.Time
}

func newPresentationFixture(t *testing.T) *presentationFixture {
	t.Helper()
	f := &presentationFixture{repo: mem.New(), format: &presentationFormat{hashAlgorithms: []string{"sha-256", "sha-384", "sha-512"}}, keys: &soft.Store{}, now: fixture.Now}
	refs, err := f.keys.Generate(t.Context(), key.Spec{Count: 1, Algorithm: key.AlgorithmES256, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	f.ref = refs[0]
	f.policy = credential.Policy{Formats: []string{"test"}, SigningAlgorithms: []string{"ES256"}}
	w, err := wallet.New(f.options())
	if err != nil {
		t.Fatal(err)
	}
	f.w = w
	return f
}

func (f *presentationFixture) options() wallet.Options {
	return wallet.Options{
		Repository: f.repo, Formats: []wallet.Format{f.format}, Keys: f.keys,
		CredentialPolicy:   f.policy,
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}, AllowUnsignedDCAPI: true},
		Now:                func() time.Time { return f.now },
	}
}

func (f *presentationFixture) put(t *testing.T, dataset credential.DatasetID, label string, fields credential.ParsedCredential, last time.Time) credential.ID {
	t.Helper()
	return f.putWithAlgorithm(t, dataset, label, fields, last, "ES256")
}

func (f *presentationFixture) putWithAlgorithm(t *testing.T, dataset credential.DatasetID, label string, fields credential.ParsedCredential, last time.Time, algorithm string) credential.ID {
	t.Helper()
	fields.Format = "test"
	fields.KeyLocators = []credential.KeyLocator{{KeyID: "issuer-key"}}
	if fields.Claims == nil {
		fields.Claims = credential.Claims{"name": "Ada", "organization": "Example"}
	}
	raw, err := json.Marshal(struct {
		Label  string
		Fields credential.ParsedCredential
	}{label, fields})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := f.format.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	policy := f.policy.Clone()
	policy.Issuers = []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}
	expect := credential.Expectation{Dataset: dataset}
	if fields.KeyBinding != nil {
		expect.BoundKeys = []key.Ref{f.ref}
	}
	acceptedAt := f.now
	if !fields.Validity.NotAfter.IsZero() && !fields.Validity.NotAfter.After(acceptedAt) {
		acceptedAt = fields.Validity.NotAfter.Add(-time.Second)
	}
	var checks []credential.StatusCheck
	for _, ref := range fields.StatusReferences {
		checks = append(checks, credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: acceptedAt, ValidUntil: acceptedAt.Add(time.Hour)})
	}
	c, err := credential.Accept(parsed, credential.Verification{
		RawDigest: parsed.Digest(), Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"},
		KeyResolution: credential.KeyResolutionX5C, Algorithm: algorithm, At: acceptedAt,
	}, checks, policy, expect, acceptedAt, f.ref.Public)
	if err != nil {
		t.Fatal(err)
	}
	record := c.Record()
	record.LastPresentationPreparedAt = last
	if _, err := f.repo.Add(t.Context(), []credential.Record{record}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	return credential.ID(parsed.Digest())
}

func presentationRequest(ids ...string) presentation.Request {
	r := presentation.Request{Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example", Nonce: "nonce"}
	for _, id := range ids {
		r.Query.Credentials = append(r.Query.Credentials, presentation.CredentialQuery{ID: id, Format: "test"})
	}
	return r
}

func (f *presentationFixture) begin(t *testing.T, req presentation.Request) *presentation.Session {
	t.Helper()
	s, err := f.w.Presentations().BeginSession(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func approvePresentation(t *testing.T, s *presentation.Session, sels []presentation.Selection) {
	t.Helper()
	if err := s.Select(sels, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
}

func TestBeginOnePerDataset(t *testing.T) {
	for _, mode := range []string{"unused", "least recent", "ID tie"} {
		t.Run(mode, func(t *testing.T) {
			f := newPresentationFixture(t)
			last := []time.Time{f.now.Add(-time.Hour), f.now.Add(-2 * time.Hour), {}}
			if mode == "least recent" {
				last[2] = f.now.Add(-3 * time.Hour)
			}
			if mode == "ID tie" {
				last = []time.Time{{}, {}, {}}
			}
			ids := make([]credential.ID, 3)
			for i := range ids {
				ids[i] = f.put(t, "dataset", fmt.Sprintf("instance-%d", i), credential.ParsedCredential{}, last[i])
			}
			want := ids[2]
			if mode == "ID tie" {
				want = slices.Min(ids)
			}
			f.put(t, "expired", "expired", credential.ParsedCredential{Validity: credential.Validity{NotAfter: f.now.Add(-time.Hour)}}, time.Time{})
			revoked := f.put(t, "revoked", "revoked", credential.ParsedCredential{StatusReferences: []credential.StatusReference{{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example", Size: 1}}}, time.Time{})
			record, err := f.repo.Get(t.Context(), revoked)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := f.format.Parse(t.Context(), record.Raw)
			if err != nil {
				t.Fatal(err)
			}
			record.StatusChecks = []credential.StatusCheck{{Reference: parsed.StatusReferences[0], Meaning: credential.MeaningRevoked, CheckedAt: f.now}}
			if _, err := f.repo.Put(t.Context(), record, record.Version); err != nil {
				t.Fatal(err)
			}
			s := f.begin(t, presentationRequest("q"))
			answers := s.Matches().Queries[0].Answers
			if len(answers) != 1 || answers[0].CredentialID != want {
				t.Fatalf("Begin answers = %+v, want only %s", answers, want)
			}
			next := f.begin(t, presentationRequest("q"))
			if s.ID() == "" || s.ID() == next.ID() {
				t.Fatalf("session IDs = %q, %q, want distinct random IDs", s.ID(), next.ID())
			}
		})
	}
}

func TestVerifierIssuerAlgorithmFiltersBeforeDatasetPick(t *testing.T) {
	f := newPresentationFixture(t)
	f.policy.SigningAlgorithms = []string{"ES256", "ES384"}
	w, err := wallet.New(f.options())
	if err != nil {
		t.Fatal(err)
	}
	f.w = w
	f.putWithAlgorithm(t, "dataset", "unused", credential.ParsedCredential{}, time.Time{}, "ES384")
	compatible := f.put(t, "dataset", "previously presented", credential.ParsedCredential{}, f.now.Add(-time.Hour))
	req := presentationRequest("q")
	req.IssuerAlgorithms = map[string][]string{"test": {"ES256"}}
	answers := f.begin(t, req).Matches().Queries[0].Answers
	if len(answers) != 1 || answers[0].CredentialID != compatible {
		t.Fatalf("answers = %+v, want %s", answers, compatible)
	}
}

func TestPresentationRotatesMatchingInstancesPerQuery(t *testing.T) {
	f := newPresentationFixture(t)
	unused := f.put(t, "dataset", "name only", credential.ParsedCredential{
		Claims: credential.Claims{"name": "Ada"},
	}, time.Time{})
	name, org, role := credential.ClaimPath{"name"}, credential.ClaimPath{"organization"}, credential.ClaimPath{"role"}
	presented := f.put(t, "dataset", "organization", credential.ParsedCredential{
		Claims:     credential.Claims{"name": "Ada", "organization": "Example", "role": "Engineer"},
		Disclosure: credential.Disclosure{Selectable: true, Items: []credential.DisclosableClaim{{Path: name}, {Path: org}, {Path: role}}},
	}, f.now.Add(-time.Hour))
	req := presentationRequest("organization", "name")
	req.Query.Credentials[0].Claims = []presentation.ClaimsQuery{{ID: "org", Path: org}, {ID: "role", Path: role}}
	req.Query.Credentials[0].ClaimSets = [][]string{{"org"}, {"org", "role"}}
	req.Query.Credentials[1].Claims = []presentation.ClaimsQuery{{Path: name}}
	req.Query.CredentialSets = []presentation.CredentialSetQuery{{Required: true, Options: [][]string{{"organization"}, {"name"}, {"organization", "name"}}}}
	s := f.begin(t, req)
	m := s.Matches()
	wantOrg := []presentation.Answer{
		{CredentialID: presented, Disclose: []credential.ClaimPath{org}},
		{CredentialID: presented, Disclose: []credential.ClaimPath{org, role}},
	}
	if !reflect.DeepEqual(m.Queries[0].Answers, wantOrg) {
		t.Fatalf("organization answers = %+v, want %+v", m.Queries[0].Answers, wantOrg)
	}
	if a := m.Queries[1].Answers; len(a) != 1 || a[0].CredentialID != unused {
		t.Fatalf("name answers = %+v, want only %s", a, unused)
	}
	if !slices.Equal(m.Sets[0].Options, []int{0, 1, 2}) {
		t.Fatalf("set options = %v, want [0 1 2]", m.Sets[0].Options)
	}
	for _, answer := range wantOrg {
		sels := []presentation.Selection{
			{QueryID: "organization", CredentialID: presented, Disclose: answer.Disclose},
			{QueryID: "name", CredentialID: presented, Disclose: []credential.ClaimPath{name}},
		}
		if err := s.Select(sels, []int{2}); !errors.Is(err, presentation.ErrUnsatisfied) {
			t.Fatalf("selected organization instance for name query: %v", err)
		}
		sels[1] = presentation.Selection{QueryID: "name", CredentialID: unused}
		if err := s.Select(sels, []int{2}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPresentationRotationProperty(t *testing.T) {
	rapid.Check(t, func(r *rapid.T) {
		f := newPresentationFixture(t)
		req := presentationRequest("q")
		req.Query.Credentials[0].Claims = []presentation.ClaimsQuery{{Path: credential.ClaimPath{"organization"}}}
		labels := rapid.SliceOfNDistinct(rapid.StringMatching(`[a-z]{1,10}`), 6, 6, func(s string) string { return s }).Draw(r, "instance labels")
		winnerTime := time.Time{}
		if rapid.Bool().Draw(r, "all matching credentials previously presented") {
			winnerTime = f.now.Add(-2 * time.Hour)
		}
		f.put(t, "dataset", labels[0], credential.ParsedCredential{Claims: credential.Claims{"name": "Ada"}}, time.Time{})
		f.put(t, "dataset", labels[1], credential.ParsedCredential{Validity: credential.Validity{NotAfter: f.now.Add(-time.Hour)}}, time.Time{})
		f.put(t, "dataset", labels[2], credential.ParsedCredential{}, f.now.Add(-time.Hour))
		f.put(t, "dataset", labels[3], credential.ParsedCredential{}, f.now)
		a := f.put(t, "dataset", labels[4], credential.ParsedCredential{}, winnerTime)
		b := f.put(t, "dataset", labels[5], credential.ParsedCredential{}, winnerTime)
		want := min(a, b)
		if answers := f.begin(t, req).Matches().Queries[0].Answers; len(answers) != 1 || answers[0].CredentialID != want {
			r.Fatalf("answers = %+v, want only %s (tie with %s and %s)", answers, want, a, b)
		}
	})
}

func TestPresentOnlyApproved(t *testing.T) {
	for _, state := range []string{"nil", "zero", "open", "selected", "approved", "closed"} {
		t.Run(state, func(t *testing.T) {
			f := newPresentationFixture(t)
			id := f.put(t, "dataset", "one", credential.ParsedCredential{}, time.Time{})
			s := f.begin(t, presentationRequest("q"))
			switch state {
			case "nil":
				s = nil
			case "zero":
				s = &presentation.Session{}
			case "selected", "approved", "closed":
				if err := s.Select([]presentation.Selection{{QueryID: "q", CredentialID: id}}, nil); err != nil {
					t.Fatal(err)
				}
				if state != "selected" {
					if err := s.Approve(s.Snapshot().Version); err != nil {
						t.Fatal(err)
					}
				}
				if state == "closed" {
					if _, err := s.Complete(presentation.OutcomeUndelivered); err != nil {
						t.Fatal(err)
					}
				}
			}
			out, err := f.w.Presentations().CreateTokens(t.Context(), s)
			if state == "approved" {
				if err != nil || len(out) != 1 || len(f.format.inputs) != 1 || len(out[0].Token) == 0 {
					t.Fatalf("approved Present = %+v, %v, calls %d", out, err, len(f.format.inputs))
				}
			} else if !errors.Is(err, presentation.ErrState) || out != nil || len(f.format.inputs) != 0 {
				t.Fatalf("Present in %s = %+v, %v, calls %d", state, out, err, len(f.format.inputs))
			}
		})
	}
}

func TestAlwaysKeyBinding(t *testing.T) {
	for _, always := range []bool{false, true} {
		for _, bound := range []bool{false, true} {
			t.Run(fmt.Sprintf("always=%v/bound=%v", always, bound), func(t *testing.T) {
				f := newPresentationFixture(t)
				fields := credential.ParsedCredential{}
				if bound {
					fields.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: f.ref.Public}
				}
				id := f.put(t, "dataset", "credential", fields, time.Time{})
				o := f.options()
				o.PresentationPolicy.AlwaysKeyBinding = always
				var err error
				f.w, err = wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				session := f.begin(t, presentationRequest("identity"))
				approvePresentation(t, session, []presentation.Selection{{QueryID: "identity", CredentialID: id}})
				out, err := f.w.Presentations().CreateTokens(t.Context(), session)
				if err != nil || len(out) != 1 || out[0].KeyBound != (always && bound) || (f.format.inputs[0].Holder != nil) != (always && bound) {
					t.Fatalf("always=%v bound=%v: output=%+v err=%v", always, bound, out, err)
				}
			})
		}
	}
}

func TestTokenInputPerQuery(t *testing.T) {
	for _, method := range []credential.KeyBindingMethod{credential.KeyBindingMethodJWK, credential.KeyBindingMethodDID} {
		t.Run(fmt.Sprint(method), func(t *testing.T) {
			f := newPresentationFixture(t)
			constructions := 1
			holderID := "did:jwk:" + base64.RawURLEncoding.EncodeToString(f.ref.Public.JWK()) + "#0"
			if method == credential.KeyBindingMethodDID {
				resolver, err := did.New(did.Options{Methods: []string{"jwk"}})
				if err != nil {
					t.Fatal(err)
				}
				f.policy.DIDMethods = []string{"jwk"}
				options := f.options()
				options.KeyResolvers = []trust.KeyResolver{resolver}
				constructions++
				f.w, err = wallet.New(options)
				if err != nil {
					t.Fatal(err)
				}
			}
			fields := credential.ParsedCredential{
				KeyBinding: &credential.KeyBinding{Method: method, ID: holderID, Public: f.ref.Public},
				Disclosure: credential.Disclosure{
					Selectable: true,
					Items:      []credential.DisclosableClaim{{Path: credential.ClaimPath{"name"}, Requires: []credential.ClaimPath{{"organization"}}}},
					Mandatory:  []credential.ClaimPath{{"organization"}},
				},
			}
			id := f.put(t, "dataset", "bound", fields, time.Time{})
			r := presentationRequest("first", "second")
			r.Verifier.Authentications = []presentation.Authentication{{Prefix: presentation.PrefixX509Hash, ClientID: "x509_hash:verifier"}}
			r.Algorithms = map[string][]string{"test": {"ES256"}, "other": {"EdDSA"}}
			for i := range r.Query.Credentials {
				r.Query.Credentials[i].RequireKeyBinding = true
				r.Query.Credentials[i].Claims = []presentation.ClaimsQuery{{Path: credential.ClaimPath{"name"}}}
			}
			r.TransactionData = []presentation.TransactionData{
				{Type: "payment", CredentialIDs: []string{"first"}, Encoded: "Zmlyc3Q", HashAlgorithms: []string{"sha-256"}},
				{Type: "payment", CredentialIDs: []string{"second"}, Encoded: "c2Vjb25k", HashAlgorithms: []string{"sha-384"}},
			}
			f.format.hashAlgorithms[0] = "sha-1"
			s := f.begin(t, r)
			approvePresentation(t, s, []presentation.Selection{
				{QueryID: "first", CredentialID: id, Disclose: []credential.ClaimPath{{"name"}}, TransactionData: []int{0}},
				{QueryID: "second", CredentialID: id, Disclose: []credential.ClaimPath{{"name"}}, TransactionData: []int{1}},
			})
			out, err := f.w.Presentations().CreateTokens(t.Context(), s)
			if err != nil {
				t.Fatal(err)
			}
			if len(out) != 2 || len(f.format.inputs) != 2 {
				t.Fatalf("Present count = %d, calls = %d, want 2", len(out), len(f.format.inputs))
			}
			if f.format.algorithmCalls != constructions {
				t.Fatalf("format capability read %d times across %d constructions, want once per construction", f.format.algorithmCalls, constructions)
			}
			stored, err := f.repo.Get(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			expectedPublic := f.ref.Public
			if method == credential.KeyBindingMethodDID {
				normalized, err := credential.NormalizeHolderPublic(&f.ref.Public)
				if err != nil {
					t.Fatal(err)
				}
				if stored.HolderPublic == nil || !bytes.Equal(stored.HolderPublic.JWK(), normalized.JWK()) {
					t.Fatal("stored DID holder differs from full normalized admission public")
				}
				expectedPublic = *stored.HolderPublic
			}
			for i, in := range f.format.inputs {
				if !in.Now.Equal(f.now) {
					t.Errorf("input %d presentation time = %v, want %v", i, in.Now, f.now)
				}
				wantMethod := ""
				if method == credential.KeyBindingMethodDID {
					wantMethod = holderID
				}
				if !bytes.Equal(in.Raw, stored.Raw) || in.Holder == nil || in.Holder.ID != f.ref.ID || in.Holder.Algorithm != f.ref.Algorithm || !reflect.DeepEqual(in.Holder.Public, expectedPublic) || !bytes.Equal(in.Holder.Public.JWK(), expectedPublic.JWK()) || in.HolderMethod != wantMethod || f.ref.VerifySignature([]byte("holder proof"), f.format.signatures[i]) != nil {
					t.Errorf("input %d holder/raw/store differs from historical identity or exact request binding", i)
				}
				if !reflect.DeepEqual(in.Disclose, []credential.ClaimPath{{"name"}, {"organization"}}) {
					t.Errorf("input %d disclosure = %v, want closure including mandatory organization", i, in.Disclose)
				}
				if in.Audience != "origin:https://verifier.example" || in.Nonce != "nonce" || !slices.Equal(in.Algorithms, []string{"ES256"}) || !reflect.DeepEqual(in.TransactionData, r.TransactionData[i:i+1]) || in.TransactionDataAlgorithm != r.TransactionData[i].HashAlgorithms[0] {
					t.Errorf("input %d request binding = %+v", i, in)
				}
				if out[i].QueryID != r.Query.Credentials[i].ID || out[i].CredentialID != id || !out[i].KeyBound || !reflect.DeepEqual(out[i].Disclosed, in.Disclose) {
					t.Errorf("presentation %d = %+v", i, out[i])
				}
			}
			event, err := s.Complete(presentation.OutcomeDelivered)
			if err != nil || event == nil || event.SessionID != s.ID() || event.VerifierID != "x509_hash:verifier" || !slices.Equal(event.CredentialIDs, []credential.ID{id}) {
				t.Fatalf("Complete event = %+v, %v", event, err)
			}
		})
	}
}

func TestPreparationTimeAffectsNextSelection(t *testing.T) {
	f := newPresentationFixture(t)
	ids := []credential.ID{
		f.put(t, "dataset", "first", credential.ParsedCredential{}, time.Time{}),
		f.put(t, "dataset", "second", credential.ParsedCredential{}, time.Time{}),
	}
	s := f.begin(t, presentationRequest("q"))
	first := s.Matches().Queries[0].Answers[0].CredentialID
	approvePresentation(t, s, []presentation.Selection{{QueryID: "q", CredentialID: first}})
	if _, err := f.w.Presentations().CreateTokens(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	record, err := f.repo.Get(t.Context(), first)
	if err != nil || !record.LastPresentationPreparedAt.Equal(f.now) {
		t.Fatalf("LastPresentationPreparedAt = %s, %v, want %s", record.LastPresentationPreparedAt, err, f.now)
	}
	want := ids[0]
	if first == want {
		want = ids[1]
	}
	if next := f.begin(t, presentationRequest("q")).Matches().Queries[0].Answers[0].CredentialID; next != want {
		t.Fatalf("next Pick = %s, want unused %s", next, want)
	}
}

func TestPresentRequiresKeyStore(t *testing.T) {
	f := newPresentationFixture(t)
	id := f.put(t, "dataset", "bound", credential.ParsedCredential{
		KeyBinding: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: f.ref.Public},
	}, time.Time{})
	r := presentationRequest("q")
	r.Query.Credentials[0].RequireKeyBinding = true
	s := f.begin(t, r)
	approvePresentation(t, s, []presentation.Selection{{QueryID: "q", CredentialID: id}})
	o := f.options()
	o.Keys = nil
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.Presentations().CreateTokens(t.Context(), s)
	if !errors.Is(err, wallet.ErrConfig) || out != nil || len(f.format.inputs) != 0 {
		t.Fatalf("Present without key store = %+v, %v, calls %d", out, err, len(f.format.inputs))
	}
}

type unexpectedPresentationStatus struct{}

func (unexpectedPresentationStatus) Mechanism() credential.StatusMechanism {
	return credential.StatusMechanismTokenStatusList
}

func (unexpectedPresentationStatus) Resolve(context.Context, string, func() credential.VerificationTime, []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
	return nil, errors.New("unexpected status fetch during presentation")
}

func TestPresentRechecksBeforeEffects(t *testing.T) {
	for _, reason := range []error{credential.ErrExpired, credential.ErrNotYetValid, credential.ErrRevoked, credential.ErrSuspended, credential.ErrUnchecked, wallet.ErrNotFound} {
		t.Run(reason.Error(), func(t *testing.T) {
			f := newPresentationFixture(t)
			o := f.options()
			o.CredentialPolicy.Status.RefuseUnchecked = true
			o.Status = []wallet.StatusResolver{unexpectedPresentationStatus{}}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			f.w = w
			first := f.put(t, "first", "first", credential.ParsedCredential{}, time.Time{})
			second := f.put(t, "second", "second", credential.ParsedCredential{
				Validity:         credential.Validity{NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(time.Hour)},
				StatusReferences: []credential.StatusReference{{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example", Size: 1}},
			}, time.Time{})
			s := f.begin(t, presentationRequest("first", "second"))
			approvePresentation(t, s, []presentation.Selection{{QueryID: "first", CredentialID: first}, {QueryID: "second", CredentialID: second}})
			record, err := f.repo.Get(t.Context(), second)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case errors.Is(reason, credential.ErrExpired):
				f.now = f.now.Add(2 * time.Hour)
			case errors.Is(reason, credential.ErrNotYetValid):
				f.now = f.now.Add(-2 * time.Hour)
			case errors.Is(reason, credential.ErrRevoked), errors.Is(reason, credential.ErrSuspended):
				record.StatusChecks[0].Meaning = credential.MeaningRevoked
				if errors.Is(reason, credential.ErrSuspended) {
					record.StatusChecks[0].Meaning = credential.MeaningSuspended
				}
				if _, err := f.repo.Put(t.Context(), record, record.Version); err != nil {
					t.Fatal(err)
				}
			case errors.Is(reason, credential.ErrUnchecked):
				record.StatusChecks = nil
				if _, err := f.repo.Put(t.Context(), record, record.Version); err != nil {
					t.Fatal(err)
				}
			case errors.Is(reason, wallet.ErrNotFound):
				if err := f.repo.Delete(t.Context(), second, record.Version); err != nil {
					t.Fatal(err)
				}
			}
			before, err := f.repo.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			out, err := f.w.Presentations().CreateTokens(t.Context(), s)
			if !errors.Is(err, reason) || errors.Is(err, credential.ErrRefused) || out != nil || len(f.format.inputs) != 0 {
				t.Fatalf("Present = %+v, %v, calls %d; want %v and no effects", out, err, len(f.format.inputs), reason)
			}
			after, err := f.repo.List(t.Context())
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("refused Present changed records: before %+v, after %+v, err %v", before, after, err)
			}
		})
	}
}

func TestPresentRestoredRecordMatchesSelection(t *testing.T) {
	for _, tt := range []struct {
		name        string
		keyBinding  bool
		differentID bool
	}{
		{"different ID with key binding", true, true},
		{"different ID without key binding", false, true},
		{"missing bound key", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newPresentationFixture(t)
			first := f.put(t, "first", "first", credential.ParsedCredential{}, time.Time{})
			fields := credential.ParsedCredential{}
			if tt.keyBinding {
				fields.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: f.ref.Public}
			}
			second := f.put(t, "second", "second", fields, time.Time{})
			req := presentationRequest("first", "second")
			req.Query.Credentials[1].RequireKeyBinding = tt.keyBinding
			s := f.begin(t, req)
			approvePresentation(t, s, []presentation.Selection{{QueryID: "first", CredentialID: first}, {QueryID: "second", CredentialID: second}})
			repo := &presentationRepository{Repository: f.repo}
			record, err := f.repo.Get(t.Context(), second)
			if err != nil {
				t.Fatal(err)
			}
			if tt.differentID {
				otherFixture := *f
				otherFixture.repo = mem.New()
				other := otherFixture.put(t, "other", "other", fields, time.Time{})
				record, err = otherFixture.repo.Get(t.Context(), other)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				record.BoundKey = ""
			}
			repo.getRecords = map[credential.ID]credential.Record{second: record}
			o := f.options()
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			before, err := f.repo.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			out, err := w.Presentations().CreateTokens(t.Context(), s)
			if !errors.Is(err, credential.ErrMalformed) || out != nil || len(f.format.inputs) != 0 || repo.puts != 0 {
				t.Fatalf("Present = %+v, %v, format calls %d, puts %d; want ErrMalformed and no effects", out, err, len(f.format.inputs), repo.puts)
			}
			for _, part := range []string{"second", string(second), record.Verification.RawDigest} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("Present error = %v, want query and credential IDs including %q", err, part)
				}
			}
			after, err := f.repo.List(t.Context())
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("refused Present changed records: before %+v, after %+v, err %v", before, after, err)
			}
		})
	}
}

type presentationRepository struct {
	wallet.Repository
	listError  error
	getError   error
	getRecords map[credential.ID]credential.Record
	putError   error
	conflicts  int
	replace    bool
	cancel     context.CancelFunc
	puts       int
	beforePut  func(context.Context, credential.Record) error
}

func (r *presentationRepository) List(ctx context.Context) ([]credential.Record, error) {
	if r.listError != nil {
		return nil, r.listError
	}
	records, err := r.Repository.List(ctx)
	for i, record := range records {
		if replacement, ok := r.getRecords[credential.ID(record.Verification.RawDigest)]; ok {
			records[i] = replacement
		}
	}
	return records, err
}

func (r *presentationRepository) Get(ctx context.Context, id credential.ID) (credential.Record, error) {
	if r.getError != nil {
		return credential.Record{}, r.getError
	}
	if record, ok := r.getRecords[id]; ok {
		return record, nil
	}
	return r.Repository.Get(ctx, id)
}

func (r *presentationRepository) Put(ctx context.Context, record credential.Record, expect uint64) (uint64, error) {
	r.puts++
	if r.beforePut != nil {
		if err := r.beforePut(ctx, record); err != nil {
			return 0, err
		}
	}
	if r.putError != nil {
		return 0, r.putError
	}
	if r.replace {
		r.replace = false
		id := credential.IDFromRaw(record.Raw)
		current, err := r.Repository.Get(ctx, id)
		if err != nil {
			return 0, err
		}
		if err := r.Repository.Delete(ctx, id, current.AddedVersion); err != nil {
			return 0, err
		}
		if _, err := r.Repository.Add(ctx, []credential.Record{current}, storage.GrantWrite{}, ""); err != nil {
			return 0, err
		}
	}
	if r.conflicts > 0 {
		r.conflicts--
		current, err := r.Repository.Get(ctx, credential.ID(record.Verification.RawDigest))
		if err != nil {
			return 0, err
		}
		current.Issuance.Display = []credential.Display{{Name: "updated concurrently"}}
		if _, err := r.Repository.Put(ctx, current, current.Version); err != nil {
			return 0, err
		}
		if r.conflicts == 0 && r.cancel != nil {
			r.cancel()
		}
		return 0, wallet.ErrConflict
	}
	if r.cancel != nil {
		return 0, errors.New("Put after cancellation")
	}
	return r.Repository.Put(ctx, record, expect)
}

func TestPresentationStatusChangeDuringWrites(t *testing.T) {
	for _, tc := range []struct {
		name   string
		multi  bool
		change string
		want   error
	}{
		{name: "revoked during own write", change: "revoke", want: credential.ErrRevoked},
		{name: "revoked during another write", multi: true, change: "revoke", want: credential.ErrRevoked},
		{name: "earlier version changed", multi: true, change: "display", want: presentation.ErrStale},
		{name: "issuer proof no longer matches", change: "algorithm", want: credential.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPresentationFixture(t)
			ref := credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://status.example/list", Purpose: "revocation", Size: 1}
			first := f.put(t, "first", "one", credential.ParsedCredential{StatusReferences: []credential.StatusReference{ref}}, time.Time{})
			req := presentationRequest("q1")
			selections := []presentation.Selection{{QueryID: "q1", CredentialID: first}}
			during := first
			if tc.multi {
				during = f.put(t, "second", "two", credential.ParsedCredential{}, time.Time{})
				req = presentationRequest("q1", "q2")
				selections = append(selections, presentation.Selection{QueryID: "q2", CredentialID: during})
			}
			if tc.change == "algorithm" {
				req.IssuerAlgorithms = map[string][]string{"test": {"ES256"}}
			}
			s := f.begin(t, req)
			approvePresentation(t, s, selections)
			repo := &presentationRepository{Repository: f.repo}
			repo.beforePut = func(ctx context.Context, candidate credential.Record) error {
				if credential.IDFromRaw(candidate.Raw) != during {
					return nil
				}
				repo.beforePut = nil
				current, err := f.repo.Get(ctx, first)
				if err != nil {
					return err
				}
				switch tc.change {
				case "revoke":
					current.StatusChecks[0].Meaning, current.StatusChecks[0].Final = credential.MeaningRevoked, true
				case "display":
					current.Issuance.Display = []credential.Display{{Name: "metadata changed after writing"}}
				case "algorithm":
					current.Verification.Algorithm = "ES384"
				}
				_, err = f.repo.Put(ctx, current, current.Version)
				return err
			}
			o := f.options()
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			out, err := w.Presentations().CreateTokens(t.Context(), s)
			if out != nil || !errors.Is(err, tc.want) {
				t.Fatalf("tokens = %d, err = %v, want %v", len(out), err, tc.want)
			}
			record, err := f.repo.Get(t.Context(), first)
			if err != nil {
				t.Fatal(err)
			}
			if tc.change == "revoke" && record.StatusChecks[0].Meaning != credential.MeaningRevoked {
				t.Fatal("lost the concurrent revocation")
			}
			if tc.multi != !record.LastPresentationPreparedAt.IsZero() {
				t.Fatalf("unexpected presentation time %v", record.LastPresentationPreparedAt)
			}
		})
	}
}

func TestPresentationExpiresDuringAssembly(t *testing.T) {
	f := newPresentationFixture(t)
	expiry := f.now.Add(time.Minute)
	id := f.put(t, "dataset", "one", credential.ParsedCredential{Validity: credential.Validity{NotAfter: expiry}}, time.Time{})
	s := f.begin(t, presentationRequest("q"))
	approvePresentation(t, s, []presentation.Selection{{QueryID: "q", CredentialID: id}})
	f.format.beforeCreate = func() { f.now = expiry }
	out, err := f.w.Presentations().CreateTokens(t.Context(), s)
	if out != nil || !errors.Is(err, credential.ErrExpired) {
		t.Fatalf("tokens = %d, err = %v, want expiry", len(out), err)
	}
	record, err := f.repo.Get(t.Context(), id)
	if err != nil || !record.LastPresentationPreparedAt.IsZero() {
		t.Fatalf("preparation was recorded for an expired credential: %v, %v", record.LastPresentationPreparedAt, err)
	}
}

func TestPresentationSigningDefersKeyCleanup(t *testing.T) {
	f := newPresentationFixture(t)
	id := f.put(t, "dataset", "bound", credential.ParsedCredential{
		KeyBinding: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: f.ref.Public},
	}, time.Time{})
	r := presentationRequest("q")
	r.Query.Credentials[0].RequireKeyBinding = true
	s := f.begin(t, r)
	approvePresentation(t, s, []presentation.Selection{{QueryID: "q", CredentialID: id}})
	var deleted credential.DeletionEvent
	var deleteErr, reconcileErr, signErr, getErr, queueErr error
	var retired []string
	f.format.beforeCreate = func() {
		// The presentation holds the key's use reservation here.
		deleted, deleteErr = f.w.Credentials().Delete(t.Context(), id)
		_, getErr = f.repo.Get(t.Context(), id)
		reconcileErr = f.w.ReconcileKeyCleanup(t.Context())
		_, signErr = f.keys.Sign(t.Context(), f.ref.ID, f.ref.Algorithm, []byte("reserved"))
		retired, queueErr = f.repo.ListPendingKeyDeletions(t.Context())
	}
	out, err := f.w.Presentations().CreateTokens(t.Context(), s)
	if deleteErr != nil || deleted.ID != id || !errors.Is(getErr, wallet.ErrNotFound) {
		t.Fatalf("logical deletion during signing = %+v, %v; record %v", deleted, deleteErr, getErr)
	}
	if !errors.Is(reconcileErr, wallet.ErrConflict) || signErr != nil || queueErr != nil || !slices.Equal(retired, []string{f.ref.ID}) {
		t.Fatalf("reconciliation during signing = %v; key %v; pending deletions %v, %v", reconcileErr, signErr, retired, queueErr)
	}
	if !errors.Is(err, wallet.ErrNotFound) || len(out) != 0 {
		t.Fatalf("presentation of a deleted credential = %v, results=%d", err, len(out))
	}
	if err := f.w.ReconcileKeyCleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	remaining, err := f.repo.ListPendingKeyDeletions(t.Context())
	if err != nil || len(remaining) != 0 {
		t.Fatalf("pending deletions after release = %v, %v", remaining, err)
	}
	if _, err := f.keys.Sign(t.Context(), f.ref.ID, f.ref.Algorithm, nil); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("key after reconciliation = %v", err)
	}
}

func TestPresentationRecordsCredentialOnceForTwoQueries(t *testing.T) {
	f := newPresentationFixture(t)
	id := f.put(t, "dataset", "one", credential.ParsedCredential{}, time.Time{})
	s := f.begin(t, presentationRequest("q1", "q2"))
	approvePresentation(t, s, []presentation.Selection{{QueryID: "q1", CredentialID: id}, {QueryID: "q2", CredentialID: id}})
	repo := &presentationRepository{Repository: f.repo}
	o := f.options()
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.Presentations().CreateTokens(t.Context(), s)
	if err != nil || len(out) != 2 || out[0].QueryID != "q1" || out[1].QueryID != "q2" || repo.puts != 1 {
		t.Fatalf("Present = %+v, %v, writes = %d", out, err, repo.puts)
	}
}

func TestPresentWritesBeforeReturning(t *testing.T) {
	for _, mode := range []string{"retry preserves concurrent write", "readmitted credential", "storage failure", "conflict cancelled"} {
		t.Run(mode, func(t *testing.T) {
			f := newPresentationFixture(t)
			id := f.put(t, "dataset", "one", credential.ParsedCredential{}, time.Time{})
			s := f.begin(t, presentationRequest("q"))
			approvePresentation(t, s, []presentation.Selection{{QueryID: "q", CredentialID: id}})
			repo := &presentationRepository{Repository: f.repo}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "retry preserves concurrent write":
				repo.conflicts = 1
			case "readmitted credential":
				repo.replace = true
			case "storage failure":
				repo.putError = fmt.Errorf("storage: %w", wallet.ErrUnavailable)
			case "conflict cancelled":
				repo.conflicts, repo.cancel = 5, cancel
			}
			o := f.options()
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			out, err := w.Presentations().CreateTokens(ctx, s)
			if len(f.format.inputs) != 1 {
				t.Fatalf("Format calls = %d, want 1 despite storage retries", len(f.format.inputs))
			}
			if mode == "retry preserves concurrent write" {
				record, getErr := f.repo.Get(t.Context(), id)
				if err != nil || getErr != nil || len(out) != 1 || !record.LastPresentationPreparedAt.Equal(f.now) || len(record.Issuance.Display) != 1 || record.Issuance.Display[0].Name != "updated concurrently" {
					t.Fatalf("Present = %+v, %v; record %+v, %v", out, err, record, getErr)
				}
			} else if mode == "readmitted credential" {
				record, getErr := f.repo.Get(t.Context(), id)
				if !errors.Is(err, presentation.ErrStale) || out != nil || getErr != nil || !record.LastPresentationPreparedAt.IsZero() {
					t.Fatalf("readmitted credential: out=%+v err=%v last=%v getErr=%v", out, err, record.LastPresentationPreparedAt, getErr)
				}
			} else if mode == "storage failure" {
				if !errors.Is(err, repo.putError) || !errors.Is(err, wallet.ErrUnavailable) || out != nil {
					t.Fatalf("failed storage returned presentations: %+v, %v", out, err)
				}
			} else if !errors.Is(err, wallet.ErrConflict) || !errors.Is(err, context.Canceled) || repo.puts != 5 || out != nil {
				t.Fatalf("conflict cancellation returned %+v, %v after %d Puts", out, err, repo.puts)
			}
		})
	}
}

func TestPresentationErrorsKeepCause(t *testing.T) {
	for _, operation := range []string{"list", "get", "parse", "restore", "digest", "present"} {
		t.Run(operation, func(t *testing.T) {
			f := newPresentationFixture(t)
			id := f.put(t, "dataset", "one", credential.ParsedCredential{}, time.Time{})
			s := f.begin(t, presentationRequest("q"))
			approvePresentation(t, s, []presentation.Selection{{QueryID: "q", CredentialID: id}})
			repo := &presentationRepository{Repository: f.repo}
			cause := errors.New("boundary failure")
			switch operation {
			case "list":
				repo.listError = cause
			case "get":
				repo.getError = cause
			case "parse":
				f.format.parseError = cause
			case "restore", "digest":
				cause = credential.ErrSchema
				record, err := f.repo.Get(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				if operation == "restore" {
					record.Schema = "2.0.0"
				} else {
					cause = credential.ErrRawDigest
					record.Verification.RawDigest = "corrupted digest"
				}
				repo.getRecords = map[credential.ID]credential.Record{id: record}
			case "present":
				cause = fmt.Errorf("signer: %w", key.ErrCancelled)
				f.format.createError = cause
			}
			o := f.options()
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			if operation != "get" && operation != "present" {
				if _, err := w.Presentations().BeginSession(t.Context(), presentationRequest("q")); !errors.Is(err, cause) {
					t.Fatalf("Begin error = %v, want cause %v", err, cause)
				} else if operation != "list" && !strings.Contains(err.Error(), string(id)) {
					t.Fatalf("Begin error = %v, want record ID %s", err, id)
				}
			}
			if operation != "list" {
				out, err := w.Presentations().CreateTokens(t.Context(), s)
				if !errors.Is(err, cause) || out != nil {
					t.Fatalf("Present = %+v, %v, want cause %v", out, err, cause)
				}
			}
		})
	}
}

type pausedPresentationFormat struct {
	*presentationFormat
	entered chan struct{}
	resume  chan struct{}
}

func (f pausedPresentationFormat) CreatePresentation(ctx context.Context, in presentation.TokenInput, sign format.HolderSigner) (presentation.Presentation, error) {
	close(f.entered)
	select {
	case <-f.resume:
		return f.presentationFormat.CreatePresentation(ctx, in, sign)
	case <-ctx.Done():
		return presentation.Presentation{}, ctx.Err()
	}
}

func TestPreparationTimeDoesNotRegress(t *testing.T) {
	f := newPresentationFixture(t)
	id := f.put(t, "dataset", "one", credential.ParsedCredential{}, time.Time{})
	paused := pausedPresentationFormat{presentationFormat: &presentationFormat{}, entered: make(chan struct{}), resume: make(chan struct{})}
	older := f.options()
	older.Now = func() time.Time { return fixture.Now }
	older.Formats = []wallet.Format{paused}
	w1, err := wallet.New(older)
	if err != nil {
		t.Fatal(err)
	}
	newer := f.options()
	newer.Now = func() time.Time { return fixture.Now.Add(time.Minute) }
	w2, err := wallet.New(newer)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := w1.Presentations().BeginSession(t.Context(), presentationRequest("q"))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := w2.Presentations().BeginSession(t.Context(), presentationRequest("q"))
	if err != nil {
		t.Fatal(err)
	}
	selection := []presentation.Selection{{QueryID: "q", CredentialID: id}}
	approvePresentation(t, s1, selection)
	approvePresentation(t, s2, selection)
	finished := make(chan error, 1)
	go func() {
		_, err := w1.Presentations().CreateTokens(t.Context(), s1)
		finished <- err
	}()
	select {
	case <-paused.entered:
	case err := <-finished:
		t.Fatalf("older presentation stopped before Format: %v", err)
	}
	_, presentErr := w2.Presentations().CreateTokens(t.Context(), s2)
	close(paused.resume)
	if err := <-finished; err != nil || presentErr != nil {
		t.Fatalf("presentations: older %v, newer %v", err, presentErr)
	}
	record, err := f.repo.Get(t.Context(), id)
	if err != nil || !record.LastPresentationPreparedAt.Equal(fixture.Now.Add(time.Minute)) {
		t.Fatalf("LastPresentationPreparedAt regressed to %s, %v; want %s", record.LastPresentationPreparedAt, err, fixture.Now.Add(time.Minute))
	}
}
