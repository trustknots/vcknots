package oid4vp_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/redirecturi"
)

func checkpointBytes(t *testing.T, e *oid4vp.Exchange) []byte {
	t.Helper()
	raw, err := e.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCheckpointNumericDisclosure(t *testing.T) {
	f := newExchangeFixture(t)
	path := credential.ClaimPath{"people", 0, "name"}
	fields := credential.ParsedCredential{Format: "test", KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}, Claims: credential.Claims{"people": []any{map[string]any{"name": "Ada"}}}, Disclosure: credential.Disclosure{Selectable: true, Items: []credential.DisclosableClaim{{Path: path}}}}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := f.format.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	policy := credential.Policy{Formats: []string{"test"}, SigningAlgorithms: []string{"ES256"}, Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}}
	c, err := credential.Accept(parsed, credential.Verification{RawDigest: parsed.Digest(), Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"}, KeyResolution: credential.KeyResolutionX5C, Algorithm: "ES256", At: fixture.Now}, nil, policy, credential.Expectation{Dataset: "numeric"}, fixture.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.Add(t.Context(), []credential.Record{c.Record()}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	v := f.values(t, "direct_post")
	v.Set("dcql_query", `{"credentials":[{"id":"identity","format":"test","require_cryptographic_holder_binding":false,"claims":[{"path":["people",0,"name"]}]}]}`)
	e := receiveExchange(t, f, v)
	s, err := e.Session()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Select([]presentation.Selection{{QueryID: "identity", CredentialID: c.ID(), Disclose: []credential.ClaimPath{path}}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	restored, err := f.client.Restore(checkpointBytes(t, e))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatalf("numeric disclosure lost across checkpoint: %v", err)
	}
	if _, err := restored.Send(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func editCheckpoint(t *testing.T, raw []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	edit(fields)
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func approvedExchange(t *testing.T, f *exchangeFixture) *oid4vp.Exchange {
	t.Helper()
	e := receiveExchange(t, f, f.values(t, "direct_post"))
	s := selectExchange(t, e, f.id)
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	return e
}

type checkpointFormat struct {
	exchangeFormat
	signatures int
}

func (f *checkpointFormat) CreatePresentation(ctx context.Context, in presentation.TokenInput, sign format.HolderSigner) (presentation.Presentation, error) {
	if sign != nil {
		if _, err := sign(ctx, []byte("checkpoint holder proof")); err != nil {
			return presentation.Presentation{}, err
		}
		f.signatures++
	}
	return f.exchangeFormat.CreatePresentation(ctx, in, sign)
}

func TestCheckpointApprovedHolderProof(t *testing.T) {
	ctx := t.Context()
	f := newExchangeFixture(t)
	adapter := &checkpointFormat{}
	keys := &soft.Store{}
	refs, err := keys.Generate(ctx, key.Spec{Count: 1, Algorithm: key.AlgorithmES256, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	fields := credential.ParsedCredential{
		Format: "test", KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}},
		Claims:     credential.Claims{"name": "Bound"},
		KeyBinding: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[0].Public},
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := adapter.Parse(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	policy := credential.Policy{Formats: []string{"test"}, SigningAlgorithms: []string{"ES256"}, Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}}
	c, err := credential.Accept(parsed, credential.Verification{
		RawDigest: parsed.Digest(), Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"},
		KeyResolution: credential.KeyResolutionX5C, Algorithm: "ES256", At: fixture.Now,
	}, nil, policy, credential.Expectation{Dataset: "bound", BoundKeys: refs}, fixture.Now, refs[0].Public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.Add(ctx, []credential.Record{c.Record()}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	policy.Issuers = nil
	client := func(t *testing.T, alwaysBind bool) *oid4vp.Client {
		t.Helper()
		w, err := wallet.New(wallet.Options{
			Repository: f.repo, Formats: []wallet.Format{adapter}, Keys: keys, CredentialPolicy: policy,
			PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixRedirectURI}, AlwaysKeyBinding: alwaysBind},
			Now:                func() time.Time { return fixture.Now },
		})
		if err != nil {
			t.Fatal(err)
		}
		client, err := oid4vp.New(w, oid4vp.Options{HTTPClient: f.http, Authenticators: []oid4vp.VerifierAuthenticator{redirecturi.Authenticator{}}})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	for _, tc := range []struct {
		name                                              string
		approved, current, missing, null, tampered, stale bool
	}{
		{name: "bound same policy", approved: true, current: true},
		{name: "bound weaker policy", approved: true},
		{name: "missing true binding", approved: true, current: true, missing: true},
		{name: "explicit false remains false"},
		{name: "missing false binding", missing: true},
		{name: "null key binding", null: true},
		{name: "new requirement", current: true, stale: true},
		{name: "explicit false tampering", approved: true, current: true, tampered: true, stale: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := client(t, tc.approved).ReceiveRequest(ctx, invocationURL(f.values(t, "direct_post")))
			if err != nil {
				t.Fatal(err)
			}
			s := selectExchange(t, e, c.ID())
			approved := s.Snapshot()
			if err := s.Approve(approved.Version); err != nil {
				t.Fatal(err)
			}
			raw := editCheckpoint(t, checkpointBytes(t, e), func(fields map[string]any) {
				selection := fixture.As[map[string]any](fixture.As[[]any](fields["selections"])[0])
				if selection["key_binding"] != tc.approved {
					t.Errorf("checkpoint key_binding = %v, want %v", selection["key_binding"], tc.approved)
				}
				if tc.missing {
					delete(selection, "key_binding")
				}
				if tc.null {
					selection["key_binding"] = nil
				}
				if tc.tampered {
					selection["key_binding"] = false
				}
			})
			calls, signatures, posts, reads := adapter.calls, adapter.signatures, f.posts.Load(), f.repo.reads
			restored, err := client(t, tc.current).Restore(raw)
			if tc.missing || tc.null {
				if restored != nil || !errors.Is(err, presentation.ErrMalformed) ||
					adapter.calls != calls || adapter.signatures != signatures || f.posts.Load() != posts || f.repo.reads != reads {
					t.Fatalf("corrupt key binding restored or caused effects: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = restored.Authenticate(ctx)
			if tc.stale {
				if !errors.Is(err, presentation.ErrStale) {
					t.Fatalf("Authenticate = %v, want ErrStale", err)
				}
				if _, err := restored.Send(ctx); !errors.Is(err, presentation.ErrUnauthenticated) || adapter.calls != calls ||
					adapter.signatures != signatures || f.posts.Load() != posts {
					t.Fatalf("stale approval sent or signed: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			rs, err := restored.Session()
			if err != nil || rs.ID() != s.ID() || rs.Snapshot().ConsentDigest != approved.ConsentDigest ||
				rs.Snapshot().Selections[0].KeyBinding != tc.approved {
				t.Fatalf("restored approval changed: %v", err)
			}
			if _, err := restored.Send(ctx); err != nil {
				t.Fatal(err)
			}
			<-f.forms
			if tc.approved {
				signatures++
			}
			if adapter.signatures != signatures || f.posts.Load() != posts+1 {
				t.Fatal("unexpected delivery or holder proof")
			}
		})
	}
}

func TestCheckpointUnsignedDCAPIRefusedByCurrentPolicy(t *testing.T) {
	f := newExchangeFixture(t)
	invocation := dcapiInvocation(t, "unsigned", dcapiClaims(t, f, "dc_api"))
	e, err := dcapiClient(t, f, true).ReceiveDCAPIRequest(t.Context(), invocation)
	if err != nil {
		t.Fatal(err)
	}
	s := selectExchange(t, e, f.id)
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	strict := dcapiClient(t, f, false)
	if _, err := strict.ReceiveDCAPIRequest(t.Context(), invocation); !errors.Is(err, presentation.ErrUnauthenticated) || errors.Is(err, presentation.ErrStale) {
		t.Fatalf("first receive = %v", err)
	}
	restored, err := strict.Restore(checkpointBytes(t, e))
	if err != nil {
		t.Fatal(err)
	}
	reads := f.repo.reads
	if _, err := restored.Authenticate(t.Context()); !errors.Is(err, presentation.ErrStale) || !errors.Is(err, presentation.ErrUnauthenticated) {
		t.Fatalf("Authenticate = %v, want stale and unauthenticated", err)
	}
	if _, err := restored.Send(t.Context()); !errors.Is(err, presentation.ErrUnauthenticated) ||
		f.repo.reads != reads || f.format.calls != 0 || f.posts.Load() != 0 {
		t.Fatalf("stale DC API approval sent or accessed credentials: %v", err)
	}
}

func TestCheckpointSignedDCAPIPrefixRemoved(t *testing.T) {
	for _, multisigned := range []bool{false, true} {
		name := "signed"
		if multisigned {
			name = "multisigned"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := newExchangeFixture(t)
			auth, _, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
			header, id := dcapiSigningFields(t, input)
			claims := dcapiClaims(t, f, "dc_api")
			claims["expected_origins"] = []string{dcapiOrigin}
			var invocation oid4vp.DCAPIInvocation
			cause := presentation.ErrPrefix
			if multisigned {
				header["client_id"] = id
				invocation = multisignedDCAPI(t, f.key, claims, header)
				cause = presentation.ErrUnauthenticated
			} else {
				invocation = signedDCAPI(t, f, claims, header, id)
			}
			original := dcapiClient(t, f, false, auth)
			e, err := original.ReceiveDCAPIRequest(ctx, invocation)
			if err != nil {
				t.Fatal(err)
			}
			s := selectExchange(t, e, f.id)
			if err := s.Approve(s.Snapshot().Version); err != nil {
				t.Fatal(err)
			}
			raw := checkpointBytes(t, e)
			strict, err := oid4vp.New(dcapiWallet(t, f, false, presentation.PrefixX509Hash), oid4vp.Options{
				HTTPClient: f.http, Now: func() time.Time { return fixture.Now },
				Authenticators: []oid4vp.VerifierAuthenticator{acceptingAuthenticator{prefix: presentation.PrefixX509Hash}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := strict.ReceiveDCAPIRequest(ctx, invocation); !errors.Is(err, cause) || errors.Is(err, presentation.ErrStale) {
				t.Fatalf("first receive = %v", err)
			}
			badOrigin := editCheckpoint(t, raw, func(fields map[string]any) {
				request := fixture.As[map[string]any](fields["request"])
				fixture.As[map[string]any](request["dcapi"])["Origin"] = "https://different.example"
			})
			type refusal struct {
				client *oid4vp.Client
				raw    []byte
				cause  error
				stale  bool
			}
			refusals := []refusal{
				{strict, raw, cause, true},
				{original, badOrigin, presentation.ErrUnauthenticated, false},
				{strict, badOrigin, cause, false},
			}
			if !multisigned {
				badSignature := editCheckpoint(t, raw, func(fields map[string]any) {
					request := fixture.As[map[string]any](fields["request"])
					invocation := fixture.As[map[string]any](request["dcapi"])
					data := fixture.As[map[string]any](invocation["Data"])
					data["request"] = tamperRequestNonce(t, fixture.As[string](data["request"]))
				})
				refusals = append(refusals, refusal{original, badSignature, oid4vp.ErrVerifierSignature, false})
			}
			for _, tc := range refusals {
				restored, err := tc.client.Restore(tc.raw)
				if err != nil {
					t.Fatal(err)
				}
				reads := f.repo.reads
				if _, err := restored.Authenticate(ctx); !errors.Is(err, tc.cause) || errors.Is(err, presentation.ErrStale) != tc.stale {
					t.Fatalf("Authenticate = %v, want %v and stale=%v", err, tc.cause, tc.stale)
				}
				if _, err := restored.Send(ctx); !errors.Is(err, presentation.ErrUnauthenticated) ||
					f.repo.reads != reads || f.format.calls != 0 || f.posts.Load() != 0 {
					t.Fatalf("refused checkpoint caused presentation effects: %v", err)
				}
			}
			if multisigned {
				validAlternative := multisignedDCAPI(t, f.key, claims, header, map[string]any{
					"typ": "oauth-authz-req+jwt", "client_id": "x509_hash:allowed",
				})
				e, err := strict.ReceiveDCAPIRequest(ctx, validAlternative)
				if err != nil {
					t.Fatalf("the valid alternative was lost: %v", err)
				}
				s, err := e.Session()
				if err != nil {
					t.Fatal(err)
				}
				auths := s.Request().Verifier.Authentications
				if len(auths) != 1 || auths[0].Prefix != presentation.PrefixX509Hash {
					t.Fatalf("unexpected authenticated alternatives: %+v", auths)
				}
			}
		})
	}
}

type checkpointRefusingAuthenticator struct {
	acceptingAuthenticator
	err error
}

func (a checkpointRefusingAuthenticator) Authenticate(context.Context, oid4vp.SignedRequest, credential.VerificationTime) (presentation.Authentication, error) {
	return presentation.Authentication{}, a.err
}

func TestCheckpointMultisignedPolicyUsesApprovedSigner(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		policyChanged          bool
		originalAlternativeErr error
		currentAlternativeErr  error
		want                   error
		wantStale              bool
	}{
		{name: "registration changed", want: presentation.ErrUnauthenticated},
		{name: "approved prefix and registration removed", policyChanged: true, want: presentation.ErrUnauthenticated, wantStale: true},
		{
			name: "approved prefix removed and alternative refused", policyChanged: true, originalAlternativeErr: presentation.ErrUnauthenticated,
			currentAlternativeErr: presentation.ErrUnauthenticated, want: presentation.ErrUnauthenticated, wantStale: true,
		},
		{
			name: "approved prefix removed and alternative unavailable", policyChanged: true, originalAlternativeErr: presentation.ErrUnauthenticated,
			currentAlternativeErr: wallet.ErrUnavailable, want: wallet.ErrUnavailable,
		},
		{
			name: "approved prefix removed and alternative fails cryptographically", policyChanged: true,
			originalAlternativeErr: errors.Join(presentation.ErrRefused, oid4vp.ErrVerifierSignature),
			currentAlternativeErr:  errors.Join(presentation.ErrRefused, oid4vp.ErrVerifierSignature),
			want:                   oid4vp.ErrVerifierSignature, wantStale: true,
		},
		{
			name: "approved signature fails under unchanged policy", currentAlternativeErr: errors.Join(presentation.ErrRefused, oid4vp.ErrVerifierSignature),
			want: oid4vp.ErrVerifierSignature,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newExchangeFixture(t)
			attestation, _, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
			header, id := dcapiSigningFields(t, input)
			header["client_id"] = id
			claims := dcapiClaims(t, f, "dc_api")
			claims["expected_origins"] = []string{dcapiOrigin}
			x509ID := "x509_hash:allowed"
			invocation := multisignedDCAPI(t, f.key, claims, header, map[string]any{
				"typ": "oauth-authz-req+jwt", "client_id": x509ID,
			})
			prefix, approvedID := presentation.PrefixX509Hash, x509ID
			var authenticator oid4vp.VerifierAuthenticator = acceptingAuthenticator{prefix: prefix}
			if tc.policyChanged {
				prefix, approvedID, authenticator = presentation.PrefixVerifierAttestation, id, attestation
			}
			alternative := acceptingAuthenticator{prefix: presentation.PrefixX509Hash}
			opts := oid4vp.Options{
				HTTPClient: f.http, Now: func() time.Time { return fixture.Now },
				AcceptAnyDCAPISignature: true, Authenticators: []oid4vp.VerifierAuthenticator{authenticator},
			}
			prefixes := []presentation.Prefix{prefix}
			if tc.originalAlternativeErr != nil {
				prefixes = append(prefixes, alternative.Prefix())
				opts.Authenticators = append(opts.Authenticators, checkpointRefusingAuthenticator{alternative, tc.originalAlternativeErr})
			}
			original, err := oid4vp.New(dcapiWallet(t, f, false, prefixes...), opts)
			if err != nil {
				t.Fatal(err)
			}
			e, err := original.ReceiveDCAPIRequest(ctx, invocation)
			if err != nil {
				t.Fatal(err)
			}
			s := selectExchange(t, e, f.id)
			if err := s.Approve(s.Snapshot().Version); err != nil {
				t.Fatal(err)
			}
			raw := checkpointBytes(t, e)
			missing := editCheckpoint(t, raw, func(fields map[string]any) {
				signers := fixture.As[[]any](fields["approved_signers"])
				if len(signers) != 1 || signers[0] != approvedID {
					t.Fatalf("approved signers = %v, want %q", signers, approvedID)
				}
				delete(fields, "approved_signers")
			})
			opts.Authenticators = nil
			if tc.currentAlternativeErr != nil {
				opts.Authenticators = []oid4vp.VerifierAuthenticator{checkpointRefusingAuthenticator{alternative, tc.currentAlternativeErr}}
			}
			current, err := oid4vp.New(dcapiWallet(t, f, false, presentation.PrefixX509Hash), opts)
			if err != nil {
				t.Fatal(err)
			}
			reads := f.repo.reads
			for _, saved := range [][]byte{
				missing,
				editCheckpoint(t, raw, func(fields map[string]any) { fields["approved_signers"] = nil }),
				editCheckpoint(t, raw, func(fields map[string]any) { fields["approved_signers"] = []string{} }),
				editCheckpoint(t, raw, func(fields map[string]any) { fields["approved_signers"] = []string{""} }),
			} {
				if restored, err := original.Restore(saved); restored != nil || !errors.Is(err, presentation.ErrMalformed) {
					t.Fatalf("invalid signers with original policy restored: %v", err)
				}
				if restored, err := current.Restore(saved); restored != nil || !errors.Is(err, presentation.ErrMalformed) {
					t.Fatalf("invalid signers with current policy restored: %v", err)
				}
			}
			restored, err := current.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restored.Authenticate(ctx); !errors.Is(err, tc.want) ||
				errors.Is(err, presentation.ErrStale) != tc.wantStale || errors.Is(err, presentation.ErrPrefix) != tc.wantStale {
				t.Fatalf("Authenticate checkpoint = %v, want %v with stale and prefix=%v", err, tc.want, tc.wantStale)
			}
			if _, err := restored.Send(ctx); !errors.Is(err, presentation.ErrUnauthenticated) ||
				f.repo.reads != reads || f.format.calls != 0 || f.posts.Load() != 0 {
				t.Fatalf("refused checkpoint caused presentation effects: %v", err)
			}
		})
	}
}

func TestResumeReauthenticates(t *testing.T) {
	f := newExchangeFixture(t)
	a, roots, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
	client, err := oid4vp.New(f.wallet, oid4vp.Options{HTTPClient: f.http, Authenticators: []oid4vp.VerifierAuthenticator{a}, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	e, err := client.ReceiveRequest(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	s := selectExchange(t, e, f.id)
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	raw := checkpointBytes(t, e)
	reads := f.repo.reads
	restored, err := client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if f.repo.reads != reads || f.posts.Load() != 0 {
		t.Fatal("Restore performed I/O")
	}
	if _, err := restored.Session(); !errors.Is(err, presentation.ErrUnauthenticated) {
		t.Fatalf("unverified session: %v", err)
	}
	if _, err := restored.Send(t.Context()); !errors.Is(err, presentation.ErrUnauthenticated) {
		t.Fatalf("unverified send: %v", err)
	}
	trusted := roots.roots
	roots.roots = nil
	reads = f.repo.reads
	if _, err := restored.Authenticate(t.Context()); err == nil {
		t.Fatal("revoked root was not re-authenticated")
	}
	if _, err := restored.Session(); !errors.Is(err, presentation.ErrUnauthenticated) {
		t.Fatalf("revoked identity exposed: %v", err)
	}
	if f.repo.reads != reads || f.posts.Load() != 0 {
		t.Fatal("failed authentication read credentials or sent a response")
	}
	roots.roots = trusted
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatal(err)
	}
	restoredSession, err := restored.Session()
	if err != nil || restoredSession.ID() != s.ID() || restoredSession.State() != presentation.StateApproved {
		t.Fatalf("restored session=%v err=%v", restoredSession, err)
	}
}

func TestCheckpointRefusesTampering(t *testing.T) {
	f := newExchangeFixture(t)
	a, _, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
	client, err := oid4vp.New(f.wallet, oid4vp.Options{HTTPClient: f.http, Authenticators: []oid4vp.VerifierAuthenticator{a}, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	e, err := client.ReceiveRequest(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	raw := checkpointBytes(t, e)
	for _, name := range []string{"client_id", "signed nonce"} {
		t.Run(name, func(t *testing.T) {
			tampered := editCheckpoint(t, raw, func(fields map[string]any) {
				request := fixture.As[map[string]any](fields["request"])
				u, err := url.Parse(fixture.As[string](request["invocation"]))
				if err != nil {
					t.Fatal(err)
				}
				params := u.Query()
				if name == "client_id" {
					params.Set("client_id", "verifier_attestation:other.example")
				} else {
					params.Set("request", tamperRequestNonce(t, params.Get("request")))
				}
				u.RawQuery = params.Encode()
				request["invocation"] = u.String()
			})
			restored, err := client.Restore(tampered)
			if err != nil {
				t.Fatal(err)
			}
			reads := f.repo.reads
			if _, err := restored.Authenticate(t.Context()); err == nil {
				t.Fatal("tampered request authenticated")
			}
			if f.repo.reads != reads || f.posts.Load() != 0 {
				t.Fatal("tampered request caused effects")
			}
		})
	}
	for _, raw := range [][]byte{[]byte(`null`), []byte(`{"version":1}`), []byte(`{"version":"1.0.0","version":"1.0.0"}`), editCheckpoint(t, raw, func(v map[string]any) {
		fixture.As[map[string]any](v["request"])["response_uri"] = "https://attacker.example"
	}), editCheckpoint(t, raw, func(v map[string]any) { v["version"] = "2.0.0" })} {
		if e, err := client.Restore(raw); err == nil || e != nil || !(errors.Is(err, credential.ErrSchema) || errors.Is(err, presentation.ErrMalformed)) {
			t.Fatalf("bad checkpoint accepted: %v %v", e, err)
		}
	}
}

func TestCheckpointRevalidatesHolderChoices(t *testing.T) {
	f := newExchangeFixture(t)
	e := approvedExchange(t, f)
	raw := checkpointBytes(t, e)
	legacy := editCheckpoint(t, raw, func(fields map[string]any) { delete(fields, "consent_digest") })
	old, err := f.client.Restore(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Authenticate(t.Context()); !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("legacy approval restored: %v", err)
	}
	stale := editCheckpoint(t, raw, func(fields map[string]any) { fields["approved_version"] = 17 })
	restored, err := f.client.Restore(stale)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("stale approval restored: %v", err)
	}
	record, err := f.repo.Get(t.Context(), f.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.repo.Delete(t.Context(), f.id, record.AddedVersion); err != nil {
		t.Fatal(err)
	}
	restored, err = f.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("missing credential restored: %v", err)
	}
	if _, err := restored.Send(t.Context()); !errors.Is(err, presentation.ErrUnauthenticated) || f.posts.Load() != 0 {
		t.Fatalf("stale consent sent: %v", err)
	}
}

func TestCheckpointSnapshotGeneration(t *testing.T) {
	f := newExchangeFixture(t)
	e := receiveExchange(t, f, f.values(t, "direct_post"))
	s := selectExchange(t, e, f.id)
	selectExchange(t, e, f.id)
	oldVersion := s.Snapshot().Version
	restored, err := f.client.Restore(checkpointBytes(t, e))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatal(err)
	}
	restoredSession := selectExchange(t, restored, f.id)
	if err := restoredSession.Approve(oldVersion); !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("old screen approved a new selection after restore: %v", err)
	}
}

func TestCheckpointWalletNonce(t *testing.T) {
	f := newExchangeFixture(t)
	a, _, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
	u, err := url.Parse(input)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(u.Query().Get("request"), ".")
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var header, claims map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	delete(header, "alg")
	var fetches atomic.Int32
	server, httpClient := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if r.Method != http.MethodPost || r.Form.Get("wallet_nonce") == "" {
			t.Error("missing request_uri POST nonce")
		}
		claims["wallet_nonce"] = r.Form.Get("wallet_nonce")
		w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
		if _, err := w.Write([]byte(signedJWT(t, f.key, jose.ES256, header, claims))); err != nil {
			t.Error(err)
		}
	}))
	httpClient.Timeout = time.Second
	client, err := oid4vp.New(f.wallet, oid4vp.Options{HTTPClient: httpClient, Authenticators: []oid4vp.VerifierAuthenticator{a}, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	e, err := client.ReceiveRequest(t.Context(), invocationURL(url.Values{"client_id": {"verifier_attestation:verifier.example"}, "request_uri": {server.URL}, "request_uri_method": {"post"}}))
	if err != nil {
		t.Fatal(err)
	}
	raw := checkpointBytes(t, e)
	restored, err := client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("checkpoint fetched a new request: %d", fetches.Load())
	}
	objectTampered := editCheckpoint(t, raw, func(fields map[string]any) {
		input := fixture.As[map[string]any](fields["request"])
		input["request_object"] = tamperRequestNonce(t, fixture.As[string](input["request_object"]))
	})
	altered, err := client.Restore(objectTampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := altered.Authenticate(t.Context()); err == nil {
		t.Fatal("tampered stored request object authenticated")
	}

	tampered := editCheckpoint(t, raw, func(fields map[string]any) { fixture.As[map[string]any](fields["request"])["wallet_nonce"] = "other" })
	restored, err = client.Restore(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); !errors.Is(err, presentation.ErrUnauthenticated) {
		t.Fatalf("changed wallet_nonce accepted: %v", err)
	}
}

func tamperRequestNonce(t *testing.T, compact string) string {
	t.Helper()
	parts := strings.Split(compact, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(payload), `"nonce":"nonce"`, `"nonce":"changed"`, 1)
	if changed == string(payload) {
		t.Fatal("fixture has no nonce to tamper")
	}
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(changed))
	return strings.Join(parts, ".")
}

func TestCheckpointGolden(t *testing.T) {
	f := newExchangeFixture(t)
	raw, err := os.ReadFile("testdata/checkpoint.json")
	if err != nil {
		t.Fatal(err)
	}
	restored, err := f.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatal(err)
	}
	session, err := restored.Session()
	if err != nil {
		t.Fatal(err)
	}
	decision, err := session.Declined()
	if err != nil || decision.Reason != presentation.DeclineReasonDenied || session.ID() != "checkpoint-session" {
		t.Fatalf("restored decline = %+v, %v", decision, err)
	}
	if got := checkpointBytes(t, restored); !bytes.Equal(got, raw) {
		t.Fatalf("checkpoint golden changed:\ngot %s\nwant %s", got, raw)
	}
}
