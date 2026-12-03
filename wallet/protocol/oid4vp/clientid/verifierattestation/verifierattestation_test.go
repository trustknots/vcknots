package verifierattestation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

const (
	attesterID  = "https://attester.example"
	clientID    = "verifier_attestation:verifier.example"
	responseURI = "https://verifier.example/response"
)

type requestFixture struct {
	claims            map[string]any
	attestationHeader map[string]any
	requestHeader     map[string]any
	attester          crypto.Signer
	verifier          crypto.Signer
	clientID          string
	responseURI       string
}

func TestVerifierAttestation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*requestFixture)
		alter  func(*oid4vp.SignedRequest)
		want   string
		cause  error
		skew   time.Duration
	}{
		{name: "valid"},
		{name: "untrusted attester", change: func(f *requestFixture) { f.claims["iss"] = "https://untrusted.example" }, want: "untrusted attester"},
		{name: "expired", change: func(f *requestFixture) { f.claims["exp"] = fixture.Now.Unix() - 1 }, want: "exp validity"},
		{name: "expiry boundary", change: func(f *requestFixture) { f.claims["exp"] = fixture.Now.Unix() }, want: "exp validity"},
		{name: "skew exp before", skew: time.Second, change: func(f *requestFixture) {
			at := fixture.Now.Add(-time.Second - time.Nanosecond)
			f.claims["exp"] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
		}, want: "exp validity"},
		{name: "skew exp at", skew: time.Second, change: func(f *requestFixture) {
			at := fixture.Now.Add(-time.Second)
			f.claims["exp"] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
		}, want: "exp validity"},
		{name: "skew exp after", skew: time.Second, change: func(f *requestFixture) {
			at := fixture.Now.Add(-time.Second + time.Nanosecond)
			f.claims["exp"] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
		}},
		{name: "skew nbf before", skew: time.Second, change: func(f *requestFixture) {
			at := fixture.Now.Add(time.Second - time.Nanosecond)
			f.claims["nbf"] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
		}},
		{name: "skew nbf at", skew: time.Second, change: func(f *requestFixture) {
			at := fixture.Now.Add(time.Second)
			f.claims["nbf"] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
		}},
		{name: "skew nbf after", skew: time.Second, change: func(f *requestFixture) {
			at := fixture.Now.Add(time.Second + time.Nanosecond)
			f.claims["nbf"] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
		}, want: "nbf validity"},
		{name: "skew iat before", skew: time.Second, change: func(f *requestFixture) {
			at := fixture.Now.Add(time.Second - time.Nanosecond)
			f.claims["iat"] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
		}},
		{name: "skew iat at", skew: time.Second, change: func(f *requestFixture) {
			at := fixture.Now.Add(time.Second)
			f.claims["iat"] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
		}},
		{name: "skew iat after", skew: time.Second, change: func(f *requestFixture) {
			at := fixture.Now.Add(time.Second + time.Nanosecond)
			f.claims["iat"] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
		}, want: "iat validity"},
		{name: "sub mismatch", change: func(f *requestFixture) { f.claims["sub"] = "other.example" }, want: "sub does not match"},
		{name: "cnf mismatch", change: func(f *requestFixture) {
			private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{1}, 32))
			if err != nil {
				t.Fatal(err)
			}
			f.verifier = private
		}, want: "cnf proof of possession", cause: jws.ErrSignature},
		{name: "bad attestation signature", change: func(f *requestFixture) { f.attester = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)) }, want: "no trusted key verifies", cause: jws.ErrSignature},
		{name: "wrong prefix", change: func(f *requestFixture) { f.clientID = "x509_hash:verifier.example" }, want: "invalid client_id"},
		{name: "empty subject", change: func(f *requestFixture) { f.clientID = "verifier_attestation:" }, want: "invalid client_id"},
		{name: "wrong typ", change: func(f *requestFixture) { f.attestationHeader["typ"] = "JWT" }, want: "attestation typ"},
		{name: "missing iss", change: func(f *requestFixture) { delete(f.claims, "iss") }, want: "missing iss"},
		{name: "missing sub", change: func(f *requestFixture) { delete(f.claims, "sub") }, want: "sub does not match"},
		{name: "missing exp", change: func(f *requestFixture) { delete(f.claims, "exp") }, want: "exp must be a NumericDate"},
		{name: "null exp", change: func(f *requestFixture) { f.claims["exp"] = nil }, want: "exp must be a NumericDate"},
		{name: "string exp", change: func(f *requestFixture) { f.claims["exp"] = "9999999999" }, want: "exp must be a NumericDate"},
		{name: "future nbf", change: func(f *requestFixture) { f.claims["nbf"] = fixture.Now.Unix() + 1 }, want: "nbf validity"},
		{name: "future iat", change: func(f *requestFixture) { f.claims["iat"] = fixture.Now.Unix() + 1 }, want: "iat validity"},
		{name: "null nbf", change: func(f *requestFixture) { f.claims["nbf"] = nil }, want: "nbf must be a NumericDate"},
		{name: "string iat", change: func(f *requestFixture) { f.claims["iat"] = "0" }, want: "iat must be a NumericDate"},
		{name: "nanosecond exp", change: func(f *requestFixture) {
			f.claims["exp"] = json.RawMessage(fmt.Sprintf("%d.000000001", fixture.Now.Unix()))
		}},
		{name: "nanosecond future nbf", change: func(f *requestFixture) {
			f.claims["nbf"] = json.RawMessage(fmt.Sprintf("%d.000000001", fixture.Now.Unix()))
		}, want: "nbf validity"},
		{name: "fractional exp", change: func(f *requestFixture) { f.claims["exp"] = float64(fixture.Now.Unix()) + 0.5 }},
		{name: "current nbf and iat", change: func(f *requestFixture) { f.claims["nbf"], f.claims["iat"] = fixture.Now.Unix(), fixture.Now.Unix() }},
		{name: "identity claims do not assert metadata", change: func(f *requestFixture) { f.claims["client_name"] = "Unverified identity" }},
		{name: "unknown claims ignored", change: func(f *requestFixture) { f.claims["extension"] = map[string]any{"new": true} }},
		{name: "missing cnf", change: func(f *requestFixture) { delete(f.claims, "cnf") }, want: "cnf.jwk"},
		{name: "missing jwk", change: func(f *requestFixture) { f.claims["cnf"] = map[string]any{} }, want: "cnf.jwk"},
		{name: "private cnf", change: func(f *requestFixture) {
			f.claims["cnf"] = map[string]any{"jwk": jose.JSONWebKey{Key: fixture.Key(t, jose.ES256)}}
		}, want: "private member"},
		{name: "allowed response_uri", change: func(f *requestFixture) { f.claims["redirect_uris"] = []string{responseURI} }},
		{name: "response_uri mismatch", change: func(f *requestFixture) { f.claims["redirect_uris"] = []string{"https://other.example/response"} }, want: "response_uri not allowed"},
		{name: "response_uri must match exactly", change: func(f *requestFixture) { f.claims["redirect_uris"] = []string{responseURI + "/"} }, want: "response_uri not allowed"},
		{name: "empty redirect_uris", change: func(f *requestFixture) { f.claims["redirect_uris"] = []string{} }, want: "response_uri not allowed"},
		{name: "null redirect_uris", change: func(f *requestFixture) { f.claims["redirect_uris"] = nil }, want: "response_uri not allowed"},
		{name: "malformed redirect_uris", change: func(f *requestFixture) { f.claims["redirect_uris"] = []any{responseURI, 3} }, want: "redirect_uris"},
		{name: "empty redirect_uris entry", change: func(f *requestFixture) { f.claims["redirect_uris"] = []string{responseURI, ""} }, want: "response_uri not allowed"},
		{name: "unknown request headers ignored", change: func(f *requestFixture) { f.requestHeader["extension"] = "new" }},
		{name: "critical request header", change: func(f *requestFixture) { f.requestHeader["crit"] = []string{"extension"} }, want: "request:", cause: jws.ErrMalformed},
		{name: "critical attestation header", change: func(f *requestFixture) { f.attestationHeader["crit"] = []string{"extension"} }, want: "attestation:", cause: jws.ErrMalformed},
		{name: "tampered request signature", alter: func(r *oid4vp.SignedRequest) { r.Signature[0] ^= 1 }, want: "cnf proof of possession", cause: jws.ErrSignature},
		{name: "tampered request payload", alter: func(r *oid4vp.SignedRequest) {
			header, _, _ := strings.Cut(string(r.SigningInput), ".")
			r.SigningInput = []byte(header + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"nonce":"tampered"}`)))
		}, want: "cnf proof of possession", cause: jws.ErrSignature},
		{name: "missing jwt header", alter: func(r *oid4vp.SignedRequest) {
			r.SigningInput = []byte(base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`)) + ".e30")
		}, want: "missing jwt"},
		{name: "malformed protected header", alter: func(r *oid4vp.SignedRequest) {
			r.SigningInput = []byte("!.e30")
		}, want: "request header", cause: presentation.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRequestFixture(t)
			if tc.change != nil {
				tc.change(&f)
			}
			request := f.signedRequest(t)
			if tc.alter != nil {
				tc.alter(&request)
			}
			roots, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{
				credential.TrustPurposeVerifiers: {attesterRoot(t)},
			})
			if err != nil {
				t.Fatal(err)
			}
			a, err := New(Options{Roots: roots})
			if err != nil {
				t.Fatal(err)
			}
			got, err := a.Authenticate(t.Context(), request, credential.VerificationTime{Now: fixture.Now, ClockSkew: tc.skew})
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if got.Prefix != presentation.PrefixVerifierAttestation || got.ClientID != clientID || got.Root != attesterID || len(got.Identity) != 0 {
					t.Fatalf("Authentication = %+v", got)
				}
				return
			}
			if !errors.Is(err, presentation.ErrRefused) || errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Authenticate = %+v, %v; want refused %q", got, err, tc.want)
			}
			if !reflect.DeepEqual(got, presentation.Authentication{}) {
				t.Fatalf("refused request returned authentication: %+v", got)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("%v lost cause %v", err, tc.cause)
			}
		})
	}
}

func newRequestFixture(t *testing.T) requestFixture {
	t.Helper()
	return requestFixture{
		claims:            map[string]any{"iss": attesterID, "sub": "verifier.example", "exp": fixture.Now.Add(time.Minute).Unix(), "cnf": map[string]any{"jwk": jose.JSONWebKey{Key: fixture.Key(t, jose.ES256).Public()}}},
		attestationHeader: map[string]any{"typ": "verifier-attestation+jwt"},
		requestHeader:     map[string]any{"typ": "oauth-authz-req+jwt"},
		attester:          fixture.Key(t, jose.EdDSA), verifier: fixture.Key(t, jose.ES256), clientID: clientID, responseURI: responseURI,
	}
}

func (f requestFixture) signedRequest(t *testing.T) oid4vp.SignedRequest {
	t.Helper()
	f.requestHeader["jwt"] = signedJWT(t, f.attester, f.attestationHeader, jsonBytes(t, f.claims))
	compact := signedJWT(t, f.verifier, f.requestHeader, []byte(`{"nonce":"test-nonce"}`))
	parts := strings.Split(compact, ".")
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	return oid4vp.SignedRequest{ClientID: f.clientID, SigningInput: []byte(parts[0] + "." + parts[1]), Signature: signature, ResponseURI: f.responseURI}
}

func signedJWT(t *testing.T, private crypto.Signer, header map[string]any, payload []byte) string {
	t.Helper()
	algorithm := jose.EdDSA
	if public, ok := private.Public().(*ecdsa.PublicKey); ok {
		switch public.Curve.Params().BitSize {
		case 256:
			algorithm = jose.ES256
		case 384:
			algorithm = jose.ES384
		default:
			t.Fatalf("unsupported test key curve %s", public.Curve.Params().Name)
		}
	}
	opts := &jose.SignerOptions{}
	for name, value := range header {
		opts.WithHeader(jose.HeaderKey(name), value)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: private}, opts)
	if err != nil {
		t.Fatal(err)
	}
	message, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := message.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func jsonBytes(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func attesterRoot(t *testing.T) credential.RootOfTrust {
	t.Helper()
	return credential.RootOfTrust{Attester: &credential.VerifierAttester{
		Issuer: attesterID,
		JWKS:   jsonBytes(t, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: fixture.Key(t, jose.EdDSA).Public()}}}),
	}}
}

type unavailableRoots struct{ cause error }

func (s unavailableRoots) Roots(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	return nil, s.cause
}

func TestConfiguration(t *testing.T) {
	for _, roots := range []wallet.RootsOfTrust{nil, (*static.RootsOfTrust)(nil)} {
		if _, err := New(Options{Roots: roots}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("New without roots = %v", err)
		}
	}
	for _, a := range []*Authenticator{nil, {}} {
		if _, err := a.Authenticate(t.Context(), oid4vp.SignedRequest{}, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("unconstructed Authenticator = %v", err)
		}
	}
	roots, err := static.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := New(Options{Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := empty.Authenticate(t.Context(), oid4vp.SignedRequest{}, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("empty roots = %v", err)
	}
	cause := errors.Join(wallet.ErrUnavailable, context.DeadlineExceeded)
	a, err := New(Options{Roots: unavailableRoots{cause: cause}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Authenticate(context.Background(), oid4vp.SignedRequest{}, credential.VerificationTime{Now: fixture.Now})
	if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, presentation.ErrRefused) {
		t.Fatalf("unavailable roots = %v", err)
	}
}

func TestRootsOfTrust(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*credential.RootOfTrust)
		want   error
	}{
		{name: "valid"},
		{name: "unrelated certificate root", change: func(r *credential.RootOfTrust) { *r = credential.RootOfTrust{Certificate: []byte("other root")} }, want: presentation.ErrRefused},
		{name: "federation is not an attester", change: func(r *credential.RootOfTrust) {
			*r = credential.RootOfTrust{Federation: &credential.FederationTrustAnchor{EntityID: attesterID, JWKS: r.Attester.JWKS}}
		}, want: presentation.ErrRefused},
		{name: "issuer matches exactly", change: func(r *credential.RootOfTrust) { r.Attester.Issuer += "/" }, want: presentation.ErrRefused},
		{name: "conflicting root kinds", change: func(r *credential.RootOfTrust) { r.Certificate = []byte("another kind") }, want: wallet.ErrConfig},
		{name: "empty root", change: func(r *credential.RootOfTrust) { *r = credential.RootOfTrust{} }, want: wallet.ErrConfig},
		{name: "missing issuer", change: func(r *credential.RootOfTrust) { r.Attester.Issuer = "" }, want: wallet.ErrConfig},
		{name: "missing JWKS", change: func(r *credential.RootOfTrust) { r.Attester.JWKS = nil }, want: wallet.ErrConfig},
		{name: "malformed JWKS", change: func(r *credential.RootOfTrust) { r.Attester.JWKS = json.RawMessage(`[]`) }, want: wallet.ErrConfig},
		{name: "empty JWKS", change: func(r *credential.RootOfTrust) { r.Attester.JWKS = json.RawMessage(`{"keys":[]}`) }, want: wallet.ErrConfig},
		{name: "malformed JWK", change: func(r *credential.RootOfTrust) { r.Attester.JWKS = json.RawMessage(`{"keys":[{}]}`) }, want: wallet.ErrConfig},
		{name: "private JWK", change: func(r *credential.RootOfTrust) {
			r.Attester.JWKS = jsonBytes(t, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: fixture.Key(t, jose.EdDSA)}}})
		}, want: wallet.ErrConfig},
		{name: "rotation keys", change: func(r *credential.RootOfTrust) {
			r.Attester.JWKS = jsonBytes(t, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
				{Key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)).Public()},
				{Key: fixture.Key(t, jose.EdDSA).Public()},
			}})
		}},
		{name: "unknown JWKS members", change: func(r *credential.RootOfTrust) {
			r.Attester.JWKS = append([]byte(`{"extension":true,`), r.Attester.JWKS[1:]...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := attesterRoot(t)
			if tc.change != nil {
				tc.change(&root)
			}
			a, err := New(Options{Roots: &changingRoots{roots: []credential.RootOfTrust{root}}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := a.Authenticate(t.Context(), newRequestFixture(t).signedRequest(t), credential.VerificationTime{Now: fixture.Now})
			if tc.want == nil {
				if err != nil || got.Root != attesterID {
					t.Fatalf("Authenticate = %+v, %v", got, err)
				}
			} else if !errors.Is(err, tc.want) || !reflect.DeepEqual(got, presentation.Authentication{}) {
				t.Fatalf("Authenticate = %+v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

type changingRoots struct{ roots []credential.RootOfTrust }

func (r *changingRoots) Roots(_ context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	if purpose != credential.TrustPurposeVerifiers {
		return nil, errors.New("wrong trust purpose")
	}
	return r.roots, nil
}

func TestTrustRevocation(t *testing.T) {
	roots := &changingRoots{roots: []credential.RootOfTrust{attesterRoot(t)}}
	a, err := New(Options{Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	request := newRequestFixture(t).signedRequest(t)
	if _, err := a.Authenticate(t.Context(), request, credential.VerificationTime{Now: fixture.Now}); err != nil {
		t.Fatal(err)
	}
	roots.roots = []credential.RootOfTrust{{Federation: &credential.FederationTrustAnchor{EntityID: attesterID}}}
	if _, err := a.Authenticate(t.Context(), request, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, presentation.ErrRefused) {
		t.Fatalf("Authenticate after trust revocation = %v", err)
	}
}

func TestAuthenticateInvalidVerificationTime(t *testing.T) {
	f := newRequestFixture(t)
	f.claims["exp"] = fixture.Now.Add(-time.Hour).Unix()
	roots, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{
		credential.TrustPurposeVerifiers: {attesterRoot(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(Options{Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Authenticate(t.Context(), f.signedRequest(t), credential.VerificationTime{})
	if !errors.Is(err, wallet.ErrConfig) || errors.Is(err, presentation.ErrRefused) {
		t.Fatalf("zero clock = %v; want ErrConfig without ErrRefused", err)
	}
}
