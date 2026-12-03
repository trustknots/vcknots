package oid4vci

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"

	"github.com/trustknots/vcknots/wallet/key"
)

func TestAnonymousPreAuthorizedMatrix(t *testing.T) {
	for _, methods := range [][]string{nil, {}, {"none"}, {"private_key_jwt"}, {"client_secret_basic"}} {
		for _, anonymous := range []bool{false, true} {
			for _, clientID := range []string{"", " ", " client:id "} {
				for _, required := range []bool{false, true} {
					t.Run(fmt.Sprintf("methods=%v/anonymous=%t/id=%q/required=%t", methods, anonymous, clientID, required), func(t *testing.T) {
						x := newIssuanceFixture(t)
						if methods != nil {
							x.authorization["token_endpoint_auth_methods_supported"] = methods
						}
						x.authorization["pre-authorized_grant_anonymous_access_supported"] = anonymous
						x.client.options.ClientID = clientID
						x.client.options.RequireClientAuthentication = required
						f, err := x.receive()
						if err != nil {
							t.Fatal(err)
						}
						err = f.RequestToken(t.Context(), "")
						want := !required && (clientID != "" || anonymous) && (reflect.DeepEqual(methods, []string{"none"}) || methods == nil && anonymous && clientID == "")
						if (err == nil) != want || len(x.tokenForms) != boolInt(want) {
							t.Fatalf("want=%t err=%v forms=%v", want, err, x.tokenForms)
						}
						if want && x.tokenForms[0].Get("client_id") != clientID {
							t.Fatalf("normalized client_id: %q", x.tokenForms[0].Get("client_id"))
						}
					})
				}
			}
		}
	}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestDPoPTokenBoundary(t *testing.T) {
	for _, tc := range []struct {
		name           string
		algs           []string
		token          string
		wantTokenCalls int
		valid          bool
	}{
		{name: "Bearer refused", algs: []string{"ES384"}, token: "Bearer", wantTokenCalls: 1},
		{name: "advertised algorithm", algs: []string{"ES384"}, token: "DPoP", wantTokenCalls: 1, valid: true},
		{name: "missing algorithms", token: "DPoP"},
		{name: "unsupported algorithm", algs: []string{"none", "HS256"}, token: "DPoP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.client.options.DPoP = DPoPPolicyRequired
			if tc.algs != nil {
				x.authorization["dpop_signing_alg_values_supported"] = tc.algs
			}
			x.token["token_type"] = tc.token
			f, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			err = f.RequestToken(t.Context(), "")
			if (err == nil) != tc.valid || len(x.tokenForms) != tc.wantTokenCalls || x.credentialCalls != 0 {
				t.Fatalf("err=%v token=%d credential=%d", err, len(x.tokenForms), x.credentialCalls)
			}
			if tc.wantTokenCalls == 1 && (len(x.keys.specs) != 1 || x.keys.specs[0].Algorithm != key.AlgorithmES384 || x.keys.specs[0].Use != key.UseDPoP || x.dpopHeaders[0].Algorithm != "ES384") {
				t.Fatalf("DPoP keys=%v headers=%v", x.keys.specs, x.dpopHeaders)
			}
			if !tc.valid {
				if retry := f.RequestCredentials(t.Context()); !(errors.Is(retry, ErrState) || f.pendingToken != nil && errors.Is(retry, ErrMalformed)) || x.credentialCalls != 0 {
					t.Fatalf("rejected token reached credentials: %v", retry)
				}
			} else if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDPoPNonceChallenge(t *testing.T) {
	x := newIssuanceFixture(t)
	x.tokenNonce = true
	x.credentialNonce = true
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(x.tokenForms) != 2 || x.credentialCalls != 2 || len(x.dpopClaims) != 4 || x.dpopClaims[1]["nonce"] != "as-nonce" || x.dpopClaims[3]["nonce"] != "issuer-nonce" || x.dpopClaims[2]["nonce"] != nil {
		t.Fatalf("DPoP retries: %v", x.dpopClaims)
	}
	for n := 1; n < len(x.dpopClaims); n++ {
		if x.dpopClaims[n]["jti"] == x.dpopClaims[n-1]["jti"] {
			t.Fatal("reused DPoP jti")
		}
	}
}

func TestTokenCredentialIdentifier(t *testing.T) {
	x := newIssuanceFixture(t)
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if x.credentialBodies[0]["identifier"] != "dataset" || x.credentialBodies[0]["configuration"] != "" {
		t.Fatalf("request=%v", x.credentialBodies)
	}
}

func TestTransactionCodeBoundary(t *testing.T) {
	for _, offered := range []bool{false, true} {
		for _, code := range []string{"", "123456"} {
			t.Run(fmt.Sprintf("offered=%t/code=%s", offered, code), func(t *testing.T) {
				x := newIssuanceFixture(t)
				f, err := x.receive()
				if err != nil {
					t.Fatal(err)
				}
				if offered {
					grant := f.grants[preAuthorizedCode]
					grant.TxCode = &TxCodeView{}
					f.grants[preAuthorizedCode] = grant
				}
				err = f.RequestToken(t.Context(), code)
				want := offered == (code != "")
				if (err == nil) != want || len(x.tokenForms) != boolInt(want) {
					t.Fatalf("err=%v forms=%v", err, x.tokenForms)
				}
				if want && x.tokenForms[0].Get("tx_code") != code {
					t.Fatalf("tx_code=%v", x.tokenForms[0])
				}
			})
		}
	}
}

func TestCredentialRequestOutsideTokenGrant(t *testing.T) {
	x := newIssuanceFixture(t)
	f := x.authorized()
	f.targets[0].Identifier = "outside"
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, ErrMalformed) || x.credentialCalls != 0 {
		t.Fatalf("err=%v credential calls=%d", err, x.credentialCalls)
	}
}

func TestUnknownTokenOutcomeCannotResend(t *testing.T) {
	x := newIssuanceFixture(t)
	x.tokenDrop = true
	f, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestToken(t.Context(), ""); err == nil {
		t.Fatal("lost token reply succeeded")
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, flow := range []*Flow{f, restored} {
		if err := flow.RequestToken(t.Context(), ""); !errors.Is(err, ErrState) {
			t.Fatalf("token resend=%v", err)
		}
		if err := flow.RequestCredentials(t.Context()); !errors.Is(err, ErrState) {
			t.Fatalf("credential send=%v", err)
		}
	}
}

func TestAttestationRequirementsAreExplicit(t *testing.T) {
	t.Run("client authentication", testWalletAttestationRequired)
	t.Run("key attestation", testKeyAttestationRequired)
}

func TestEndpointRefusalsEndFlow(t *testing.T) {
	for _, code := range []string{"credential_request_denied", "invalid_proof"} {
		t.Run(code, func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.refusal = code
			f := x.authorized()
			err := f.RequestCredentials(t.Context())
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), code) || !strings.Contains(err.Error(), "credential issuance refused") || f.issuance.State() != issuance.StateFailed || f.stage != ended {
				t.Fatalf("err=%v stage=%v state=%v", err, f.stage, f.issuance.State())
			}
			for _, ref := range f.issuance.BoundKeys() {
				if _, err := x.keys.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("key state")); !errors.Is(err, key.ErrInvalidated) {
					t.Fatalf("refused key remains: %v", err)
				}
			}
		})
	}
	t.Run("invalid grant", func(t *testing.T) {
		x := newIssuanceFixture(t)
		x.tokenRefusal = "invalid_grant"
		f, err := x.receive()
		if err != nil {
			t.Fatal(err)
		}
		err = f.RequestToken(t.Context(), "")
		if !errors.Is(err, ErrRefused) || f.stage != ended || !strings.Contains(err.Error(), "wrong transaction code") {
			t.Fatalf("err=%v stage=%v", err, f.stage)
		}
	})
}

func TestNonceEndpointSharesIssuerDPoPNonce(t *testing.T) {
	x := newIssuanceFixture(t)
	x.issuerNonce = "from-nonce-endpoint"
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if last := x.dpopClaims[len(x.dpopClaims)-1]; last["nonce"] != x.issuerNonce {
		t.Fatalf("credential nonce=%v", last)
	}
}

func TestOfferRefusesUnsupportedRequirementsBeforeToken(t *testing.T) {
	for _, kind := range []string{"null attestation", "request encryption", "response encryption"} {
		t.Run(kind, func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"] = "DPoP"
			want := errors.ErrUnsupported
			if kind == "null attestation" {
				want = ErrMalformed
				fixture.As[map[string]any](fixture.As[map[string]any](fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["proof_types_supported"])["jwt"])["key_attestations_required"] = nil
			} else {
				field := "credential_request_encryption"
				if kind == "response encryption" {
					field = "credential_response_encryption"
				}
				x.metadata[field] = map[string]any{"encryption_required": true}
			}
			_, err := x.receive()
			if !errors.Is(err, want) || len(x.tokenForms) != 0 || len(x.keys.specs) != 0 {
				t.Fatalf("err=%v tokens=%d Generate=%v", err, len(x.tokenForms), x.keys.specs)
			}
		})
	}
}

func TestTokenInputDoesNotHideConfiguration(t *testing.T) {
	f := &Flow{stage: offered, view: OfferView{Grant: preAuthorizedCode}, grants: map[string]offerGrant{preAuthorizedCode: {}}}
	if err := f.RequestToken(t.Context(), "unexpected tx_code"); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("configuration hidden: %v", err)
	}
}

func TestDPoPChallengeParameters(t *testing.T) {
	for _, header := range []string{
		`DPoP error="use_dpop_nonce", error_description="Nonce, please"`,
		`Bearer realm="other", DPoP error="use_dpop_nonce", error_description="Nonce, please"`,
	} {
		params, err := parseDPoPChallenge([]string{header})
		if err != nil || params["error"] != "use_dpop_nonce" || params["error_description"] != "Nonce, please" {
			t.Fatalf("params=%v err=%v", params, err)
		}
	}
	if _, err := parseDPoPChallenge([]string{`DPoP error="use_dpop_nonce", error="invalid_proof"`}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("duplicate challenge parameter: %v", err)
	}
}
