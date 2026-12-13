package oid4vci

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
)

type substitutedSigningKey struct {
	key.AllocatingStore
	replacement   key.Ref
	substitutions int
}

func (s *substitutedSigningKey) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	if s.replacement.ID != "" {
		s.substitutions++
		id = s.replacement.ID
	}
	return s.AllocatingStore.Sign(ctx, id, alg, message)
}

// signatureCause returns the unexported cause key.Ref.Signer reports when ref does not verify a Store signature.
func signatureCause(ref key.Ref) error { return ref.VerifySignature(nil, nil) }

func TestTokenRequestRefusesSignatureFromDifferentKey(t *testing.T) {
	for _, route := range []string{"DPoP", "managed attestation", "host attestation"} {
		t.Run(route, func(t *testing.T) {
			x := newIssuanceFixture(t)
			ctx := t.Context()
			store := &substitutedSigningKey{AllocatingStore: &soft.Store{}}
			refs, err := store.Generate(ctx, key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseClientInstance})
			if err != nil {
				t.Fatal(err)
			}
			store.replacement = refs[0]
			if route == "DPoP" {
				x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
				x.token["token_type"] = "DPoP"
			} else {
				enableWalletAttestation(t, x)
				x.authorization["client_attestation_pop_signing_alg_values_supported"] = []string{"ES256"}
				interceptAttestationRequests(x, func(_ http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path == "/token" && store.replacement.ID == "" {
						verifyClientAttestation(t, r, x.server.URL)
					}
					return false
				})
			}
			if route == "host attestation" {
				x.client.options.Keys = store
				x.client.options.ClientInstanceKey = &refs[1]
			} else {
				x.useGrantKeyStore(store)
			}

			f, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			x.tokenRefusal = "invalid_request"
			err = f.RequestToken(ctx, "")
			if !errors.Is(err, signatureCause(refs[0])) || store.substitutions != 1 || len(x.tokenForms) != 0 {
				t.Fatalf("wrong key: error=%v substitutions=%d token requests=%d", err, store.substitutions, len(x.tokenForms))
			}

			store.replacement = key.Ref{}
			x.tokenRefusal = ""
			if err := f.RequestToken(ctx, ""); err != nil {
				t.Fatal(err)
			}
			if len(x.tokenForms) != 1 || route == "DPoP" && len(x.dpopClaims) != 1 {
				t.Fatalf("valid key: token requests=%d DPoP proofs=%d", len(x.tokenForms), len(x.dpopClaims))
			}
		})
	}
}
