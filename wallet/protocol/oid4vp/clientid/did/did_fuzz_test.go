package did_test

import (
	"crypto/ed25519"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"strings"
	"sync"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/did"
)

// FuzzAuthenticate fuzzes a Verifier's signed request; DID and JWK name the fixture signing key.
func FuzzAuthenticate(f *testing.F) {
	f.Add(`{"alg":"EdDSA","kid":"DID#0","typ":"oauth-authz-req+jwt"}`, `{}`, "decentralized_identifier:DID", true)
	f.Add(`{"alg":"EdDSA","kid":"DID#0","jwk":JWK}`, `{}`, "decentralized_identifier:DID", true)
	f.Add(`{"alg":"EdDSA","kid":"DID#0","jwk":{"kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}`, `{}`, "decentralized_identifier:DID", true)
	f.Add(`{"alg":"EdDSA","kid":"DID"}`, `{}`, "decentralized_identifier:DID", true)
	f.Add(`{"alg":"EdDSA","kid":"did:web:verifier.example#0"}`, `{}`, "decentralized_identifier:did:web:verifier.example", true)
	f.Add(`{"alg":"EdDSA","kid":"DID#0"}`, `{}`, "decentralized_identifier:DID", false)
	f.Add(`{"alg":"EdDSA","kid":"DID#0"}`, `{}`, "decentralized_identifier:did:jwk:other", true)
	private := fixture.As[ed25519.PrivateKey](fixture.Key(f, jose.EdDSA))
	var once sync.Once
	var authenticator *did.Authenticator
	var names *strings.Replacer
	f.Fuzz(func(t *testing.T, header, payload, clientID string, sign bool) {
		once.Do(func() {
			public := publicJWK(t, private)
			names = strings.NewReplacer("DID", "did:jwk:"+base64.RawURLEncoding.EncodeToString(public), "JWK", string(public))
			var err error
			if authenticator, err = did.New(did.Options{Methods: []string{"jwk", "key"}}); err != nil {
				t.Fatal(err)
			}
		})
		header, clientID = names.Replace(header), names.Replace(clientID)
		r := oid4vp.SignedRequest{ClientID: clientID, SigningInput: []byte(base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))), Signature: []byte("unsigned")}
		if sign {
			r.Signature = ed25519.Sign(private, r.SigningInput)
		}
		result, err := authenticator.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
		if err != nil {
			if !errors.Is(err, presentation.ErrRefused) && !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("unclassified request refusal: %v", err)
			}
			return
		}
		var protected struct {
			KeyID string `json:"kid"`
		}
		if err := json.Unmarshal([]byte(header), &protected); err != nil || !sign {
			t.Fatalf("accepted request without a signed header: %v", err)
		}
		kidDID, fragment, _ := strings.Cut(protected.KeyID, "#")
		if fragment == "" || clientID != "decentralized_identifier:"+kidDID || result.Prefix != presentation.PrefixDecentralizedIdentifier || result.ClientID != clientID {
			t.Fatal("accepted request not bound to its kid DID")
		}
	})
}
