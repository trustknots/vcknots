package verifierattestation

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

func FuzzVerifierAttestation(f *testing.F) {
	public := jose.JSONWebKey{Key: fixture.Key(f, jose.ES256).Public()}
	seed, err := json.Marshal(map[string]any{"iss": attesterID, "sub": "verifier.example", "exp": fixture.Now.Add(time.Minute).Unix(), "cnf": map[string]any{"jwk": public}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"iss":"https://untrusted.example","exp":0}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		roots, err := static.New(map[trust.Purpose][]trust.Root{trust.PurposeVerifiers: {attesterRoot(t)}})
		if err != nil {
			t.Fatal(err)
		}
		a, err := New(Options{Roots: roots})
		if err != nil {
			t.Fatal(err)
		}
		attestation := signedJWT(t, fixture.Key(t, jose.EdDSA), map[string]any{"typ": "verifier-attestation+jwt"}, raw)
		compact := signedJWT(t, fixture.Key(t, jose.ES256), map[string]any{"typ": "oauth-authz-req+jwt", "jwt": attestation}, []byte(`{"nonce":"n"}`))
		parts := strings.Split(compact, ".")
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		request := oid4vp.SignedRequest{ClientID: clientID, ResponseURI: responseURI, SigningInput: []byte(parts[0] + "." + parts[1]), Signature: signature}
		auth, err := a.Authenticate(t.Context(), request, credential.VerificationTime{Now: fixture.Now})
		if err != nil {
			if !errors.Is(err, presentation.ErrRefused) && !errors.Is(err, presentation.ErrMalformed) && !errors.Is(err, presentation.ErrUnauthenticated) {
				t.Fatalf("unclassified attestation error: %v", err)
			}
			return
		}
		if auth.ClientID != clientID || auth.Root != attesterID || auth.Prefix != presentation.PrefixVerifierAttestation {
			t.Fatal("attestation authenticated the wrong identity")
		}
	})
}
