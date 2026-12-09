package x509sandns_test

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509sandns"
)

// FuzzAuthenticate fuzzes a Verifier's signed request; LEAF and ROOT name the fixture chain.
func FuzzAuthenticate(f *testing.F) {
	header := `{"alg":"EdDSA","x5c":["LEAF"],"typ":"oauth-authz-req+jwt"}`
	f.Add(header, `{"iat":0}`, "x509_san_dns:verifier.example", "https://verifier.example/response", "", true)
	f.Add(header, `{"iat":0}`, "x509_san_dns:OTHER.example", "", "https://wallet.example", true)
	f.Add(header, `{}`, "x509_san_dns:verifier.example", "https://attacker.example/response", "", true)
	f.Add(header, `{}`, "x509_san_dns:unlisted.example", "https://unlisted.example/", "", true)
	f.Add(`{"alg":"EdDSA","x5c":["ROOT"]}`, `{}`, "x509_san_dns:verifier.example", "https://verifier.example/", "", true)
	f.Add(header, `{}`, "x509_san_dns:verifier.example", "https://verifier.example/", "", false)
	var once sync.Once
	var authenticator *x509sandns.Authenticator
	var p pki
	var names *strings.Replacer
	f.Fuzz(func(t *testing.T, header, payload, clientID, responseURI, origin string, sign bool) {
		once.Do(func() {
			p = newPKI(t, nil)
			names = strings.NewReplacer("LEAF", base64.StdEncoding.EncodeToString(p.leaf.Raw), "ROOT", base64.StdEncoding.EncodeToString(p.root.Raw))
			var err error
			if authenticator, err = x509sandns.New(options(t, p)); err != nil {
				t.Fatal(err)
			}
		})
		header = names.Replace(header)
		r := oid4vp.SignedRequest{ClientID: clientID, ResponseURI: responseURI, Origin: origin, SigningInput: []byte(base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))), Signature: []byte("unsigned")}
		if sign {
			signature, err := p.leafKey.Sign(nil, r.SigningInput, crypto.Hash(0))
			if err != nil {
				t.Fatal(err)
			}
			r.Signature = signature
		}
		result, err := authenticator.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
		if err != nil {
			if !errors.Is(err, presentation.ErrRefused) && !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("unclassified request refusal: %v", err)
			}
			return
		}
		name, ok := strings.CutPrefix(clientID, "x509_san_dns:")
		var protected struct {
			X5C []string `json:"x5c"`
		}
		if err := json.Unmarshal([]byte(header), &protected); err != nil || !ok || !sign || len(protected.X5C) == 0 {
			t.Fatalf("accepted request without prefix, signature or x5c: %v", err)
		}
		der, err := base64.StdEncoding.DecodeString(protected.X5C[0])
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil || !slices.ContainsFunc(leaf.DNSNames, func(san string) bool { return strings.EqualFold(san, name) }) {
			t.Fatalf("accepted client_id outside the leaf DNS SANs: %v", err)
		}
		if origin == "" {
			endpoint, err := url.Parse(responseURI)
			if err != nil || !strings.EqualFold(endpoint.Hostname(), name) {
				t.Fatalf("accepted response_uri on another host: %v", err)
			}
		}
		if result.Prefix != presentation.PrefixX509SANDNS || result.ClientID != clientID {
			t.Fatal("authentication lost its client_id")
		}
	})
}
