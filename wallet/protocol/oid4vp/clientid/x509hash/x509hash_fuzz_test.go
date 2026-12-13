package x509hash_test

import (
	"crypto/ed25519"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509hash"
)

// FuzzAuthenticate fuzzes a Verifier's signed request; LEAF, INTERMEDIATE and HASH name the fixture chain.
func FuzzAuthenticate(f *testing.F) {
	header := `{"alg":"EdDSA","x5c":["LEAF","INTERMEDIATE"],"typ":"oauth-authz-req+jwt"}`
	f.Add(header, `{"iat":0}`, "x509_hash:HASH", true)
	f.Add(header, `{"iat":0}`, "x509_hash:HASH", false)
	f.Add(`{"alg":"EdDSA","x5c":["INTERMEDIATE"]}`, `{}`, "x509_hash:HASH", true)
	f.Add(`{"alg":"EdDSA"}`, `{}`, "x509_hash:HASH", true)
	f.Add(header, `{}`, "x509_san_dns:HASH", true)
	var once sync.Once
	var authenticator *x509hash.Authenticator
	var leaf certificate
	var names *strings.Replacer
	f.Fuzz(func(t *testing.T, header, payload, clientID string, sign bool) {
		once.Do(func() {
			root := issue(t, nil, "root", setCA)
			intermediate := issue(t, &root, "intermediate", setCA)
			leaf = issue(t, &intermediate, "leaf", nil)
			names = strings.NewReplacer("LEAF", base64.StdEncoding.EncodeToString(leaf.cert.Raw), "INTERMEDIATE", base64.StdEncoding.EncodeToString(intermediate.cert.Raw), "HASH", hash(leaf.cert.Raw))
			var err error
			if authenticator, err = x509hash.New(x509hash.Options{Roots: roots(t, root.cert)}); err != nil {
				t.Fatal(err)
			}
		})
		header, clientID = names.Replace(header), names.Replace(clientID)
		r := oid4vp.SignedRequest{ClientID: clientID, SigningInput: []byte(base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))), Signature: []byte("unsigned")}
		if sign {
			r.Signature = ed25519.Sign(leaf.key, r.SigningInput)
		}
		result, err := authenticator.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
		if err != nil {
			if !errors.Is(err, presentation.ErrRefused) && !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("unclassified request refusal: %v", err)
			}
			return
		}
		var protected struct {
			X5C []string `json:"x5c"`
		}
		if err := json.Unmarshal([]byte(header), &protected); err != nil || len(protected.X5C) == 0 {
			t.Fatalf("accepted request without x5c: %v", err)
		}
		der, err := base64.StdEncoding.DecodeString(protected.X5C[0])
		if err != nil || !sign || result.Prefix != presentation.PrefixX509Hash || result.ClientID != clientID || clientID != "x509_hash:"+hash(der) {
			t.Fatalf("accepted request not bound to its signing leaf: %v", err)
		}
	})
}
