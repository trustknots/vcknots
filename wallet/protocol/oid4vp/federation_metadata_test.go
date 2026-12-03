package oid4vp_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/federation"
)

func TestFederationMetadataProvenance(t *testing.T) {
	for _, name := range []string{"trusted metadata", "attacker metadata", "invalid chain signature"} {
		t.Run(name, func(t *testing.T) {
			f := newExchangeFixture(t)
			routes := map[string]string{}
			server, httpClient := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, ok := routes[r.URL.Path]
				if !ok {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/entity-statement+jwt")
				if _, err := w.Write([]byte(body)); err != nil {
					t.Error(err)
				}
			}))
			entityID, anchorID := server.URL+"/verifier", server.URL+"/anchor"
			anchor, entity := fixture.Key(t, jose.ES384), fixture.Key(t, jose.ES256)
			responseKey, attackerKey := fixture.Key(t, jose.ES256), fixture.Key(t, jose.ES384)
			metadata := func(signer crypto.Signer, enc, alg string) map[string]any {
				return map[string]any{
					"redirect_uris": []string{f.uri},
					"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
						{Key: f.key.Public(), KeyID: "request", Algorithm: "ES256", Use: "sig"},
						{Key: signer.Public(), KeyID: "response", Algorithm: "ECDH-ES", Use: "enc"},
					}},
					"encrypted_response_enc_values_supported": []string{enc},
					"vp_formats_supported":                    map[string]any{"test": map[string]any{"alg_values": []string{alg}}},
				}
			}
			authoritative := metadata(responseKey, "A256GCM", "ES256")
			statement := func(issuer, subject string, public crypto.Signer, id string) map[string]any {
				return map[string]any{
					"iss": issuer, "sub": subject, "iat": fixture.Now.Add(-time.Minute).Unix(),
					"exp": fixture.Now.Add(time.Hour).Unix(), "jwks": keySet(t, public, id),
				}
			}
			leaf := statement(entityID, entityID, entity, "entity")
			leaf["authority_hints"] = []string{anchorID}
			leaf["metadata"] = map[string]any{"openid_relying_party": authoritative}
			anchorStatement := statement(anchorID, anchorID, anchor, "anchor")
			anchorStatement["metadata"] = map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": anchorID + "/fetch"}}
			superior := statement(anchorID, entityID, entity, "entity")
			superiorSigner := anchor
			if name == "invalid chain signature" {
				var err error
				superiorSigner, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			routes["/verifier/.well-known/openid-federation"] = signedJWT(t, entity, jose.ES256, map[string]any{"typ": "entity-statement+jwt", "kid": "entity"}, leaf)
			routes["/anchor/.well-known/openid-federation"] = signedJWT(t, anchor, jose.ES384, map[string]any{"typ": "entity-statement+jwt", "kid": "anchor"}, anchorStatement)
			routes["/anchor/fetch"] = signedJWT(t, superiorSigner, jose.ES384, map[string]any{"typ": "entity-statement+jwt", "kid": "anchor"}, superior)
			roots := &verifierRoots{roots: []credential.RootOfTrust{{Federation: &credential.FederationTrustAnchor{EntityID: anchorID, JWKS: keySet(t, anchor, "anchor")}}}}
			authenticator, err := federation.New(federation.Options{Roots: roots, Client: httpClient})
			if err != nil {
				t.Fatal(err)
			}
			client, err := oid4vp.New(f.wallet, f.http, oid4vp.Options{
				Authenticators: []oid4vp.VerifierAuthenticator{authenticator}, Now: func() time.Time { return fixture.Now },
			})
			if err != nil {
				t.Fatal(err)
			}
			claimed := authoritative
			if name == "attacker metadata" {
				claimed = metadata(attackerKey, "A128GCM", "ES384")
			}
			raw, err := json.Marshal(claimed)
			if err != nil {
				t.Fatal(err)
			}
			v := f.values(t, "direct_post.jwt")
			v.Set("client_id", "openid_federation:"+entityID)
			v.Set("client_metadata", string(raw))
			input := signedInvocation(t, v, f.key, map[string]any{"typ": "oauth-authz-req+jwt", "kid": "request"})
			e, err := client.ReceiveRequest(t.Context(), input)
			if name == "invalid chain signature" {
				if !errors.Is(err, presentation.ErrRefused) || e != nil || f.repo.reads != 0 || f.posts.Load() != 0 {
					t.Fatalf("invalid chain: exchange present=%t reads=%d posts=%d err=%v", e != nil, f.repo.reads, f.posts.Load(), err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			s := selectExchange(t, e, f.id)
			req := s.Request()
			if !reflect.DeepEqual(req.Algorithms["test"], []string{"ES256"}) {
				t.Fatalf("authenticated format algorithms = %v, want [ES256]", req.Algorithms)
			}
			wantAuth := []presentation.Authentication{{
				Prefix: presentation.PrefixOpenIDFederation, ClientID: v.Get("client_id"), Root: anchorID,
				Identity: []presentation.IdentityClaim{{Attribute: "entity_id", Value: entityID, Source: presentation.SourceFederation}},
			}}
			if !reflect.DeepEqual(req.Verifier.Authentications, wantAuth) {
				t.Fatalf("authenticated provenance = %+v, want %+v", req.Verifier.Authentications, wantAuth)
			}
			if err := s.Approve(s.Snapshot().Version); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Send(t.Context()); err != nil {
				t.Fatal(err)
			}
			form := <-f.forms
			message, err := jose.ParseEncryptedCompact(form.Get("response"), []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A256GCM})
			if err != nil {
				t.Fatalf("authenticated encryption algorithm: %v", err)
			}
			if message.Header.KeyID != "response" {
				t.Fatalf("response kid = %q", message.Header.KeyID)
			}
			payload, err := message.Decrypt(responseKey)
			if err != nil {
				t.Fatalf("authenticated response key: %v", err)
			}
			if _, err := message.Decrypt(attackerKey); err == nil {
				t.Fatal("attacker key decrypted the response")
			}
			var response struct {
				VPToken map[string][]string `json:"vp_token"`
				State   string              `json:"state"`
			}
			if err := json.Unmarshal(payload, &response); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(response.VPToken["identity"], []string{"presentation"}) || response.State != "state" {
				t.Fatalf("response = %+v", response)
			}
		})
	}
}
