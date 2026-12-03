package oid4vp_test

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/federation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/verifierattestation"
)

type verifierRoots struct{ roots []credential.RootOfTrust }

func (r *verifierRoots) Roots(_ context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	if purpose != credential.TrustPurposeVerifiers {
		return nil, fmt.Errorf("unexpected trust purpose %d", purpose)
	}
	return r.roots, nil
}

func keySet(t *testing.T, signer crypto.Signer, id string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signer.Public(), KeyID: id}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func numericDate(at time.Time) json.RawMessage {
	return json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
}

func attestationRequest(t *testing.T, f *exchangeFixture, expiry time.Time) (oid4vp.VerifierAuthenticator, *verifierRoots, string) {
	t.Helper()
	attester := fixture.Key(t, jose.ES384)
	roots := &verifierRoots{roots: []credential.RootOfTrust{{Attester: &credential.VerifierAttester{
		Issuer: "https://attester.example", JWKS: keySet(t, attester, "attester"),
	}}}}
	a, err := verifierattestation.New(verifierattestation.Options{Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	attestation := signedJWT(t, attester, jose.ES384, map[string]any{"typ": "verifier-attestation+jwt", "kid": "attester"}, map[string]any{
		"iss": "https://attester.example", "sub": "verifier.example", "exp": numericDate(expiry),
		"cnf": map[string]any{"jwk": jose.JSONWebKey{Key: f.key.Public()}}, "redirect_uris": []string{f.uri},
	})
	v := f.values(t, "direct_post")
	v.Set("client_id", "verifier_attestation:verifier.example")
	input := signedInvocation(t, v, f.key, map[string]any{"typ": "oauth-authz-req+jwt", "jwt": attestation})
	return a, roots, input
}

func federationRequest(t *testing.T, f *exchangeFixture, expiry time.Time) (oid4vp.VerifierAuthenticator, string) {
	t.Helper()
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
	anchor := fixture.Key(t, jose.ES384)
	entity := fixture.Key(t, jose.ES256)
	statement := func(issuer, subject string, public crypto.Signer, id string) map[string]any {
		return map[string]any{
			"iss": issuer, "sub": subject, "iat": fixture.Now.Add(-time.Minute).Unix(),
			"exp": fixture.Now.Add(time.Hour).Unix(), "jwks": keySet(t, public, id),
		}
	}
	leaf := statement(entityID, entityID, entity, "entity")
	leaf["exp"] = numericDate(expiry)
	leaf["authority_hints"] = []string{anchorID}
	leaf["metadata"] = map[string]any{"openid_relying_party": map[string]any{
		"redirect_uris": []string{f.uri}, "jwks": keySet(t, f.key, "request"),
	}}
	anchorStatement := statement(anchorID, anchorID, anchor, "anchor")
	anchorStatement["metadata"] = map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": anchorID + "/fetch"}}
	superior := statement(anchorID, entityID, entity, "entity")
	routes["/verifier/.well-known/openid-federation"] = signedJWT(t, entity, jose.ES256, map[string]any{"typ": "entity-statement+jwt", "kid": "entity"}, leaf)
	routes["/anchor/.well-known/openid-federation"] = signedJWT(t, anchor, jose.ES384, map[string]any{"typ": "entity-statement+jwt", "kid": "anchor"}, anchorStatement)
	routes["/anchor/fetch"] = signedJWT(t, anchor, jose.ES384, map[string]any{"typ": "entity-statement+jwt", "kid": "anchor"}, superior)
	roots := &verifierRoots{roots: []credential.RootOfTrust{{Federation: &credential.FederationTrustAnchor{EntityID: anchorID, JWKS: keySet(t, anchor, "anchor")}}}}
	a, err := federation.New(federation.Options{Roots: roots, Client: httpClient})
	if err != nil {
		t.Fatal(err)
	}
	v := f.values(t, "direct_post")
	v.Set("client_id", "openid_federation:"+entityID)
	return a, signedInvocation(t, v, f.key, map[string]any{"typ": "oauth-authz-req+jwt", "kid": "request"})
}

func TestReceiveAuthenticationClock(t *testing.T) {
	for _, kind := range []string{"attestation", "entity statement"} {
		for _, delta := range []time.Duration{time.Nanosecond, 0, -time.Nanosecond, -time.Second} {
			t.Run(fmt.Sprintf("%s/%s", kind, delta), func(t *testing.T) {
				f := newExchangeFixture(t)
				now := fixture.Now.Add(500 * time.Millisecond)
				expiry := now.Add(-time.Second + delta)
				var authenticator oid4vp.VerifierAuthenticator
				var input string
				if kind == "attestation" {
					authenticator, _, input = attestationRequest(t, f, expiry)
				} else {
					authenticator, input = federationRequest(t, f, expiry)
				}
				reads := 0
				client, err := oid4vp.New(f.wallet, f.http, oid4vp.Options{
					Authenticators: []oid4vp.VerifierAuthenticator{authenticator}, ClockSkew: time.Second,
					Now: func() time.Time { reads++; return now.Add(time.Duration(reads-1) * time.Hour) },
				})
				if err != nil {
					t.Fatal(err)
				}
				e, err := client.ReceiveRequest(t.Context(), input)
				if delta > 0 {
					if err != nil || e == nil || f.repo.reads == 0 {
						t.Fatalf("valid fractional expiry refused: %v", err)
					}
				} else if !errors.Is(err, presentation.ErrRefused) || e != nil || f.repo.reads != 0 {
					t.Fatalf("expired request: exchange=%v reads=%d err=%v", e, f.repo.reads, err)
				}
				if reads != 1 || f.posts.Load() != 0 {
					t.Fatalf("clock reads=%d response posts=%d", reads, f.posts.Load())
				}
			})
		}
	}
}
