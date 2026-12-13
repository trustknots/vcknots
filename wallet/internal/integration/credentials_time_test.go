package integration_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/resolve/federation"
	issuerx509 "github.com/trustknots/vcknots/wallet/trust/resolve/x509"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

type locatedFormat struct {
	*scenario.SignedFormat
	locator credential.KeyLocator
}

func (f locatedFormat) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	parsed, err := f.SignedFormat.Parse(ctx, raw)
	if err != nil {
		return credential.ParsedCredential{}, err
	}
	parsed.KeyLocators = []credential.KeyLocator{f.locator, f.locator}
	return credential.NewParsedCredential(raw, parsed)
}

type timedResolver struct {
	trust.KeyResolver
	check func(credential.ResolveRequest)
}

func (r timedResolver) Resolve(ctx context.Context, req credential.ResolveRequest) (credential.ResolvedKeys, error) {
	r.check(req)
	return r.KeyResolver.Resolve(ctx, req)
}

// Each row exercises the real resolver from Receive, including refused bounds.
func TestReceiveVerificationTime(t *testing.T) {
	for _, mechanism := range []string{"certificate", "entity statement"} {
		for _, bound := range []string{"lower at skew", "lower beyond skew", "upper at skew", "upper beyond skew"} {
			t.Run(mechanism+"/"+bound, func(t *testing.T) {
				o, f, _ := scenario.Options(t)
				o.CredentialPolicy.ClockSkew = 2 * time.Second
				lower, upper := fixture.Now.Add(-time.Hour), fixture.Now.Add(time.Hour)
				if strings.HasPrefix(bound, "lower") {
					lower = fixture.Now.Add(2 * time.Second)
				} else {
					upper = fixture.Now.Add(-2 * time.Second)
				}
				if bound == "lower beyond skew" {
					lower = lower.Add(time.Second)
				}
				if bound == "upper beyond skew" {
					upper = upper.Add(-time.Second)
				}
				var resolver trust.KeyResolver
				var locator credential.KeyLocator
				var issuer string
				if mechanism == "certificate" {
					resolver, locator = receiveCertificate(t, lower, upper)
				} else {
					resolver, locator, issuer = receiveFederation(t, lower, upper)
				}
				calls, resolves := 0, 0
				o.Now = func() time.Time { calls++; return fixture.Now.Add(time.Duration(calls-1) * time.Hour) }
				o.Formats = []wallet.Format{locatedFormat{SignedFormat: f, locator: locator}}
				o.CredentialPolicy.Issuers[0].KeyResolution = resolver.KeyResolution()
				o.KeyResolvers = []trust.KeyResolver{timedResolver{KeyResolver: resolver, check: func(req credential.ResolveRequest) {
					resolves++
					if !req.Time.Now.Equal(fixture.Now) || req.Time.ClockSkew != o.CredentialPolicy.ClockSkew {
						t.Errorf("verification time = %+v, want one clock and policy skew", req.Time)
					}
				}}}
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				_, err = w.Credentials().Receive(t.Context(), scenario.Sign(t, scenario.Payload{Name: "Ada", Issuer: issuer, ProofCount: 2}), f.ID(), credential.Expectation{Dataset: "time"})
				// Entity exp is exclusive, whereas certificate NotAfter is inclusive.
				refused := strings.Contains(bound, "beyond") || mechanism == "entity statement" && bound == "upper at skew"
				if refused && !errors.Is(err, credential.ErrRefused) || !refused && err != nil {
					t.Fatalf("Receive = %v, refused=%t", err, refused)
				}
				if calls != 1 {
					t.Fatalf("clock reads = %d, want 1", calls)
				}
				if !refused && resolves != 2 {
					t.Fatalf("resolved proofs = %d, want 2", resolves)
				}
			})
		}
	}
}

func TestImportLDPUsesWalletClockAndSkew(t *testing.T) {
	f := ldpvc.Format{}
	entry := map[string]any{"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "0", "statusListCredential": "https://issuer.example/status"}
	raw := scenario.VCWithStatus(t, f.ID(), entry)
	created := fixture.Now.Add(-time.Minute)
	now := created.Add(-2 * time.Second)
	for _, skew := range []time.Duration{2 * time.Second, time.Second} {
		o, _, _ := scenario.Options(t)
		o.Formats = []wallet.Format{f}
		o.CredentialPolicy.Formats = []string{f.ID()}
		o.CredentialPolicy.SigningAlgorithms = []string{dataintegrity.CryptosuiteEdDSARDFC2022}
		o.CredentialPolicy.ClockSkew = skew
		o.Now = func() time.Time { return now }
		w, err := wallet.New(o)
		if err != nil {
			t.Fatal(err)
		}
		event, err := w.Credentials().Import(t.Context(), raw, f.ID())
		if now.Add(skew).Before(created) {
			if !errors.Is(err, dataintegrity.ErrInvalidProof) {
				t.Fatalf("import with skew %v = %v, want invalid proof", skew, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("import with skew %v: %v", skew, err)
		}
		c, err := w.Credentials().Get(t.Context(), event.ID)
		if err != nil || !c.Verification().At.Equal(now) {
			t.Fatalf("verification time = %v, error = %v, want %v", c.Verification().At, err, now)
		}
	}
}

func receiveCertificate(t *testing.T, lower, upper time.Time) (trust.KeyResolver, credential.KeyLocator) {
	t.Helper()
	private := fixture.Key(t, jose.EdDSA)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root"}, NotBefore: fixture.Now.Add(-24 * time.Hour), NotAfter: fixture.Now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Issuer"}, NotBefore: lower, NotAfter: upper, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := static.New(map[trust.Purpose][]trust.Root{trust.PurposeIssuerKeys: {{Certificate: rootDER}}})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := issuerx509.New(issuerx509.Options{Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	return resolver, credential.KeyLocator{X5C: [][]byte{leafDER}}
}

func receiveFederation(t *testing.T, lower, upper time.Time) (trust.KeyResolver, credential.KeyLocator, string) {
	t.Helper()
	public := jose.JSONWebKey{Key: fixture.Key(t, jose.EdDSA).Public(), KeyID: "signing", Use: "sig", Algorithm: string(jose.EdDSA)}
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}}
	var issuer, anchor string
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/entity-statement+jwt")
		claims := map[string]any{"iat": fixture.Now.Add(-time.Hour).Unix(), "exp": fixture.Now.Add(time.Hour).Unix(), "jwks": keys}
		switch r.URL.Path {
		case "/issuer/.well-known/openid-federation":
			claims["iss"], claims["sub"] = issuer, issuer
			claims["authority_hints"] = []string{anchor}
			claims["metadata"] = map[string]any{"openid_credential_issuer": map[string]any{"jwks": keys}}
			claims["iat"], claims["exp"] = lower.Unix(), upper.Unix()
		case "/anchor/.well-known/openid-federation":
			claims["iss"], claims["sub"] = anchor, anchor
			claims["metadata"] = map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": anchor + "/fetch"}}
		case "/anchor/fetch":
			claims["iss"], claims["sub"] = anchor, issuer
		default:
			http.NotFound(w, r)
			return
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{Key: fixture.Key(t, jose.EdDSA), KeyID: "signing"}}, (&jose.SignerOptions{}).WithType("entity-statement+jwt"))
		if err != nil {
			t.Error(err)
			return
		}
		raw, err := json.Marshal(claims)
		if err != nil {
			t.Error(err)
			return
		}
		signed, err := signer.Sign(raw)
		if err != nil {
			t.Error(err)
			return
		}
		token, err := signed.CompactSerialize()
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := fmt.Fprint(w, token); err != nil {
			t.Error(err)
		}
	}))
	issuer, anchor = server.URL+"/issuer", server.URL+"/anchor"
	jwks, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := static.New(map[trust.Purpose][]trust.Root{trust.PurposeIssuerKeys: {{Federation: &trust.FederationAnchor{EntityID: anchor, JWKS: jwks}}}})
	if err != nil {
		t.Fatal(err)
	}
	issuerURL, err := url.Parse(issuer)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := federation.New(federation.Options{Roots: roots, Client: client, AllowHost: func(host string) bool { return host == issuerURL.Hostname() }})
	if err != nil {
		t.Fatal(err)
	}
	return resolver, credential.KeyLocator{KeyID: "signing"}, issuer
}
