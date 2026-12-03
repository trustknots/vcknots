package x509sandns_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/x509chain"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509sandns"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

type pki struct {
	root, leaf *x509.Certificate
	rootKey    crypto.Signer
	leafKey    crypto.Signer
}

func newPKI(t *testing.T, edit func(*x509.Certificate)) pki {
	t.Helper()
	p := pki{rootKey: fixture.Key(t, jose.ES256), leafKey: fixture.Key(t, jose.EdDSA)}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Verifier Root"},
		NotBefore: fixture.Now.Add(-72 * time.Hour), NotAfter: fixture.Now.Add(72 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	p.root = certificate(t, root, root, p.rootKey, p.rootKey)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Unshown Common Name", Organization: []string{"Verifier One", "Verifier Two"}},
		NotBefore: fixture.Now.Add(-48 * time.Hour), NotAfter: fixture.Now.Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, DNSNames: []string{"verifier.example", "other.example"},
		URIs: []*url.URL{{Scheme: "https", Host: "verifier.example", Path: "/identity"}},
	}
	if edit != nil {
		edit(leaf)
	}
	p.leaf = certificate(t, leaf, p.root, p.leafKey, p.rootKey)
	return p
}

func certificate(t *testing.T, template, parent *x509.Certificate, public, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func signRequest(t *testing.T, p pki, request oid4vp.SignedRequest, header map[string]any, iat time.Time) oid4vp.SignedRequest {
	t.Helper()
	if header == nil {
		header = map[string]any{"x5c": []string{base64.StdEncoding.EncodeToString(p.leaf.Raw)}, "typ": "oauth-authz-req+jwt"}
	}
	payload, err := json.Marshal(map[string]any{"client_id": request.ClientID, "response_uri": request.ResponseURI, "iat": iat.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	token, err := jws.Sign(jose.EdDSA, header, payload, func(message []byte) ([]byte, error) {
		return p.leafKey.Sign(nil, message, crypto.Hash(0))
	})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	request.SigningInput = []byte(parts[0] + "." + parts[1])
	request.Signature, err = base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func roots(t *testing.T, configured map[credential.TrustPurpose][]credential.RootOfTrust) wallet.RootsOfTrust {
	t.Helper()
	provider, err := static.New(configured)
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func options(t *testing.T, p pki) x509sandns.Options {
	t.Helper()
	return x509sandns.Options{
		Roots: roots(t, map[credential.TrustPurpose][]credential.RootOfTrust{credential.TrustPurposeVerifiers: {{Certificate: p.root.Raw}}}),
	}
}

func TestAuthenticate(t *testing.T) {
	for _, tt := range []struct {
		name   string
		leaf   func(*x509.Certificate)
		edit   func(*oid4vp.SignedRequest)
		tamper func(*oid4vp.SignedRequest)
		roots  func(*testing.T, pki) wallet.RootsOfTrust
		header map[string]any
		cause  error
		want   error
	}{
		{name: "valid"},
		{name: "valid roots of other kinds", roots: func(t *testing.T, p pki) wallet.RootsOfTrust {
			return rootList{
				{Attester: &credential.VerifierAttester{Issuer: "https://attester.example", JWKS: []byte(`{"keys":[]}`)}},
				{Federation: &credential.FederationTrustAnchor{EntityID: "https://federation.example", JWKS: []byte(`{"keys":[]}`)}},
				{Certificate: p.root.Raw},
			}
		}},
		{name: "case insensitive", edit: func(r *oid4vp.SignedRequest) {
			r.ClientID = "x509_san_dns:VERIFIER.EXAMPLE"
			r.ResponseURI = "https://Verifier.Example:8443/response"
		}},
		{name: "untrusted root", roots: func(t *testing.T, p pki) wallet.RootsOfTrust {
			other := *p.root
			other.PublicKey = p.leafKey.Public()
			other.SignatureAlgorithm = 0
			cert := certificate(t, &other, &other, p.leafKey, p.leafKey)
			return roots(t, map[credential.TrustPurpose][]credential.RootOfTrust{credential.TrustPurposeVerifiers: {{Certificate: cert.Raw}}})
		}, want: presentation.ErrRefused, cause: x509chain.ErrUntrusted},
		{name: "expired", leaf: func(c *x509.Certificate) { c.NotAfter = fixture.Now.Add(-time.Minute) }, want: presentation.ErrRefused, cause: x509chain.ErrUntrusted},
		{name: "SAN mismatch", leaf: func(c *x509.Certificate) { c.DNSNames = []string{"different.example"} }, want: presentation.ErrRefused},
		{name: "URI SAN is not DNS", leaf: func(c *x509.Certificate) { c.DNSNames = nil }, want: presentation.ErrRefused},
		{name: "CommonName is not DNS", leaf: func(c *x509.Certificate) { c.DNSNames = nil; c.Subject.CommonName = "verifier.example" }, want: presentation.ErrRefused},
		{name: "wildcard SAN", leaf: func(c *x509.Certificate) { c.DNSNames = []string{"*.example"} }, want: presentation.ErrRefused},
		{name: "wildcard client ID", leaf: func(c *x509.Certificate) { c.DNSNames = []string{"*.example"} }, edit: func(r *oid4vp.SignedRequest) {
			r.ClientID = "x509_san_dns:*.example"
			r.ResponseURI = "https://*.example/response"
		}, want: presentation.ErrRefused},
		{name: "IP client ID", edit: func(r *oid4vp.SignedRequest) {
			r.ClientID = "x509_san_dns:127.0.0.1"
			r.ResponseURI = "https://127.0.0.1/response"
		}, want: presentation.ErrRefused},
		{name: "invalid DNS label", edit: func(r *oid4vp.SignedRequest) { r.ClientID = "x509_san_dns:-verifier.example" }, want: presentation.ErrRefused},
		{name: "wrong prefix", edit: func(r *oid4vp.SignedRequest) { r.ClientID = "x509_hash:verifier.example" }, want: presentation.ErrRefused},
		{name: "empty response URI", edit: func(r *oid4vp.SignedRequest) { r.ResponseURI = "" }, want: presentation.ErrRefused},
		{name: "response URI host mismatch", edit: func(r *oid4vp.SignedRequest) { r.ResponseURI = "https://attacker.example/response" }, want: presentation.ErrRefused},
		{name: "response URI sibling SAN", edit: func(r *oid4vp.SignedRequest) { r.ResponseURI = "https://other.example/response" }, want: presentation.ErrRefused},
		{name: "malformed response URI", edit: func(r *oid4vp.SignedRequest) { r.ResponseURI = ":%" }, want: presentation.ErrRefused},
		{name: "relative response URI", edit: func(r *oid4vp.SignedRequest) { r.ResponseURI = "//verifier.example/response" }, want: presentation.ErrRefused},
		{name: "missing x5c", header: map[string]any{"typ": "oauth-authz-req+jwt"}, want: presentation.ErrRefused, cause: x509chain.ErrMalformed},
		{name: "invalid x5c", header: map[string]any{"x5c": []string{"%%%"}}, want: presentation.ErrRefused, cause: x509chain.ErrMalformed},
		{name: "different signing key", tamper: func(r *oid4vp.SignedRequest) {
			r.Signature = ed25519.Sign(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, 32)), r.SigningInput)
		}, want: presentation.ErrRefused, cause: jws.ErrSignature},
		{name: "changed payload", tamper: func(r *oid4vp.SignedRequest) {
			head, _, _ := strings.Cut(string(r.SigningInput), ".")
			r.SigningInput = []byte(head + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"client_id":"attacker"}`)))
		}, want: presentation.ErrRefused, cause: jws.ErrSignature},
		{name: "header substitution", tamper: func(r *oid4vp.SignedRequest) {
			header, err := r.ProtectedHeader()
			if err != nil {
				t.Fatal(err)
			}
			_, payload, _ := strings.Cut(string(r.SigningInput), ".")
			r.SigningInput = []byte(base64.RawURLEncoding.EncodeToString(append([]byte(`{"changed":true,`), header[1:]...)) + "." + payload)
		}, want: presentation.ErrRefused, cause: jws.ErrSignature},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := newPKI(t, tt.leaf)
			o := options(t, p)
			if tt.roots != nil {
				o.Roots = tt.roots(t, p)
			}
			a, err := x509sandns.New(o)
			if err != nil {
				t.Fatal(err)
			}
			request := oid4vp.SignedRequest{ClientID: "x509_san_dns:verifier.example", ResponseURI: "https://verifier.example/response"}
			if tt.edit != nil {
				tt.edit(&request)
			}
			request = signRequest(t, p, request, tt.header, fixture.Now)
			if tt.tamper != nil {
				tt.tamper(&request)
			}
			got, err := a.Authenticate(t.Context(), request, credential.VerificationTime{Now: fixture.Now})
			if !errors.Is(err, tt.want) || tt.cause != nil && !errors.Is(err, tt.cause) {
				t.Fatalf("Authenticate = %+v, %v; want %v with %v", got, err, tt.want, tt.cause)
			}
			if tt.want != nil {
				if !reflect.DeepEqual(got, presentation.Authentication{}) || errors.Is(err, wallet.ErrConfig) {
					t.Fatalf("refusal leaked authentication or matched ErrConfig: %+v, %v", got, err)
				}
				return
			}
			want := presentation.Authentication{
				Prefix: presentation.PrefixX509SANDNS, ClientID: request.ClientID, Root: x509chain.Hash(p.root.Raw),
				Identity: []presentation.IdentityClaim{
					{Attribute: "organization", Value: "Verifier One", Source: presentation.SourceCertificate},
					{Attribute: "organization", Value: "Verifier Two", Source: presentation.SourceCertificate},
					{Attribute: "dns", Value: "verifier.example", Source: presentation.SourceCertificate},
					{Attribute: "dns", Value: "other.example", Source: presentation.SourceCertificate},
					{Attribute: "uri", Value: "https://verifier.example/identity", Source: presentation.SourceCertificate},
				},
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("Authenticate = %+v; want %+v", got, want)
			}
		})
	}
}

type unavailableRoots struct{ cause error }

func (r unavailableRoots) Roots(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	return nil, r.cause
}

type rootList []credential.RootOfTrust

func (r rootList) Roots(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	return r, nil
}

func TestAuthenticateRootValidation(t *testing.T) {
	p := newPKI(t, nil)
	valid := signRequest(t, p, oid4vp.SignedRequest{ClientID: "x509_san_dns:verifier.example", ResponseURI: "https://verifier.example/response"}, nil, fixture.Now)
	federation := &credential.FederationTrustAnchor{EntityID: "https://federation.example", JWKS: []byte(`{"keys":[]}`)}
	attester := &credential.VerifierAttester{Issuer: "https://attester.example", JWKS: []byte(`{"keys":[]}`)}
	for _, tt := range []struct {
		name  string
		root  credential.RootOfTrust
		first []byte
	}{
		{name: "empty root"},
		{name: "empty certificate", root: credential.RootOfTrust{Certificate: []byte{}}},
		{name: "certificate and federation", root: credential.RootOfTrust{Certificate: p.root.Raw, Federation: federation}},
		{name: "certificate and attester", root: credential.RootOfTrust{Certificate: p.root.Raw, Attester: attester}},
		{name: "federation and attester", root: credential.RootOfTrust{Federation: federation, Attester: attester}},
		{name: "all kinds", root: credential.RootOfTrust{Certificate: p.root.Raw, Federation: federation, Attester: attester}},
		{name: "attester without issuer", root: credential.RootOfTrust{Attester: &credential.VerifierAttester{JWKS: attester.JWKS}}},
		{name: "attester without JWKS", root: credential.RootOfTrust{Attester: &credential.VerifierAttester{Issuer: attester.Issuer}}},
		{name: "attester with blank JWKS", root: credential.RootOfTrust{Attester: &credential.VerifierAttester{Issuer: attester.Issuer, JWKS: []byte(" \t\r\n")}}},
		{name: "empty root before certificate parsing", first: []byte("bad DER")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first := p.root.Raw
			if tt.first != nil {
				first = tt.first
			}
			a, err := x509sandns.New(x509sandns.Options{
				Roots: rootList{{Certificate: first}, tt.root},
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, request := range []oid4vp.SignedRequest{valid, {}} {
				got, err := a.Authenticate(t.Context(), request, credential.VerificationTime{Now: fixture.Now})
				if !errors.Is(err, wallet.ErrConfig) || errors.Is(err, presentation.ErrRefused) || !strings.Contains(err.Error(), "root 1:") {
					t.Fatalf("Authenticate = %+v, %v; want ErrConfig at root 1 without ErrRefused", got, err)
				}
				if !reflect.DeepEqual(got, presentation.Authentication{}) {
					t.Fatalf("invalid root authenticated: %+v", got)
				}
			}
		})
	}
}

func TestConfiguration(t *testing.T) {
	for _, roots := range []wallet.RootsOfTrust{nil, (*static.RootsOfTrust)(nil)} {
		if _, err := x509sandns.New(x509sandns.Options{Roots: roots}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("New without roots = %v", err)
		}
	}
	p := newPKI(t, nil)
	o := options(t, p)
	if _, err := x509sandns.New(o); err != nil {
		t.Fatalf("New with roots = %v", err)
	}
	zero := &x509sandns.Authenticator{}
	if _, err := zero.Authenticate(t.Context(), oid4vp.SignedRequest{}, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("zero Authenticator = %v", err)
	}
	o = options(t, p)
	a, err := x509sandns.New(o)
	if err != nil {
		t.Fatal(err)
	}
	valid := signRequest(t, p, oid4vp.SignedRequest{ClientID: "x509_san_dns:verifier.example", ResponseURI: "https://verifier.example/response"}, nil, fixture.Now)
	for _, verification := range []credential.VerificationTime{{}, {Now: fixture.Now, ClockSkew: -time.Nanosecond}} {
		for _, request := range []oid4vp.SignedRequest{{}, valid} {
			if _, err := a.Authenticate(t.Context(), request, verification); !errors.Is(err, wallet.ErrConfig) || errors.Is(err, presentation.ErrRefused) {
				t.Fatalf("verification time %+v = %v; want ErrConfig without ErrRefused", verification, err)
			}
		}
	}
	for _, tt := range []struct {
		name  string
		roots wallet.RootsOfTrust
		want  error
	}{
		{"no roots, malformed request", roots(t, nil), wallet.ErrConfig},
		{"issuer roots only, malformed request", roots(t, map[credential.TrustPurpose][]credential.RootOfTrust{credential.TrustPurposeIssuerKeys: {{Certificate: p.root.Raw}}}), wallet.ErrConfig},
		{"bad root, malformed request", roots(t, map[credential.TrustPurpose][]credential.RootOfTrust{credential.TrustPurposeVerifiers: {{Certificate: []byte("bad DER")}}}), wallet.ErrConfig},
		{"root source unavailable", unavailableRoots{context.DeadlineExceeded}, wallet.ErrUnavailable},
		{"root source misconfigured", unavailableRoots{wallet.ErrConfig}, wallet.ErrConfig},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, err := x509sandns.New(x509sandns.Options{Roots: tt.roots})
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.Authenticate(t.Context(), oid4vp.SignedRequest{}, credential.VerificationTime{Now: fixture.Now})
			if !errors.Is(err, tt.want) || errors.Is(err, presentation.ErrRefused) {
				t.Fatalf("Authenticate = %v; want %v without ErrRefused", err, tt.want)
			}
			if tt.name == "root source unavailable" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("lost root source cause: %v", err)
			}
		})
	}
}

func TestCRLUsesCurrentClock(t *testing.T) {
	historical := fixture.Now.Add(-24 * time.Hour)
	var crl []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(crl); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	p := newPKI(t, func(c *x509.Certificate) { c.CRLDistributionPoints = []string{server.URL} })
	var err error
	crl, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: historical.Add(-time.Hour), NextUpdate: historical.Add(time.Hour),
	}, p.root, p.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	chainOptions := x509chain.Options{Roots: [][]byte{p.root.Raw}, Now: historical, CRL: &x509chain.CRLOptions{Client: server.Client()}}
	if _, err := x509chain.Verify(t.Context(), [][]byte{p.leaf.Raw}, chainOptions); err != nil {
		t.Fatalf("historical positive control = %v", err)
	}
	o := options(t, p)
	o.CRLClient = server.Client()
	a, err := x509sandns.New(o)
	if err != nil {
		t.Fatal(err)
	}
	request := signRequest(t, p, oid4vp.SignedRequest{ClientID: "x509_san_dns:verifier.example", ResponseURI: "https://verifier.example/response"}, nil, historical)
	_, err = a.Authenticate(t.Context(), request, credential.VerificationTime{Now: fixture.Now})
	if !errors.Is(err, presentation.ErrRefused) || !errors.Is(err, x509chain.ErrCRLStale) || errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("historical request with a stale CRL = %v; want ErrRefused with ErrCRLStale", err)
	}
	o.CRLClient = nil
	a, err = x509sandns.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Authenticate(t.Context(), request, credential.VerificationTime{Now: fixture.Now}); err != nil {
		t.Fatalf("CRL checking off by default = %v", err)
	}
}

func TestCRLRefusals(t *testing.T) {
	for _, tt := range []struct {
		name         string
		want         error
		cause        error
		wantFetches  int32
		status       int
		dnsName      string
		badSignature bool
		revoked      bool
		invalid      bool
	}{
		{name: "current", wantFetches: 1},
		{name: "revoked", want: presentation.ErrRefused, cause: x509chain.ErrRevoked, wantFetches: 1, revoked: true},
		{name: "invalid", want: presentation.ErrRefused, cause: x509chain.ErrCRLInvalid, wantFetches: 1, invalid: true},
		{name: "unavailable", want: wallet.ErrUnavailable, cause: x509chain.ErrCRLUnavailable, wantFetches: 1, status: http.StatusServiceUnavailable},
		{name: "bad signature before unavailable", want: presentation.ErrRefused, cause: jws.ErrSignature, status: http.StatusServiceUnavailable, badSignature: true},
		{name: "SAN mismatch before unavailable", want: presentation.ErrRefused, status: http.StatusServiceUnavailable, dnsName: "different.example"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var body []byte
			var fetches atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fetches.Add(1)
				if tt.status != 0 {
					w.WriteHeader(tt.status)
					return
				}
				if _, err := w.Write(body); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			p := newPKI(t, func(c *x509.Certificate) {
				c.CRLDistributionPoints = []string{server.URL}
				if tt.dnsName != "" {
					c.DNSNames = []string{tt.dnsName}
				}
			})
			list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: fixture.Now.Add(-time.Hour), NextUpdate: fixture.Now.Add(time.Hour)}
			if tt.revoked {
				list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: p.leaf.SerialNumber, RevocationTime: fixture.Now.Add(-time.Minute)}}
			}
			var err error
			body, err = x509.CreateRevocationList(rand.Reader, list, p.root, p.rootKey)
			if err != nil {
				t.Fatal(err)
			}
			if tt.invalid {
				body = []byte("bad CRL")
			}
			o := options(t, p)
			o.CRLClient = server.Client()
			a, err := x509sandns.New(o)
			if err != nil {
				t.Fatal(err)
			}
			request := signRequest(t, p, oid4vp.SignedRequest{ClientID: "x509_san_dns:verifier.example", ResponseURI: "https://verifier.example/response"}, nil, fixture.Now)
			if tt.badSignature {
				request.Signature = ed25519.Sign(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, 32)), request.SigningInput)
			}
			got, err := a.Authenticate(t.Context(), request, credential.VerificationTime{Now: fixture.Now})
			if !errors.Is(err, tt.want) || tt.cause != nil && !errors.Is(err, tt.cause) {
				t.Fatalf("Authenticate = %+v, %v; want %v with %v", got, err, tt.want, tt.cause)
			}
			if errors.Is(tt.want, presentation.ErrRefused) && errors.Is(err, wallet.ErrUnavailable) {
				t.Fatalf("chain refusal is retryable: %v", err)
			}
			if got := fetches.Load(); got != tt.wantFetches {
				t.Fatalf("CRL fetches = %d; want %d", got, tt.wantFetches)
			}
		})
	}
}

func TestCertificateVerificationTime(t *testing.T) {
	p := newPKI(t, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = fixture.Now.Add(-time.Second), fixture.Now.Add(time.Second)
	})
	a, err := x509sandns.New(options(t, p))
	if err != nil {
		t.Fatal(err)
	}
	r := signRequest(t, p, oid4vp.SignedRequest{ClientID: "x509_san_dns:verifier.example", ResponseURI: "https://verifier.example/response"}, nil, fixture.Now)
	for _, skew := range []time.Duration{0, time.Second} {
		for _, offset := range []time.Duration{-2*time.Second - skew, -time.Second - skew, -time.Second - skew + time.Nanosecond, time.Second + skew - time.Nanosecond, time.Second + skew, 2*time.Second + skew} {
			t.Run(fmt.Sprintf("skew=%s/offset=%s", skew, offset), func(t *testing.T) {
				_, err := a.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now.Add(offset), ClockSkew: skew})
				if offset < -time.Second-skew || offset > time.Second+skew {
					if !errors.Is(err, presentation.ErrRefused) || !errors.Is(err, x509chain.ErrUntrusted) {
						t.Fatalf("certificate validity = %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
