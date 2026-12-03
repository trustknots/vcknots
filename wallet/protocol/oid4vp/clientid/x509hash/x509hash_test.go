package x509hash_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/x509chain"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509hash"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

type certificate struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
}

func issue(t *testing.T, parent *certificate, name string, edit func(*x509.Certificate)) certificate {
	t.Helper()
	seed := sha256.Sum256([]byte(name))
	key := ed25519.NewKeyFromSeed(seed[:])
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(seed[:8]),
		Subject:      pkix.Name{CommonName: name, Organization: []string{name + " Organization"}},
		NotBefore:    fixture.Now.Add(-24 * time.Hour), NotAfter: fixture.Now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if edit != nil {
		edit(tmpl)
	}
	issuer, signer := tmpl, key
	if parent != nil {
		issuer, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate{cert, key}
}

func setCA(c *x509.Certificate) {
	c.IsCA, c.BasicConstraintsValid = true, true
	c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
}

func hash(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func request(t *testing.T, chain [][]byte, key ed25519.PrivateKey, payload string) oid4vp.SignedRequest {
	t.Helper()
	entries := make([]string, len(chain))
	for i, der := range chain {
		entries[i] = base64.StdEncoding.EncodeToString(der)
	}
	header, err := json.Marshal(map[string]any{"alg": "EdDSA", "x5c": entries, "typ": "oauth-authz-req+jwt"})
	if err != nil {
		t.Fatal(err)
	}
	input := []byte(base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload)))
	return oid4vp.SignedRequest{
		ClientID:     "x509_hash:" + hash(chain[0]),
		SigningInput: input, Signature: ed25519.Sign(key, input),
	}
}

func roots(t *testing.T, cert *x509.Certificate) wallet.RootsOfTrust {
	t.Helper()
	provider, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{
		credential.TrustPurposeVerifiers: {{Certificate: cert.Raw}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func TestAuthenticate(t *testing.T) {
	root := issue(t, nil, "root", setCA)
	intermediate := issue(t, &root, "intermediate", setCA)
	uri, err := url.Parse("https://verifier.example/identity")
	if err != nil {
		t.Fatal(err)
	}
	leaf := issue(t, &intermediate, "CommonName is not identity", func(c *x509.Certificate) {
		c.Subject.Organization = []string{"Verifier Ltd", "Verifier Group"}
		c.DNSNames = []string{"verifier.example", "other.example"}
		c.URIs = []*url.URL{uri}
	})
	other := issue(t, nil, "other", setCA)
	expired := issue(t, &intermediate, "expired", func(c *x509.Certificate) { c.NotAfter = fixture.Now.Add(-time.Minute) })
	chain := [][]byte{leaf.cert.Raw, intermediate.cert.Raw}
	valid := request(t, chain, leaf.key, `{"client_name":"Unverified Name","iat":0}`)
	tests := []struct {
		name   string
		root   *x509.Certificate
		input  oid4vp.SignedRequest
		edit   func(*oid4vp.SignedRequest)
		detail error
	}{
		{name: "valid", root: root.cert, input: valid},
		{name: "untrusted root", root: other.cert, input: valid, detail: x509chain.ErrUntrusted},
		{name: "expired", root: root.cert, input: request(t, [][]byte{expired.cert.Raw, intermediate.cert.Raw}, expired.key, `{}`), detail: x509chain.ErrUntrusted},
		{name: "wrong hash", root: root.cert, input: valid, edit: func(r *oid4vp.SignedRequest) { r.ClientID = "x509_hash:" + hash(other.cert.Raw) }},
		{name: "intermediate hash", root: root.cert, input: valid, edit: func(r *oid4vp.SignedRequest) { r.ClientID = "x509_hash:" + hash(intermediate.cert.Raw) }},
		{name: "signature by another key", root: root.cert, input: request(t, chain, other.key, `{}`), detail: jws.ErrSignature},
		{name: "wrong prefix", root: root.cert, input: valid, edit: func(r *oid4vp.SignedRequest) { r.ClientID = "x509_san_dns:" + hash(leaf.cert.Raw) }},
		{name: "padded hash", root: root.cert, input: valid, edit: func(r *oid4vp.SignedRequest) { r.ClientID += "=" }},
		{name: "header substituted", root: root.cert, input: valid, edit: func(r *oid4vp.SignedRequest) {
			header, err := r.ProtectedHeader()
			if err != nil {
				t.Fatal(err)
			}
			_, payload, _ := strings.Cut(string(r.SigningInput), ".")
			r.SigningInput = []byte(base64.RawURLEncoding.EncodeToString(append([]byte(`{"kid":"substituted",`), header[1:]...)) + "." + payload)
		}, detail: jws.ErrSignature},
		{name: "payload tampered", root: root.cert, input: valid, edit: func(r *oid4vp.SignedRequest) { r.SigningInput = append(append([]byte(nil), r.SigningInput...), 'A') }, detail: jws.ErrSignature},
		{name: "missing x5c", root: root.cert, input: valid, edit: func(r *oid4vp.SignedRequest) {
			r.SigningInput = []byte(base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA"}`)) + ".e30")
		}, detail: x509chain.ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := x509hash.New(x509hash.Options{Roots: roots(t, tt.root)})
			if err != nil {
				t.Fatal(err)
			}
			if tt.edit != nil {
				tt.edit(&tt.input)
			}
			got, err := a.Authenticate(t.Context(), tt.input, credential.VerificationTime{Now: fixture.Now})
			if tt.name != "valid" {
				if !errors.Is(err, presentation.ErrRefused) || (tt.detail != nil && !errors.Is(err, tt.detail)) {
					t.Fatalf("Authenticate = %v, want ErrRefused with %v", err, tt.detail)
				}
				if !reflect.DeepEqual(got, presentation.Authentication{}) {
					t.Fatalf("refusal exposed identity: %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := presentation.Authentication{
				Prefix: presentation.PrefixX509Hash, ClientID: valid.ClientID, Root: hash(root.cert.Raw),
				Identity: []presentation.IdentityClaim{
					{Attribute: "organization", Value: "Verifier Ltd", Source: "certificate"},
					{Attribute: "organization", Value: "Verifier Group", Source: "certificate"},
					{Attribute: "dns", Value: "verifier.example", Source: "certificate"},
					{Attribute: "dns", Value: "other.example", Source: "certificate"},
					{Attribute: "uri", Value: "https://verifier.example/identity", Source: "certificate"},
				},
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("Authentication = %+v, want %+v", got, want)
			}
		})
	}
}

func TestCRL(t *testing.T) {
	root := issue(t, nil, "root", setCA)
	other := issue(t, nil, "other", func(c *x509.Certificate) {
		setCA(c)
		c.Subject = root.cert.Subject
	})
	for _, tt := range []struct {
		name   string
		signer certificate
		edits  func(*x509.RevocationList, *x509.Certificate)
		forge  func(*oid4vp.SignedRequest)
		status int
		front  error
		detail error
	}{
		{name: "current", signer: root},
		{name: "revoked", signer: root, edits: func(l *x509.RevocationList, c *x509.Certificate) {
			l.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: c.SerialNumber, RevocationTime: fixture.Now.Add(-time.Hour)}}
		}, front: presentation.ErrRefused, detail: x509chain.ErrRevoked},
		{name: "stale despite historical request", signer: root, edits: func(l *x509.RevocationList, _ *x509.Certificate) {
			l.ThisUpdate, l.NextUpdate = fixture.Now.Add(-3*time.Hour), fixture.Now.Add(-time.Hour)
		}, front: presentation.ErrRefused, detail: x509chain.ErrCRLStale},
		{name: "invalid signature", signer: other, front: presentation.ErrRefused, detail: x509chain.ErrCRLInvalid},
		{name: "fetch unavailable", status: http.StatusServiceUnavailable, signer: root, front: wallet.ErrUnavailable, detail: x509chain.ErrCRLUnavailable},
		{name: "wrong hash before CRL fetch", status: http.StatusServiceUnavailable, signer: root, front: presentation.ErrRefused, forge: func(r *oid4vp.SignedRequest) {
			r.ClientID += "wrong"
		}},
		{name: "wrong signature before CRL fetch", status: http.StatusServiceUnavailable, signer: root, front: presentation.ErrRefused, detail: jws.ErrSignature, forge: func(r *oid4vp.SignedRequest) {
			r.Signature = ed25519.Sign(other.key, r.SigningInput)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var crl []byte
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				if tt.status != 0 {
					w.WriteHeader(tt.status)
					return
				}
				if _, err := w.Write(crl); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			leaf := issue(t, &root, "leaf", func(c *x509.Certificate) { c.CRLDistributionPoints = []string{server.URL} })
			list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: fixture.Now.Add(-time.Hour), NextUpdate: fixture.Now.Add(time.Hour)}
			if tt.edits != nil {
				tt.edits(list, leaf.cert)
			}
			var err error
			crl, err = x509.CreateRevocationList(rand.Reader, list, tt.signer.cert, tt.signer.key)
			if err != nil {
				t.Fatal(err)
			}
			a, err := x509hash.New(x509hash.Options{Roots: roots(t, root.cert), CRLClient: server.Client()})
			if err != nil {
				t.Fatal(err)
			}
			r := request(t, [][]byte{leaf.cert.Raw}, leaf.key, `{"iat":1767315845}`)
			wantHits := int32(1)
			if tt.forge != nil {
				tt.forge(&r)
				wantHits = 0
			}
			_, err = a.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
			if got := hits.Load(); got != wantHits {
				t.Errorf("CRL fetches = %d, want %d", got, wantHits)
			}
			if tt.front == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, tt.front) || (tt.detail != nil && !errors.Is(err, tt.detail)) {
				t.Fatalf("Authenticate = %v, want %v with %v", err, tt.front, tt.detail)
			}
			for _, kind := range []error{wallet.ErrConfig, wallet.ErrUnavailable, presentation.ErrRefused} {
				if errors.Is(err, kind) != errors.Is(tt.front, kind) {
					t.Errorf("Authenticate = %v, errors.Is(%v) = %t, want %t", err, kind, errors.Is(err, kind), errors.Is(tt.front, kind))
				}
			}
		})
	}
}

type rootSource struct {
	values []credential.RootOfTrust
	err    error
}

func (s *rootSource) Roots(_ context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	if purpose != credential.TrustPurposeVerifiers {
		return nil, errors.New("wrong trust purpose")
	}
	return s.values, s.err
}

func TestConfigurationAndRoots(t *testing.T) {
	for _, roots := range []wallet.RootsOfTrust{nil, (*static.RootsOfTrust)(nil)} {
		if _, err := x509hash.New(x509hash.Options{Roots: roots}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("New = %v, want ErrConfig", err)
		}
	}
	root := issue(t, nil, "root", setCA)
	leaf := issue(t, &root, "leaf", nil)
	r := request(t, [][]byte{leaf.cert.Raw}, leaf.key, `{}`)
	source := &rootSource{values: []credential.RootOfTrust{
		{Federation: &credential.FederationTrustAnchor{EntityID: "https://federation.example"}},
		{Attester: &credential.VerifierAttester{Issuer: "attester", JWKS: []byte(`{}`)}},
		{Certificate: root.cert.Raw},
	}}
	a, err := x509hash.New(x509hash.Options{Roots: source})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		values []credential.RootOfTrust
		err    error
		want   error
	}{
		{name: "empty roots before malformed input", want: wallet.ErrConfig},
		{name: "malformed roots before malformed input", values: []credential.RootOfTrust{{Certificate: []byte("not DER")}}, want: wallet.ErrConfig},
		{name: "roots unavailable", err: errors.Join(wallet.ErrUnavailable, context.DeadlineExceeded), want: wallet.ErrUnavailable},
		{name: "source configuration", err: wallet.ErrConfig, want: wallet.ErrConfig},
		{name: "source failure", err: errors.New("root source offline"), want: wallet.ErrUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			source.values, source.err = tt.values, tt.err
			_, err := a.Authenticate(t.Context(), oid4vp.SignedRequest{}, credential.VerificationTime{Now: fixture.Now})
			for _, kind := range []error{wallet.ErrConfig, wallet.ErrUnavailable, presentation.ErrRefused} {
				if errors.Is(err, kind) != errors.Is(tt.want, kind) {
					t.Errorf("Authenticate = %v, errors.Is(%v) = %t, want %t", err, kind, errors.Is(err, kind), errors.Is(tt.want, kind))
				}
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Fatalf("Authenticate = %v, lost cause %v", err, tt.err)
			}
		})
	}
}

func TestCertificateVerificationTime(t *testing.T) {
	root := issue(t, nil, "root", setCA)
	leaf := issue(t, &root, "leaf", func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = fixture.Now.Add(-time.Second), fixture.Now.Add(time.Second)
	})
	a, err := x509hash.New(x509hash.Options{Roots: roots(t, root.cert)})
	if err != nil {
		t.Fatal(err)
	}
	r := request(t, [][]byte{leaf.cert.Raw}, leaf.key, `{}`)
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

func TestAuthenticateValidatesRoots(t *testing.T) {
	root := issue(t, nil, "root", setCA)
	leaf := issue(t, &root, "leaf", nil)
	valid := credential.RootOfTrust{Certificate: root.cert.Raw}
	for _, tc := range []struct {
		name  string
		root  credential.RootOfTrust
		cause string
	}{
		{"empty", credential.RootOfTrust{}, "exactly one root kind"},
		{"mixed", credential.RootOfTrust{Certificate: valid.Certificate, Federation: &credential.FederationTrustAnchor{}}, "exactly one root kind"},
		{"invalid attester", credential.RootOfTrust{Attester: &credential.VerifierAttester{Issuer: "attester"}}, "requires issuer and JWKS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &rootSource{values: []credential.RootOfTrust{valid, tc.root}}
			a, err := x509hash.New(x509hash.Options{Roots: source})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range []oid4vp.SignedRequest{request(t, [][]byte{leaf.cert.Raw}, leaf.key, `{}`), {}} {
				_, err := a.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
				if !errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, presentation.ErrRefused) || !strings.Contains(err.Error(), "root 1") || !strings.Contains(err.Error(), tc.cause) || errors.Unwrap(err) == nil {
					t.Fatalf("Authenticate = %v; want indexed configuration error with cause %q", err, tc.cause)
				}
			}
		})
	}
}
