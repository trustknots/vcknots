package x509_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/x509chain"
	issuerx509 "github.com/trustknots/vcknots/wallet/trust/resolve/x509"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

type certificate struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}
type pki struct{ root, ca, leaf certificate }

func issue(t *testing.T, parent *certificate, serial int64, ca bool, change func(*x509.Certificate)) certificate {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: big.NewInt(serial).String()}, NotBefore: fixture.Now.Add(-time.Hour), NotAfter: fixture.Now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, SubjectKeyId: []byte{byte(serial)}}
	if ca {
		c.IsCA = true
		c.BasicConstraintsValid = true
		c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	if change != nil {
		change(c)
	}
	signer, signingKey := c, private
	if parent != nil {
		signer, signingKey = parent.cert, parent.key
	}
	raw, err := x509.CreateCertificate(rand.Reader, c, signer, private.Public(), signingKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return certificate{parsed, private}
}

func newPKI(t *testing.T, crlURL string, leafChange func(*x509.Certificate)) pki {
	t.Helper()
	root := issue(t, nil, 17, true, func(c *x509.Certificate) { c.AuthorityKeyId = []byte{99} })
	ca := issue(t, &root, 34, true, func(c *x509.Certificate) {
		if crlURL != "" {
			c.CRLDistributionPoints = []string{crlURL + "/ca"}
		}
	})
	leaf := issue(t, &ca, 51, false, func(c *x509.Certificate) {
		c.DNSNames = []string{"dns.example"}
		u, err := url.Parse("https://uri.example/issuer")
		if err != nil {
			t.Fatal(err)
		}
		c.URIs = []*url.URL{u}
		if crlURL != "" {
			c.CRLDistributionPoints = []string{crlURL + "/leaf"}
		}
		if leafChange != nil {
			leafChange(c)
		}
	})
	return pki{root, ca, leaf}
}

func (p pki) locator() credential.KeyLocator {
	return credential.KeyLocator{X5C: [][]byte{p.leaf.cert.Raw, p.ca.cert.Raw}}
}

func resolver(t *testing.T, roots wallet.RootsOfTrust, client *http.Client) *issuerx509.Resolver {
	t.Helper()
	r, err := issuerx509.New(issuerx509.Options{Roots: roots, CRLClient: client})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func anchors(t *testing.T, purpose credential.TrustPurpose, der []byte) wallet.RootsOfTrust {
	t.Helper()
	roots, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{purpose: {{Certificate: der}}})
	if err != nil {
		t.Fatal(err)
	}
	return roots
}

func TestResolveTrustedChain(t *testing.T) {
	p := newPKI(t, "", nil)
	roots, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{credential.TrustPurposeIssuerKeys: {
		{Federation: &credential.FederationTrustAnchor{EntityID: "https://federation.example"}},
		{Certificate: p.root.cert.Raw},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := resolver(t, roots, nil).Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Subject: credential.KeySubjectCredentialIssuer, Locator: p.locator(), ClaimedIssuer: "https://unrelated.example"})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(p.root.cert.Raw)
	if got.KeyResolution != credential.KeyResolutionX5C || got.Root != base64.RawURLEncoding.EncodeToString(sum[:]) || len(got.Candidates) != 1 {
		t.Fatalf("resolution = %+v", got)
	}
	public, err := got.Candidates[0].CryptoKey()
	if err != nil || !p.leaf.key.PublicKey.Equal(public) {
		t.Fatalf("candidate = %v, %v", public, err)
	}
	want := credential.IssuerID{Kind: credential.IssuerKindX509Subject, Value: "CN=51", DNSNames: []string{"dns.example"}, URIs: []string{"https://uri.example/issuer"}}
	if !reflect.DeepEqual(got.Issuer, want) {
		t.Fatalf("issuer = %+v, want %+v", got.Issuer, want)
	}
	if want := []string{"Ig", "EQ"}; !reflect.DeepEqual(got.Authorities["aki"], want) {
		t.Fatalf("aki = %v, want %v (anchor excluded)", got.Authorities["aki"], want)
	}
}

func TestResolveRefusedChain(t *testing.T) {
	p, other := newPKI(t, "", nil), newPKI(t, "", nil)
	expired := newPKI(t, "", func(c *x509.Certificate) { c.NotAfter = fixture.Now.Add(-time.Second) })
	for _, tt := range []struct {
		name    string
		locator credential.KeyLocator
		root    []byte
		cause   error
	}{
		{"untrusted root", p.locator(), other.root.cert.Raw, x509chain.ErrUntrusted},
		{"expired", expired.locator(), expired.root.cert.Raw, x509chain.ErrUntrusted},
		{"malformed", credential.KeyLocator{X5C: [][]byte{[]byte("bad")}}, p.root.cert.Raw, x509chain.ErrMalformed},
		{"anchor carried", credential.KeyLocator{X5C: [][]byte{p.leaf.cert.Raw, p.ca.cert.Raw, p.root.cert.Raw}}, p.root.cert.Raw, x509chain.ErrUntrusted},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := resolver(t, anchors(t, credential.TrustPurposeIssuerKeys, tt.root), nil).Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Subject: credential.KeySubjectCredentialIssuer, Locator: tt.locator})
			if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, tt.cause) || errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) {
				t.Fatalf("error = %v", err)
			}
			if tt.name == "expired" {
				var cause x509.CertificateInvalidError
				if !errors.As(err, &cause) || cause.Reason != x509.Expired {
					t.Fatalf("expiry cause = %v", err)
				}
			}
		})
	}
}

func TestStatusIssuerUsesStatusRootsOnly(t *testing.T) {
	p, other := newPKI(t, "", nil), newPKI(t, "", nil)
	roots, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{credential.TrustPurposeIssuerKeys: {{Certificate: p.root.cert.Raw}}, credential.TrustPurposeStatusLists: {{Certificate: other.root.cert.Raw}}})
	if err != nil {
		t.Fatal(err)
	}
	r := resolver(t, roots, nil)
	for _, tt := range []struct {
		name    string
		subject credential.KeySubject
		p       pki
		refused bool
	}{
		{"credential root for credential", credential.KeySubjectCredentialIssuer, p, false},
		{"credential root for status", credential.KeySubjectStatusIssuer, p, true},
		{"status root for status", credential.KeySubjectStatusIssuer, other, false},
		{"status root for credential", credential.KeySubjectCredentialIssuer, other, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := r.Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Subject: tt.subject, Locator: tt.p.locator()})
			if tt.refused {
				if !errors.Is(err, credential.ErrRefused) {
					t.Fatalf("error = %v, want refusal", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

type rootsFunc func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error)

func (f rootsFunc) Roots(ctx context.Context, p credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	return f(ctx, p)
}

func TestResolveReadsRootsEachTime(t *testing.T) {
	p := newPKI(t, "", nil)
	calls := 0
	r := resolver(t, rootsFunc(func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) {
		calls++
		if calls == 1 {
			return []credential.RootOfTrust{{Certificate: p.root.cert.Raw}}, nil
		}
		return nil, nil
	}), nil)
	req := credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Subject: credential.KeySubjectCredentialIssuer, Locator: p.locator()}
	if _, err := r.Resolve(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(t.Context(), req); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("second resolution = %v, want empty-roots configuration error", err)
	}
}

func TestConfigurationAndRootsErrors(t *testing.T) {
	for _, roots := range []wallet.RootsOfTrust{nil, (*static.RootsOfTrust)(nil)} {
		if _, err := issuerx509.New(issuerx509.Options{Roots: roots}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("New = %v", err)
		}
	}
	empty, err := static.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, roots := range map[string]wallet.RootsOfTrust{"none": empty, "malformed": anchors(t, credential.TrustPurposeIssuerKeys, []byte("bad"))} {
		t.Run(name, func(t *testing.T) {
			_, err := resolver(t, roots, nil).Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Subject: credential.KeySubjectCredentialIssuer})
			if !errors.Is(err, wallet.ErrConfig) || errors.Is(err, credential.ErrRefused) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	cause := errors.New("roots offline")
	r := resolver(t, rootsFunc(func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) { return nil, cause }), nil)
	if _, err := r.Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Subject: credential.KeySubjectCredentialIssuer}); !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, cause) {
		t.Fatalf("roots error = %v", err)
	}
}

func TestUnknownSubjectIsArgumentError(t *testing.T) {
	p := newPKI(t, "", nil)
	_, err := resolver(t, anchors(t, credential.TrustPurposeIssuerKeys, p.root.cert.Raw), nil).Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Locator: p.locator()})
	if err == nil || errors.Is(err, credential.ErrRefused) || errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("error = %v, want unclassified argument error", err)
	}
}

func crl(t *testing.T, issuer certificate, revoked *big.Int) []byte {
	t.Helper()
	list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: fixture.Now.Add(-time.Minute), NextUpdate: fixture.Now.Add(time.Hour)}
	if revoked != nil {
		list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: revoked, RevocationTime: fixture.Now.Add(-time.Minute)}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, issuer.cert, issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestResolveCRL(t *testing.T) {
	for _, name := range []string{"disabled", "current", "leaf revoked", "intermediate revoked", "unavailable", "not found"} {
		t.Run(name, func(t *testing.T) {
			bodies := map[string][]byte{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if body := bodies[req.URL.Path]; body != nil {
					if _, err := w.Write(body); err != nil {
						t.Error(err)
					}
				} else if name == "unavailable" {
					w.WriteHeader(http.StatusServiceUnavailable)
				} else {
					http.NotFound(w, req)
				}
			}))
			t.Cleanup(server.Close)
			p := newPKI(t, server.URL, nil)
			var leafSerial, caSerial *big.Int
			if name == "leaf revoked" {
				leafSerial = p.leaf.cert.SerialNumber
			}
			if name == "intermediate revoked" {
				caSerial = p.ca.cert.SerialNumber
			}
			if name != "unavailable" && name != "not found" {
				bodies["/leaf"], bodies["/ca"] = crl(t, p.ca, leafSerial), crl(t, p.root, caSerial)
			}
			var client *http.Client
			if name != "disabled" {
				client = server.Client()
			}
			_, err := resolver(t, anchors(t, credential.TrustPurposeIssuerKeys, p.root.cert.Raw), client).Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Subject: credential.KeySubjectCredentialIssuer, Locator: p.locator()})
			switch name {
			case "leaf revoked", "intermediate revoked":
				if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, x509chain.ErrRevoked) {
					t.Fatalf("error = %v", err)
				}
			case "unavailable":
				if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, x509chain.ErrCRLUnavailable) || errors.Is(err, credential.ErrRefused) {
					t.Fatalf("error = %v", err)
				}
			case "not found":
				if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, x509chain.ErrCRLInvalid) || errors.Is(err, wallet.ErrUnavailable) {
					t.Fatalf("error = %v", err)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestAuthorityKeyIdentifiers(t *testing.T) {
	for _, name := range []string{"duplicate", "absent leaf extension"} {
		t.Run(name, func(t *testing.T) {
			root := issue(t, nil, 17, true, nil)
			ca := issue(t, &root, 34, true, func(c *x509.Certificate) { c.SubjectKeyId = []byte{17} })
			leaf := issue(t, &ca, 51, false, func(c *x509.Certificate) {
				if name == "absent leaf extension" {
					c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: []byte{0x30, 0x00}}}
				}
			})
			p := pki{root, ca, leaf}
			got, err := resolver(t, anchors(t, credential.TrustPurposeIssuerKeys, root.cert.Raw), nil).Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Subject: credential.KeySubjectCredentialIssuer, Locator: p.locator()})
			if err != nil {
				t.Fatal(err)
			}
			if want := []string{"EQ"}; !reflect.DeepEqual(got.Authorities["aki"], want) {
				t.Fatalf("aki = %v, want %v", got.Authorities["aki"], want)
			}
		})
	}
}

func TestResolveValidatesRoots(t *testing.T) {
	p := newPKI(t, "", nil)
	valid := credential.RootOfTrust{Certificate: p.root.cert.Raw}
	for _, subject := range []credential.KeySubject{credential.KeySubjectCredentialIssuer, credential.KeySubjectStatusIssuer} {
		purpose := credential.TrustPurposeIssuerKeys
		if subject == credential.KeySubjectStatusIssuer {
			purpose = credential.TrustPurposeStatusLists
		}
		for _, tc := range []struct {
			name  string
			root  credential.RootOfTrust
			cause string
		}{
			{"empty", credential.RootOfTrust{}, "exactly one root kind"},
			{"mixed", credential.RootOfTrust{Certificate: valid.Certificate, Federation: &credential.FederationTrustAnchor{}}, "exactly one root kind"},
			{"wrong purpose", credential.RootOfTrust{Attester: &credential.VerifierAttester{Issuer: "attester", JWKS: []byte(`{}`)}}, "requires TrustPurposeVerifiers"},
		} {
			t.Run(fmt.Sprintf("%d/%s", subject, tc.name), func(t *testing.T) {
				source := rootsFunc(func(_ context.Context, got credential.TrustPurpose) ([]credential.RootOfTrust, error) {
					if got != purpose {
						t.Fatalf("purpose = %d, want %d", got, purpose)
					}
					return []credential.RootOfTrust{valid, tc.root}, nil
				})
				r := resolver(t, source, nil)
				for _, locator := range []credential.KeyLocator{p.locator(), {}} {
					_, err := r.Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Subject: subject, Locator: locator})
					if !errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, credential.ErrRefused) || !strings.Contains(err.Error(), "root 1") || !strings.Contains(err.Error(), tc.cause) || errors.Unwrap(err) == nil {
						t.Fatalf("Resolve = %v; want indexed configuration error with cause %q", err, tc.cause)
					}
				}
			})
		}
	}
}

func TestResolveTimeBounds(t *testing.T) {
	p := newPKI(t, "", nil)
	r := resolver(t, anchors(t, credential.TrustPurposeIssuerKeys, p.root.cert.Raw), nil)
	for _, tc := range []struct {
		name string
		at   time.Time
		want error
	}{
		{"not before at skew", fixture.Now.Add(-time.Hour - 2*time.Second), nil},
		{"not before beyond skew", fixture.Now.Add(-time.Hour - 3*time.Second), credential.ErrRefused},
		{"not after at skew", fixture.Now.Add(time.Hour + 2*time.Second), nil},
		{"not after beyond skew", fixture.Now.Add(time.Hour + 3*time.Second), credential.ErrRefused},
		{"zero time", time.Time{}, wallet.ErrConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := r.Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: tc.at, ClockSkew: 2 * time.Second}, Subject: credential.KeySubjectCredentialIssuer, Locator: p.locator()})
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("Resolve = %v, want %v", err, tc.want)
			}
		})
	}
}
