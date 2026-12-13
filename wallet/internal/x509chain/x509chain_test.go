package x509chain_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/internal/x509chain"
)

var now = fixture.Now

type node struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func (n node) der() []byte { return n.cert.Raw }

type certOpt func(*x509.Certificate)

var serials = struct {
	sync.Mutex
	n int64
}{}

func issue(t *testing.T, parent *node, name string, ca bool, opts ...certOpt) node {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serials.Lock()
	serials.n++
	serial := big.NewInt(serials.n)
	serials.Unlock()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if ca {
		tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	for _, opt := range opts {
		opt(tmpl)
	}
	signerCert, signerKey := tmpl, crypto.Signer(key)
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return node{cert, key}
}

func validity(from, to time.Time) certOpt {
	return func(c *x509.Certificate) { c.NotBefore, c.NotAfter = from, to }
}
func eku(u ...x509.ExtKeyUsage) certOpt { return func(c *x509.Certificate) { c.ExtKeyUsage = u } }
func cdp(u ...string) certOpt           { return func(c *x509.Certificate) { c.CRLDistributionPoints = u } }

type pki struct{ root, ca, leaf node }

func newPKI(t *testing.T, caOpts, leafOpts []certOpt) pki {
	t.Helper()
	root := issue(t, nil, "root", true)
	ca := issue(t, &root, "ca", true, caOpts...)
	leaf := issue(t, &ca, "leaf", false, leafOpts...)
	return pki{root, ca, leaf}
}

func (p pki) x5c() [][]byte { return [][]byte{p.leaf.der(), p.ca.der()} }

func TestVerify(t *testing.T) {
	ok := newPKI(t, nil, nil)
	other := newPKI(t, nil, nil)
	expiredLeaf := newPKI(t, nil, []certOpt{validity(now.Add(-2*time.Hour), now.Add(-time.Minute))})
	futureLeaf := newPKI(t, nil, []certOpt{validity(now.Add(time.Minute), now.Add(time.Hour))})
	expiredCA := newPKI(t, []certOpt{validity(now.Add(-2*time.Hour), now.Add(-time.Minute))}, nil)
	withEKU := newPKI(t, nil, []certOpt{eku(x509.ExtKeyUsageClientAuth)})
	noSign := newPKI(t, nil, []certOpt{func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }})
	selfSigned := issue(t, nil, "self", false)

	tests := []struct {
		name  string
		x5c   [][]byte
		roots [][]byte
		eku   []x509.ExtKeyUsage
		want  error
		path  int
	}{
		{name: "valid", x5c: ok.x5c(), roots: [][]byte{ok.root.der()}, path: 3},
		{name: "anchor carried in x5c", x5c: append(ok.x5c(), ok.root.der()), roots: [][]byte{ok.root.der()}, want: x509chain.ErrUntrusted},
		{name: "intermediate as anchor", x5c: ok.x5c()[:1], roots: [][]byte{ok.ca.der()}, path: 2},
		{name: "unknown anchor", x5c: ok.x5c(), roots: [][]byte{other.root.der()}, want: x509chain.ErrUntrusted},
		{name: "no anchors", x5c: ok.x5c(), want: wallet.ErrConfig},
		{name: "missing intermediate", x5c: ok.x5c()[:1], roots: [][]byte{ok.root.der()}, want: x509chain.ErrUntrusted},
		{name: "intermediate of another chain", x5c: [][]byte{ok.leaf.der(), other.ca.der()}, roots: [][]byte{ok.root.der(), other.root.der()}, want: x509chain.ErrUntrusted},
		{name: "expired leaf", x5c: expiredLeaf.x5c(), roots: [][]byte{expiredLeaf.root.der()}, want: x509chain.ErrUntrusted},
		{name: "leaf not yet valid", x5c: futureLeaf.x5c(), roots: [][]byte{futureLeaf.root.der()}, want: x509chain.ErrUntrusted},
		{name: "expired intermediate", x5c: expiredCA.x5c(), roots: [][]byte{expiredCA.root.der()}, want: x509chain.ErrUntrusted},
		{name: "required EKU present", x5c: withEKU.x5c(), roots: [][]byte{withEKU.root.der()}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, path: 3},
		{name: "required EKU absent", x5c: withEKU.x5c(), roots: [][]byte{withEKU.root.der()}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, want: x509chain.ErrUntrusted},
		{name: "EKU leaf with no EKU required", x5c: withEKU.x5c(), roots: [][]byte{withEKU.root.der()}, path: 3},
		{name: "key usage without digitalSignature", x5c: noSign.x5c(), roots: [][]byte{noSign.root.der()}, want: x509chain.ErrUntrusted},
		{name: "leaf is the anchor", x5c: [][]byte{selfSigned.der()}, roots: [][]byte{selfSigned.der()}, want: x509chain.ErrUntrusted},
		{name: "self-signed leaf not an anchor", x5c: [][]byte{selfSigned.der()}, roots: [][]byte{ok.root.der()}, want: x509chain.ErrUntrusted},
		{name: "empty x5c", roots: [][]byte{ok.root.der()}, want: x509chain.ErrMalformed},
		{name: "not DER", x5c: [][]byte{[]byte("garbage")}, roots: [][]byte{ok.root.der()}, want: x509chain.ErrMalformed},
		{name: "longer than MaxChain", x5c: slices.Repeat([][]byte{ok.leaf.der()}, x509chain.MaxChain+1), roots: [][]byte{ok.root.der()}, want: x509chain.ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, err := x509chain.Verify(context.Background(), tt.x5c, x509chain.Options{Roots: tt.roots, Now: now, KeyUsages: tt.eku})
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Fatalf("err = %v, want %v", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(path) != tt.path || string(path[0].Raw) != string(tt.x5c[0]) {
				t.Fatalf("path of %d certificates starting at %s, want %d from the leaf", len(path), path[0].Subject, tt.path)
			}
			if !slices.ContainsFunc(tt.roots, func(der []byte) bool { return string(der) == string(path[len(path)-1].Raw) }) {
				t.Fatalf("path ends at %s, not a given anchor", path[len(path)-1].Subject)
			}
		})
	}
}

func TestVerifyExpiryKeepsCause(t *testing.T) {
	p := newPKI(t, nil, []certOpt{validity(now.Add(-2*time.Hour), now.Add(-time.Minute))})
	_, err := x509chain.Verify(context.Background(), p.x5c(), x509chain.Options{Roots: [][]byte{p.root.der()}, Now: now})
	var invalid x509.CertificateInvalidError
	if !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
		t.Fatalf("err = %v, want a wrapped x509.CertificateInvalidError with Reason Expired", err)
	}
}

func TestVerifyRequiresTime(t *testing.T) {
	// Valid at the wall clock, so only the missing Now can refuse it.
	wall := time.Now()
	valid := validity(wall.Add(-time.Hour), wall.Add(time.Hour))
	root := issue(t, nil, "root", true, valid)
	leaf := issue(t, &root, "leaf", false, valid)
	_, err := x509chain.Verify(context.Background(), [][]byte{leaf.der()}, x509chain.Options{Roots: [][]byte{root.der()}})
	assertConfig(t, err)
}

func TestVerifyRefusesBadCRLOptions(t *testing.T) {
	s := newCRLServer(t)
	p := crlPKI(t, s)
	for name, o := range map[string]x509chain.CRLOptions{
		"nil client":       {},
		"negative fetches": {Client: s.Client(), MaxFetches: -1},
		"negative timeout": {Client: s.Client(), Timeout: -1},
		"negative limit":   {Client: s.Client(), Limit: -1},
	} {
		err := verifyCRL(p, o, 0)
		assertConfig(t, err)
		if n := s.count("/leaf.crl"); n != 0 {
			t.Errorf("%s: fetched a CRL under invalid options", name)
		}
	}
}

// crlServer serves one DER body per path and counts requests per path.
type crlServer struct {
	*httptest.Server
	mu     sync.Mutex
	bodies map[string]func(w http.ResponseWriter, r *http.Request)
	hits   map[string]int
}

func newCRLServer(t *testing.T) *crlServer {
	s := &crlServer{bodies: map[string]func(http.ResponseWriter, *http.Request){}, hits: map[string]int{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		h := s.bodies[r.URL.Path]
		s.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *crlServer) serve(path string, h func(http.ResponseWriter, *http.Request)) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodies[path] = h
	return s.URL + path
}

func (s *crlServer) serveDER(path string, der []byte) string {
	return s.serve(path, func(w http.ResponseWriter, _ *http.Request) {
		w.Write(der) //nolint:errcheck // The client observes any interruption while reading the response.
	})
}

func (s *crlServer) count(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[path]
}

type crlOpt func(*x509.RevocationList)

func revoke(serials ...*big.Int) crlOpt {
	return func(l *x509.RevocationList) {
		for _, s := range serials {
			l.RevokedCertificateEntries = append(l.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: now.Add(-time.Minute)})
		}
	}
}

func crlWindow(this, next time.Time) crlOpt {
	return func(l *x509.RevocationList) { l.ThisUpdate, l.NextUpdate = this, next }
}

func makeCRL(t *testing.T, issuer node, opts ...crlOpt) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}
	for _, opt := range opts {
		opt(tmpl)
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, issuer.cert, issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// crlPKI is root → ca → leaf where the leaf's CRL is at /leaf.crl and the ca's at /ca.crl.
func crlPKI(t *testing.T, s *crlServer) pki {
	return newPKI(t, []certOpt{cdp(s.URL + "/ca.crl")}, []certOpt{cdp(s.URL + "/leaf.crl")})
}

func verifyCRL(p pki, o x509chain.CRLOptions, skew time.Duration) error {
	_, err := x509chain.Verify(context.Background(), p.x5c(), x509chain.Options{Roots: [][]byte{p.root.der()}, Now: now, ClockSkew: skew, CRL: &o})
	return err
}

func TestCRL(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, s *crlServer, p pki)
		skew  time.Duration
		want  error
	}{
		{name: "neither revoked", setup: func(t *testing.T, s *crlServer, p pki) {
			s.serveDER("/leaf.crl", makeCRL(t, p.ca, revoke(big.NewInt(1<<40))))
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
		{name: "leaf revoked", want: x509chain.ErrRevoked, setup: func(t *testing.T, s *crlServer, p pki) {
			s.serveDER("/leaf.crl", makeCRL(t, p.ca, revoke(p.leaf.cert.SerialNumber)))
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
		{name: "intermediate revoked", want: x509chain.ErrRevoked, setup: func(t *testing.T, s *crlServer, p pki) {
			s.serveDER("/leaf.crl", makeCRL(t, p.ca))
			s.serveDER("/ca.crl", makeCRL(t, p.root, revoke(p.ca.cert.SerialNumber)))
		}},
		{name: "past nextUpdate", want: x509chain.ErrCRLStale, setup: func(t *testing.T, s *crlServer, p pki) {
			s.serveDER("/leaf.crl", makeCRL(t, p.ca, crlWindow(now.Add(-2*time.Hour), now.Add(-time.Second))))
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
		{name: "thisUpdate ahead beyond skew", skew: time.Minute, want: x509chain.ErrCRLStale, setup: func(t *testing.T, s *crlServer, p pki) {
			s.serveDER("/leaf.crl", makeCRL(t, p.ca, crlWindow(now.Add(2*time.Minute), now.Add(time.Hour))))
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
		{name: "thisUpdate ahead within skew", skew: time.Minute, setup: func(t *testing.T, s *crlServer, p pki) {
			s.serveDER("/leaf.crl", makeCRL(t, p.ca, crlWindow(now.Add(30*time.Second), now.Add(time.Hour))))
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
		{name: "temporarily unavailable", want: x509chain.ErrCRLUnavailable, setup: func(t *testing.T, s *crlServer, p pki) {
			s.serve("/leaf.crl", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
		{name: "signed by another CA", want: x509chain.ErrCRLInvalid, setup: func(t *testing.T, s *crlServer, p pki) {
			s.serveDER("/leaf.crl", makeCRL(t, p.root))
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
		{name: "issuer name with another key", want: x509chain.ErrCRLInvalid, setup: func(t *testing.T, s *crlServer, p pki) {
			s.serveDER("/leaf.crl", makeCRL(t, issue(t, nil, "ca", true)))
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
		{name: "critical entry extension", want: x509chain.ErrCRLInvalid, setup: func(t *testing.T, s *crlServer, p pki) {
			issuerExt := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true, Value: []byte{0x30, 0x00}}
			s.serveDER("/leaf.crl", makeCRL(t, p.ca, func(l *x509.RevocationList) {
				l.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: big.NewInt(1 << 41), RevocationTime: now, ExtraExtensions: []pkix.Extension{issuerExt}}}
			}))
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
		{name: "not a CRL", want: x509chain.ErrCRLInvalid, setup: func(t *testing.T, s *crlServer, p pki) {
			s.serveDER("/leaf.crl", []byte("not DER"))
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
		{name: "delta CRL", want: x509chain.ErrCRLInvalid, setup: func(t *testing.T, s *crlServer, p pki) {
			delta := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: []byte{0x02, 0x01, 0x01}}
			s.serveDER("/leaf.crl", makeCRL(t, p.ca, func(l *x509.RevocationList) { l.ExtraExtensions = []pkix.Extension{delta} }))
			s.serveDER("/ca.crl", makeCRL(t, p.root))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newCRLServer(t)
			p := crlPKI(t, s)
			tt.setup(t, s, p)
			err := verifyCRL(p, x509chain.CRLOptions{Client: s.Client()}, tt.skew)
			if tt.want != nil && !errors.Is(err, x509chain.ErrUntrusted) {
				t.Fatalf("err = %v, want it also to match ErrUntrusted", err)
			}
			if tt.want == nil && err != nil || tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if tt.want == nil && (s.count("/leaf.crl") != 1 || s.count("/ca.crl") != 1) {
				t.Fatalf("accepted after %d leaf and %d ca CRL fetches, want one each", s.count("/leaf.crl"), s.count("/ca.crl"))
			}
		})
	}
}

func TestCRLOffByDefault(t *testing.T) {
	s := newCRLServer(t)
	p := crlPKI(t, s)
	if _, err := x509chain.Verify(context.Background(), p.x5c(), x509chain.Options{Roots: [][]byte{p.root.der()}, Now: now}); err != nil {
		t.Fatalf("Verify without CRLOptions consulted the unreachable CRL: %v", err)
	}
	if n := s.count("/leaf.crl") + s.count("/ca.crl"); n != 0 {
		t.Fatalf("%d CRL requests without CRLOptions", n)
	}
}

func TestCRLDistributionPointErrors(t *testing.T) {
	tests := []struct {
		name   string
		points []string
		want   error
	}{
		{"revoked+unavailable", []string{"revoked", "unavailable"}, x509chain.ErrRevoked},
		{"unavailable+revoked", []string{"unavailable", "revoked"}, x509chain.ErrRevoked},
		{"stale+unavailable", []string{"stale", "unavailable"}, x509chain.ErrCRLUnavailable},
		{"unavailable+stale", []string{"unavailable", "stale"}, x509chain.ErrCRLUnavailable},
		{"stale+invalid", []string{"stale", "invalid"}, x509chain.ErrCRLStale},
		{"invalid+stale", []string{"invalid", "stale"}, x509chain.ErrCRLInvalid},
		{"invalid+unavailable", []string{"invalid", "unavailable"}, x509chain.ErrCRLUnavailable},
		{"unavailable+invalid", []string{"unavailable", "invalid"}, x509chain.ErrCRLUnavailable},
		{"revoked+stale", []string{"revoked", "stale"}, x509chain.ErrRevoked},
		{"stale+revoked", []string{"stale", "revoked"}, x509chain.ErrRevoked},
		{"revoked+invalid", []string{"revoked", "invalid"}, x509chain.ErrRevoked},
		{"invalid+revoked", []string{"invalid", "revoked"}, x509chain.ErrRevoked},
		{"revoked+revoked", []string{"revoked", "revoked"}, x509chain.ErrRevoked},
		{"stale+stale", []string{"stale", "stale"}, x509chain.ErrCRLStale},
		{"invalid+invalid", []string{"invalid", "invalid"}, x509chain.ErrCRLInvalid},
		{"unavailable+unavailable", []string{"unavailable", "unavailable"}, x509chain.ErrCRLUnavailable},
		{"stale+unavailable+revoked", []string{"stale", "unavailable", "revoked"}, x509chain.ErrRevoked},
		{"invalid+stale+unavailable", []string{"invalid", "stale", "unavailable"}, x509chain.ErrCRLUnavailable},
		{"current+unavailable", []string{"current", "unavailable"}, x509chain.ErrCRLUnavailable},
		{"unavailable+current", []string{"unavailable", "current"}, x509chain.ErrCRLUnavailable},
		{"current+stale", []string{"current", "stale"}, x509chain.ErrCRLStale},
		{"stale+current", []string{"stale", "current"}, x509chain.ErrCRLStale},
		{"current+invalid", []string{"current", "invalid"}, x509chain.ErrCRLInvalid},
		{"invalid+current", []string{"invalid", "current"}, x509chain.ErrCRLInvalid},
		{"current+revoked", []string{"current", "revoked"}, x509chain.ErrRevoked},
		{"revoked+current", []string{"revoked", "current"}, x509chain.ErrRevoked},
		{"current+current", []string{"current", "current"}, nil},
		{"stale+404", []string{"stale", "notfound"}, x509chain.ErrCRLStale},
		{"403+invalid", []string{"forbidden", "invalid"}, x509chain.ErrCRLInvalid},
		{"current+404", []string{"current", "notfound"}, x509chain.ErrCRLInvalid},
		{"oversize+invalid", []string{"oversize", "invalid"}, x509chain.ErrCRLInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newCRLServer(t)
			locations := make([]string, len(tt.points))
			for i, point := range tt.points {
				locations[i] = s.URL + "/" + point
			}
			p := newPKI(t, []certOpt{cdp(s.URL + "/ca.crl")}, []certOpt{cdp(locations...)})
			s.serveDER("/revoked", makeCRL(t, p.ca, revoke(p.leaf.cert.SerialNumber)))
			s.serveDER("/current", makeCRL(t, p.ca))
			s.serve("/unavailable", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
			s.serveDER("/stale", makeCRL(t, p.ca, crlWindow(now.Add(-2*time.Hour), now.Add(-time.Second))))
			s.serveDER("/invalid", []byte("not DER"))
			s.serve("/forbidden", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
			s.serve("/oversize", func(w http.ResponseWriter, _ *http.Request) {
				w.Write(make([]byte, x509chain.DefaultCRLLimit+1)) //nolint:errcheck // The client can close the connection when the size limit is reached.
			})
			s.serveDER("/ca.crl", makeCRL(t, p.root))
			err := verifyCRL(p, x509chain.CRLOptions{Client: s.Client()}, 0)
			if tt.want == nil && err != nil || tt.want != nil && !errors.Is(err, x509chain.ErrUntrusted) {
				t.Fatalf("err = %v, want %v with ErrUntrusted on refusal", err, tt.want)
			}
			for _, class := range []error{x509chain.ErrRevoked, x509chain.ErrCRLStale, x509chain.ErrCRLUnavailable, x509chain.ErrCRLInvalid} {
				if errors.Is(err, class) != errors.Is(tt.want, class) {
					t.Errorf("err = %v, matches %v = %t, want only %v", err, class, errors.Is(err, class), tt.want)
				}
			}
			if slices.Contains(tt.points, "oversize") && !errors.Is(err, httpfetch.ErrBodyTooLarge) {
				t.Fatalf("err = %v, want ErrBodyTooLarge cause", err)
			}
		})
	}
}

func TestCRLNoDistributionPoint(t *testing.T) {
	s := newCRLServer(t)
	p := newPKI(t, []certOpt{cdp(s.URL + "/ca.crl")}, []certOpt{cdp("ldap://ldap.example/cn=ca")})
	s.serveDER("/ca.crl", makeCRL(t, p.root))
	if err := verifyCRL(p, x509chain.CRLOptions{Client: s.Client()}, 0); !errors.Is(err, x509chain.ErrCRLUnavailable) {
		t.Fatalf("err = %v, want ErrCRLUnavailable for a leaf with only an ldap distribution point", err)
	}
}

func TestCRLFetchBounds(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		s := newCRLServer(t)
		p := crlPKI(t, s)
		s.serve("/leaf.crl", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		start := time.Now()
		err := verifyCRL(p, x509chain.CRLOptions{Client: s.Client(), Timeout: 20 * time.Millisecond}, 0)
		if !errors.Is(err, x509chain.ErrCRLUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want ErrCRLUnavailable caused by the deadline", err)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("hung fetch took %s", elapsed)
		}
	})
	t.Run("body over limit", func(t *testing.T) {
		s := newCRLServer(t)
		p := crlPKI(t, s)
		s.serveDER("/leaf.crl", makeCRL(t, p.ca))
		s.serveDER("/ca.crl", makeCRL(t, p.root))
		err := verifyCRL(p, x509chain.CRLOptions{Client: s.Client(), Limit: 16}, 0)
		if !errors.Is(err, x509chain.ErrCRLInvalid) || !errors.Is(err, httpfetch.ErrBodyTooLarge) {
			t.Fatalf("err = %v, want ErrCRLInvalid caused by ErrBodyTooLarge", err)
		}
	})
	t.Run("redirect not followed", func(t *testing.T) {
		s := newCRLServer(t)
		p := crlPKI(t, s)
		target := s.serveDER("/real.crl", makeCRL(t, p.ca))
		s.serve("/leaf.crl", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) })
		s.serveDER("/ca.crl", makeCRL(t, p.root))
		if err := verifyCRL(p, x509chain.CRLOptions{Client: s.Client()}, 0); !errors.Is(err, x509chain.ErrCRLInvalid) {
			t.Fatalf("err = %v, want ErrCRLInvalid", err)
		}
		if n := s.count("/real.crl"); n != 0 {
			t.Fatalf("redirect target fetched %d times", n)
		}
	})
	t.Run("fetch budget", func(t *testing.T) {
		s := newCRLServer(t)
		p := crlPKI(t, s)
		s.serveDER("/leaf.crl", makeCRL(t, p.ca))
		s.serveDER("/ca.crl", makeCRL(t, p.root))
		err := verifyCRL(p, x509chain.CRLOptions{Client: s.Client(), MaxFetches: 1}, 0)
		if !errors.Is(err, x509chain.ErrCRLInvalid) {
			t.Fatalf("err = %v, want ErrCRLInvalid once one fetch is spent", err)
		}
		if n := s.count("/ca.crl"); n != 0 {
			t.Fatalf("fetched over budget: /ca.crl requested %d times", n)
		}
	})
	t.Run("distribution points over budget", func(t *testing.T) {
		s := newCRLServer(t)
		p := newPKI(t, []certOpt{cdp(s.URL + "/ca.crl")}, []certOpt{cdp(s.URL+"/unavailable", s.URL+"/leaf.crl", s.URL+"/leaf.crl")})
		s.serve("/unavailable", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		s.serveDER("/leaf.crl", makeCRL(t, p.ca))
		err := verifyCRL(p, x509chain.CRLOptions{Client: s.Client(), MaxFetches: 2}, 0)
		if !errors.Is(err, x509chain.ErrCRLInvalid) || errors.Is(err, x509chain.ErrCRLUnavailable) {
			t.Errorf("err = %v, want only ErrCRLInvalid after the budget is exhausted", err)
		}
		if got := s.count("/unavailable") + s.count("/leaf.crl") + s.count("/ca.crl"); got != 2 {
			t.Fatalf("%d CRL requests, want 2", got)
		}
	})
}

func TestDecodeJOSE(t *testing.T) {
	p := newPKI(t, nil, nil)
	std := base64.StdEncoding.EncodeToString(p.leaf.der())
	tests := []struct {
		name string
		x5c  []string
		want error
	}{
		{name: "standard base64", x5c: []string{std, base64.StdEncoding.EncodeToString(p.ca.der())}},
		{name: "base64url refused", x5c: []string{base64.RawURLEncoding.EncodeToString(p.leaf.der())}, want: x509chain.ErrMalformed},
		{name: "empty", want: x509chain.ErrMalformed},
		{name: "longer than MaxChain", x5c: slices.Repeat([]string{std}, x509chain.MaxChain+1), want: x509chain.ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ders, err := x509chain.DecodeJOSE(tt.x5c)
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Fatalf("err = %v, want %v", err, tt.want)
				}
				return
			}
			if err != nil || string(ders[0]) != string(p.leaf.der()) || len(ders) != len(tt.x5c) {
				t.Fatalf("DecodeJOSE = %d certificates, %v", len(ders), err)
			}
		})
	}
}

func TestHash(t *testing.T) {
	// Expected values are SHA-256 digests from FIPS 180-2 Appendix B, written in base64url without padding.
	tests := []struct {
		name string
		der  []byte
		want string
	}{
		{name: "abc", der: []byte("abc"), want: "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"},
		{name: "448-bit message", der: []byte("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), want: "JI1qYdIGOLjlwCaTDD5gOaM85Flk_yFn9uzt1BnbBsE"},
	}
	for _, tt := range tests {
		if got := x509chain.Hash(tt.der); got != tt.want {
			t.Errorf("%s: Hash = %s, want %s", tt.name, got, tt.want)
		}
	}
}

func TestRootsConfigurationBeforeChain(t *testing.T) {
	for name, roots := range map[string][][]byte{"no roots, empty x5c": nil, "bad root, empty x5c": {[]byte("not DER")}} {
		t.Run(name, func(t *testing.T) {
			_, err := x509chain.Verify(t.Context(), nil, x509chain.Options{Roots: roots, Now: now})
			assertConfig(t, err)
		})
	}
}

func assertConfig(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("error = %v, want ErrConfig", err)
	}
	for _, expected := range []error{x509chain.ErrMalformed, x509chain.ErrUntrusted, x509chain.ErrRevoked, x509chain.ErrCRLStale, x509chain.ErrCRLUnavailable, x509chain.ErrCRLInvalid} {
		if errors.Is(err, expected) {
			t.Fatalf("configuration matches expected sentinel %v: %v", expected, err)
		}
	}
}

func TestClockSkew(t *testing.T) {
	for _, position := range []string{"leaf", "ca", "root"} {
		for _, bound := range []string{"NotBefore", "NotAfter"} {
			for _, skew := range []time.Duration{0, time.Second} {
				for _, delta := range []time.Duration{-time.Second, 0, time.Second} {
					t.Run(fmt.Sprintf("%s/%s/skew=%s/delta=%s", position, bound, skew, delta), func(t *testing.T) {
						dates := func(c *x509.Certificate) {
							if bound == "NotBefore" {
								c.NotBefore = now.Add(skew + delta)
							} else {
								c.NotAfter = now.Add(-skew + delta)
							}
						}
						options := func(name string) []certOpt {
							if name == position {
								return []certOpt{dates}
							}
							return nil
						}
						root := issue(t, nil, "root", true, options("root")...)
						ca := issue(t, &root, "ca", true, options("ca")...)
						leaf := issue(t, &ca, "leaf", false, options("leaf")...)
						path, err := x509chain.Verify(t.Context(), [][]byte{leaf.der(), ca.der()}, x509chain.Options{Roots: [][]byte{root.der()}, Now: now, ClockSkew: skew})
						refused := bound == "NotBefore" && delta > 0 || bound == "NotAfter" && delta < 0
						if refused {
							if !errors.Is(err, x509chain.ErrUntrusted) {
								t.Fatalf("validity = %v", err)
							}
							return
						}
						if err != nil {
							t.Fatal(err)
						}
						for i, original := range []*x509.Certificate{leaf.cert, ca.cert, root.cert} {
							if !path[i].NotBefore.Equal(original.NotBefore) || !path[i].NotAfter.Equal(original.NotAfter) {
								t.Fatalf("returned shifted certificate %d", i)
							}
						}
					})
				}
			}
		}
	}
	root := issue(t, nil, "root", true)
	leaf := issue(t, &root, "leaf", false)
	_, err := x509chain.Verify(t.Context(), [][]byte{leaf.der()}, x509chain.Options{Roots: [][]byte{root.der()}, Now: now, ClockSkew: -time.Nanosecond})
	assertConfig(t, err)
	_, err = x509chain.Verify(t.Context(), nil, x509chain.Options{ClockSkew: -time.Nanosecond})
	assertConfig(t, err)
	if !strings.Contains(err.Error(), "verification time is required") {
		t.Fatalf("missing instant must precede negative skew: %v", err)
	}
}

func TestCRLClockSkew(t *testing.T) {
	for _, bound := range []string{"ThisUpdate", "NextUpdate"} {
		for _, delta := range []time.Duration{-time.Second, 0, time.Second} {
			t.Run(fmt.Sprintf("%s/delta=%s", bound, delta), func(t *testing.T) {
				s := newCRLServer(t)
				p := crlPKI(t, s)
				start, end := now.Add(-time.Hour), now.Add(time.Hour)
				skew := time.Second
				if bound == "ThisUpdate" {
					start = now.Add(skew + delta)
				} else {
					end = now.Add(-skew + delta)
				}
				s.serveDER("/leaf.crl", makeCRL(t, p.ca, crlWindow(start, end)))
				s.serveDER("/ca.crl", makeCRL(t, p.root))
				err := verifyCRL(p, x509chain.CRLOptions{Client: s.Client()}, skew)
				refused := bound == "ThisUpdate" && delta > 0 || bound == "NextUpdate" && delta < 0
				if refused {
					if !errors.Is(err, x509chain.ErrCRLStale) || !errors.Is(err, x509chain.ErrUntrusted) {
						t.Fatalf("CRL validity = %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
