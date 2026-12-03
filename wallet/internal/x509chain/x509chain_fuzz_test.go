package x509chain

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

func FuzzX509Chain(f *testing.F) {
	private := fixture.Key(f, jose.EdDSA)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: fixture.Now, NotAfter: fixture.Now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(base64.StdEncoding.EncodeToString(der))
	f.Add("")
	f.Add("AA==,AA==")
	f.Add(strings.Repeat("AA==,", MaxChain))
	f.Fuzz(func(t *testing.T, raw string) {
		encoded := strings.Split(raw, ",")
		ders, err := DecodeJOSE(encoded)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unclassified x5c decode error: %v", err)
			}
			return
		}
		if len(ders) != len(encoded) || len(ders) > MaxChain {
			t.Fatal("chain length changed or exceeded limit")
		}
		for i, der := range ders {
			want, err := base64.StdEncoding.DecodeString(encoded[i])
			if err != nil || !bytes.Equal(der, want) {
				t.Fatalf("DER differs: %v", err)
			}
		}
		certs, err := Parse(ders)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unclassified DER error: %v", err)
			}
			return
		}
		if len(certs) != len(ders) {
			t.Fatal("certificate count changed")
		}
		for i, cert := range certs {
			if !bytes.Equal(cert.Raw, ders[i]) {
				t.Fatal("certificate bytes changed")
			}
		}
	})
}

type fuzzTransport func(*http.Request) (*http.Response, error)

func (f fuzzTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func FuzzCRL(f *testing.F) {
	private := fixture.Key(f, jose.EdDSA)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotBefore: fixture.Now.Add(-time.Hour), NotAfter: fixture.Now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		f.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		f.Fatal(err)
	}
	seed, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: fixture.Now.Add(-time.Minute), NextUpdate: fixture.Now.Add(time.Hour)}, issuer, private)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, raw []byte) {
		client := &http.Client{Timeout: time.Second, Transport: fuzzTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw)), Header: http.Header{}}, nil
		})}
		fetcher := newCRLFetcher(CRLOptions{Client: client}, fixture.Now, 0)
		crl, err := fetcher.fetchCRL(t.Context(), "https://issuer.example/crl", issuer)
		if err != nil {
			if !errors.Is(err, ErrCRLInvalid) && !errors.Is(err, ErrCRLStale) {
				t.Fatalf("unclassified CRL error: %v", err)
			}
			return
		}
		if !bytes.Equal(crl.Raw, raw) || crl.CheckSignatureFrom(issuer) != nil || !bytes.Equal(crl.RawIssuer, issuer.RawSubject) || fixture.Now.After(crl.NextUpdate) || fixture.Now.Before(crl.ThisUpdate) {
			t.Fatal("invalid or stale CRL accepted")
		}
	})
}
