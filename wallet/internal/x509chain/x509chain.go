// Package x509chain validates X.509 certification paths, such as JOSE x5c and COSE x5chain, to given trust anchors.
package x509chain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/clockskew"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

// MaxChain bounds the certificates one x5c may carry.
const MaxChain = 16

var (
	// ErrMalformed reports an x5c that is empty, too long or not DER certificates.
	ErrMalformed = errors.New("x509chain: malformed certificate chain")
	// ErrUntrusted reports a chain refused for any reason other than malformed input; revocation causes stay matchable with errors.Is.
	ErrUntrusted = errors.New("x509chain: no valid path to a trust anchor")
)

// Options are the trust anchors and policy of one path validation.
type Options struct {
	Roots     [][]byte           // DER trust anchors
	Now       time.Time          // verification time; required
	ClockSkew time.Duration      // permitted clock difference; zero requires exact validity
	KeyUsages []x509.ExtKeyUsage // extended key usages the leaf must permit; empty permits any
	CRL       *CRLOptions        // nil skips revocation checking
}

// DecodeJOSE decodes a JOSE x5c header value: standard base64 DER, not base64url (RFC 7515 §4.1.6).
func DecodeJOSE(x5c []string) ([][]byte, error) {
	if len(x5c) == 0 || len(x5c) > MaxChain {
		return nil, fmt.Errorf("%w: %d certificates, want 1 to %d", ErrMalformed, len(x5c), MaxChain)
	}
	ders := make([][]byte, len(x5c))
	for i, entry := range x5c {
		der, err := base64.StdEncoding.DecodeString(entry)
		if err != nil {
			return nil, fmt.Errorf("%w: certificate %d: %w", ErrMalformed, i, err)
		}
		ders[i] = der
	}
	return ders, nil
}

// Parse parses a leaf-first chain of DER certificates.
func Parse(x5c [][]byte) ([]*x509.Certificate, error) {
	if len(x5c) == 0 || len(x5c) > MaxChain {
		return nil, fmt.Errorf("%w: %d certificates, want 1 to %d", ErrMalformed, len(x5c), MaxChain)
	}
	certs := make([]*x509.Certificate, len(x5c))
	for i, der := range x5c {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: certificate %d: %w", ErrMalformed, i, err)
		}
		certs[i] = cert
	}
	return certs, nil
}

// Verify returns the path, leaf first and ending at a trust anchor, under which the leaf of x5c is valid.
// An x5c that carries a trust anchor, or whose leaf is one, is refused (HAIP §5, §6.1.1).
func Verify(ctx context.Context, x5c [][]byte, o Options) ([]*x509.Certificate, error) {
	if o.Now.IsZero() {
		return nil, fmt.Errorf("%w: x509chain: verification time is required", errconfig.ErrConfig)
	}
	if err := clockskew.Validate(o.ClockSkew); err != nil {
		return nil, fmt.Errorf("x509chain: %w", err)
	}
	if err := o.CRL.validate(); err != nil {
		return nil, err
	}
	if len(o.Roots) == 0 {
		return nil, fmt.Errorf("%w: x509chain: no trust anchors given", errconfig.ErrConfig)
	}
	originals := map[string]*x509.Certificate{}
	roots := x509.NewCertPool()
	for i, der := range o.Roots {
		root, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: x509chain: trust anchor %d: %w", errconfig.ErrConfig, i, err)
		}
		originals[string(root.Raw)] = root
		roots.AddCert(certificateWithSkew(root, o.ClockSkew))
	}
	certs, err := Parse(x5c)
	if err != nil {
		return nil, err
	}
	for i, root := range o.Roots {
		for j, der := range x5c {
			if bytes.Equal(der, root) {
				return nil, fmt.Errorf("%w: x5c certificate %d is trust anchor %d", ErrUntrusted, j, i)
			}
		}
	}
	for _, cert := range certs {
		originals[string(cert.Raw)] = cert
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(certificateWithSkew(cert, o.ClockSkew))
	}
	leaf := certificateWithSkew(certs[0], o.ClockSkew)
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("%w: leaf key usage does not permit digital signatures", ErrUntrusted)
	}
	// crypto/x509 reads empty KeyUsages as server authentication, not as any.
	usages := o.KeyUsages
	if len(usages) == 0 {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: o.Now, KeyUsages: usages})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUntrusted, err)
	}
	for _, path := range paths {
		for i, cert := range path {
			path[i] = originals[string(cert.Raw)]
		}
	}
	slices.SortStableFunc(paths, func(a, b []*x509.Certificate) int { return len(a) - len(b) })
	var crl *crlFetcher
	if o.CRL != nil {
		crl = newCRLFetcher(*o.CRL, o.Now, o.ClockSkew)
	}
	var first error
	for _, path := range paths {
		if crl == nil {
			return path, nil
		}
		err := crl.checkNotRevoked(ctx, path)
		if err == nil {
			return path, nil
		}
		// Paths are shortest first; retain the first path's refusal.
		if first == nil {
			first = fmt.Errorf("%w: %w", ErrUntrusted, err)
		}
	}
	return nil, first
}

// Hash returns the x509_hash of a DER certificate: base64url, unpadded, of its SHA-256 (OpenID4VP §5.9.3).
func Hash(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func certificateWithSkew(cert *x509.Certificate, skew time.Duration) *x509.Certificate {
	// crypto/x509 verifies signatures from RawTBSCertificate, keeping the signed dates intact.
	adjusted := *cert
	adjusted.NotBefore, adjusted.NotAfter = cert.NotBefore.Add(-skew), cert.NotAfter.Add(skew)
	return &adjusted
}
