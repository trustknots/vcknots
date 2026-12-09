package x509chain

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

// Defaults for zero CRLOptions fields.
const (
	DefaultMaxFetches   = 8
	DefaultFetchTimeout = 10 * time.Second
	DefaultCRLLimit     = 1 << 20
)

var (
	// ErrRevoked reports a certificate whose serial a current CRL of its issuer lists.
	ErrRevoked = errors.New("x509chain: certificate revoked")
	// ErrCRLStale reports a CRL outside its thisUpdate/nextUpdate window with clock skew.
	ErrCRLStale = errors.New("x509chain: CRL not current")
	// ErrCRLUnavailable reports no http(s) distribution point, a transport failure, or HTTP 408, 429 or 5xx.
	ErrCRLUnavailable = errors.New("x509chain: CRL unavailable")
	// ErrCRLInvalid reports a refused CRL response, invalid issuer signature, critical extension or exhausted fetch budget.
	ErrCRLInvalid = errors.New("x509chain: CRL invalid")
)

// CRLOptions turn on CRL checking of every certificate below the trust anchor and bound its fetches.
type CRLOptions struct {
	Client     *http.Client  // required; redirects are not followed
	MaxFetches int           // per Verify call; zero means DefaultMaxFetches
	Timeout    time.Duration // per fetch; zero means DefaultFetchTimeout
	Limit      int64         // bytes per CRL; zero means DefaultCRLLimit
}

type crlFetcher struct {
	o       CRLOptions
	now     time.Time
	skew    time.Duration
	fetches int
}

func (o *CRLOptions) validate() error {
	if o == nil {
		return nil
	}
	if o.Client == nil || o.MaxFetches < 0 || o.Timeout < 0 || o.Limit < 0 {
		return fmt.Errorf("%w: x509chain: CRLOptions need a client and no negative bound", errconfig.ErrConfig)
	}
	return nil
}

func newCRLFetcher(o CRLOptions, now time.Time, skew time.Duration) *crlFetcher {
	if o.MaxFetches == 0 {
		o.MaxFetches = DefaultMaxFetches
	}
	if o.Timeout == 0 {
		o.Timeout = DefaultFetchTimeout
	}
	if o.Limit == 0 {
		o.Limit = DefaultCRLLimit
	}
	return &crlFetcher{o: o, now: now, skew: skew}
}

func (c *crlFetcher) checkNotRevoked(ctx context.Context, path []*x509.Certificate) error {
	for i, cert := range path[:len(path)-1] {
		if err := c.checkCertNotRevoked(ctx, cert, path[i+1]); err != nil {
			return fmt.Errorf("certificate %d (%s): %w", i, cert.Subject, err)
		}
	}
	return nil
}

// checkCertNotRevoked checks that cert is absent from every current issuer CRL at its distribution points.
func (c *crlFetcher) checkCertNotRevoked(ctx context.Context, cert, issuer *x509.Certificate) error {
	var first error
	var current bool
	for _, location := range cert.CRLDistributionPoints {
		if u, err := url.Parse(location); err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			// An unusable distribution point is skipped; none usable yields ErrCRLUnavailable.
			continue
		}
		if c.fetches >= c.o.MaxFetches {
			// Retrying cannot increase this call's fetch budget.
			return fmt.Errorf("%w: %s: fetch budget of %d spent", ErrCRLInvalid, location, c.o.MaxFetches)
		}
		crl, err := c.fetchCRL(ctx, location, issuer)
		if err != nil {
			// Keep one class: an unavailable point may succeed on retry; otherwise retain the first refusal.
			if first == nil || !errors.Is(first, ErrCRLUnavailable) && errors.Is(err, ErrCRLUnavailable) {
				first = err
			}
			continue
		}
		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return fmt.Errorf("%w: serial %x listed by %s", ErrRevoked, cert.SerialNumber, location)
			}
		}
		current = true
	}
	if first == nil && !current {
		return fmt.Errorf("%w: no http(s) CRL distribution point", ErrCRLUnavailable)
	}
	return first
}

func (c *crlFetcher) fetchCRL(ctx context.Context, location string, issuer *x509.Certificate) (*x509.RevocationList, error) {
	der, err := c.fetch(ctx, location)
	if err != nil {
		return nil, err
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrCRLInvalid, location, err)
	}
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return nil, fmt.Errorf("%w: %s: issuer is not the certificate's issuer", ErrCRLInvalid, location)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrCRLInvalid, location, err)
	}
	if c.now.Add(-c.skew).After(crl.NextUpdate) || c.now.Add(c.skew).Before(crl.ThisUpdate) {
		return nil, fmt.Errorf("%w: %s: thisUpdate %s, nextUpdate %s, now %s", ErrCRLStale, location, crl.ThisUpdate, crl.NextUpdate, c.now)
	}
	// Every critical extension is refused, so delta, partitioned and indirect CRLs fail closed.
	// TODO: accept an Issuing Distribution Point once an ecosystem in use partitions its CRLs.
	for _, ext := range crl.Extensions {
		if ext.Critical {
			return nil, fmt.Errorf("%w: %s: critical extension %s", ErrCRLInvalid, location, ext.Id)
		}
	}
	for _, entry := range crl.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			if ext.Critical {
				return nil, fmt.Errorf("%w: %s: critical entry extension %s", ErrCRLInvalid, location, ext.Id)
			}
		}
	}
	return crl, nil
}

func (c *crlFetcher) fetch(ctx context.Context, location string) ([]byte, error) {
	c.fetches++
	ctx, cancel := context.WithTimeout(ctx, c.o.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrCRLUnavailable, location, err)
	}
	// CRLs are signed, so plain http is their usual transport (RFC 5280 §4.2.1.13).
	resp, err := httpfetch.Do(c.o.Client, req, httpfetch.Options{Limit: c.o.Limit, AllowHTTP: true})
	if err != nil {
		class := ErrCRLUnavailable
		if errors.Is(err, httpfetch.ErrBodyTooLarge) {
			class = ErrCRLInvalid
		}
		return nil, fmt.Errorf("%w: %w", class, err)
	}
	if resp.StatusCode != http.StatusOK {
		class := ErrCRLInvalid
		if httpfetch.IsUnavailableStatus(resp.StatusCode) {
			class = ErrCRLUnavailable
		}
		return nil, fmt.Errorf("%w: %s: HTTP %d", class, location, resp.StatusCode)
	}
	return resp.Body, nil
}
