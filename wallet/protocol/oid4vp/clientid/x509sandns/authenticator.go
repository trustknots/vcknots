// Package x509sandns authenticates Verifiers whose Client Identifier is a certificate DNS SAN.
package x509sandns

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/trust"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/x509chain"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

// Options supplies Verifier roots and optional CRL checking.
type Options struct {
	Roots     trust.RootsOfTrust
	CRLClient *http.Client
}

// Authenticator authenticates x509_san_dns request signatures.
type Authenticator struct{ o Options }

var _ oid4vp.VerifierAuthenticator = (*Authenticator)(nil)

// New constructs an Authenticator, requiring Roots.
func New(o Options) (*Authenticator, error) {
	if errconfig.IsNilPort(o.Roots) {
		return nil, fmt.Errorf("%w: x509sandns: roots are required", errconfig.ErrConfig)
	}
	return &Authenticator{o: o}, nil
}

// Prefix returns the x509_san_dns Client Identifier Prefix.
func (a *Authenticator) Prefix() presentation.Prefix { return presentation.PrefixX509SANDNS }

// Authenticate authenticates the request's signature, certificate chain, DNS name and response host.
func (a *Authenticator) Authenticate(ctx context.Context, request oid4vp.SignedRequest, verification credential.VerificationTime) (presentation.Authentication, error) {
	var result presentation.Authentication
	if a == nil {
		return result, fmt.Errorf("%w: x509sandns: authenticator is not configured", errconfig.ErrConfig)
	}
	if err := verification.Validate(); err != nil {
		return result, fmt.Errorf("x509sandns: %w", err)
	}
	roots, err := trust.LoadRoots(ctx, a.o.Roots, credential.TrustPurposeVerifiers)
	if err != nil {
		return result, fmt.Errorf("x509sandns: roots: %w", err)
	}
	var anchors [][]byte
	for _, root := range roots {
		if len(root.Certificate) == 0 {
			continue
		}
		if _, err := x509.ParseCertificate(root.Certificate); err != nil {
			return result, fmt.Errorf("%w: x509sandns: root: %w", errconfig.ErrConfig, err)
		}
		anchors = append(anchors, root.Certificate)
	}
	if len(anchors) == 0 {
		return result, fmt.Errorf("%w: x509sandns: no certificate roots", errconfig.ErrConfig)
	}
	name, ok := strings.CutPrefix(request.ClientID, string(a.Prefix())+":")
	if !ok || !isDNSName(name) {
		return result, fmt.Errorf("%w: x509sandns: client_id is not a DNS name", presentation.ErrRefused)
	}
	if request.Origin == "" {
		endpoint, err := url.Parse(request.ResponseURI)
		if err != nil {
			return result, fmt.Errorf("%w: x509sandns: response_uri: %w", presentation.ErrRefused, err)
		}
		if endpoint.Scheme == "" || endpoint.Host == "" || !strings.EqualFold(endpoint.Hostname(), name) {
			return result, fmt.Errorf("%w: x509sandns: response_uri host does not match client_id", presentation.ErrRefused)
		}
	}
	header, err := request.ProtectedHeader()
	if err != nil {
		return result, fmt.Errorf("x509sandns: %w", err)
	}
	var protected struct {
		X5C []string `json:"x5c"`
	}
	// JOSE requires ignoring unknown non-critical header members.
	if err := json.Unmarshal(header, &protected); err != nil {
		return result, fmt.Errorf("%w: x509sandns: protected header: %w", presentation.ErrRefused, err)
	}
	chain, err := x509chain.DecodeJOSE(protected.X5C)
	if err != nil {
		return result, fmt.Errorf("%w: %w", presentation.ErrRefused, err)
	}
	certs, err := x509chain.Parse(chain)
	if err != nil {
		return result, fmt.Errorf("%w: %w", presentation.ErrRefused, err)
	}
	leaf := certs[0]
	var matches bool
	for _, san := range leaf.DNSNames {
		matches = matches || strings.EqualFold(san, name)
	}
	if !matches {
		return result, fmt.Errorf("%w: x509sandns: client_id does not match a DNS SAN", presentation.ErrRefused)
	}
	message, err := jws.Parse(string(request.SigningInput)+"."+base64.RawURLEncoding.EncodeToString(request.Signature), jws.Algorithms())
	if err != nil {
		return result, fmt.Errorf("%w: %w", presentation.ErrRefused, err)
	}
	if _, err := message.Verify(leaf.PublicKey); err != nil {
		return result, fmt.Errorf("%w: %w", presentation.ErrRefused, err)
	}
	o := x509chain.Options{Roots: anchors, Now: verification.Now, ClockSkew: verification.ClockSkew}
	if a.o.CRLClient != nil {
		o.CRL = &x509chain.CRLOptions{Client: a.o.CRLClient}
	}
	path, err := x509chain.Verify(ctx, chain, o)
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) {
			return result, err
		}
		front := presentation.ErrRefused
		if errors.Is(err, x509chain.ErrCRLUnavailable) {
			front = porterr.ErrUnavailable
		}
		return result, fmt.Errorf("%w: %w", front, err)
	}
	result = presentation.Authentication{Prefix: a.Prefix(), ClientID: request.ClientID, Root: x509chain.Hash(path[len(path)-1].Raw)}
	for _, value := range leaf.Subject.Organization {
		result.Identity = append(result.Identity, presentation.IdentityClaim{Attribute: "organization", Value: value, Source: presentation.SourceCertificate})
	}
	for _, value := range leaf.DNSNames {
		result.Identity = append(result.Identity, presentation.IdentityClaim{Attribute: "dns", Value: value, Source: presentation.SourceCertificate})
	}
	for _, value := range leaf.URIs {
		result.Identity = append(result.Identity, presentation.IdentityClaim{Attribute: "uri", Value: value.String(), Source: presentation.SourceCertificate})
	}
	return result, nil
}

func isDNSName(name string) bool {
	if name == "" || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
