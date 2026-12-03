// Package x509hash authenticates OpenID4VP requests under the x509_hash prefix.
package x509hash

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"

	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/trust"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/x509chain"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

// Options supplies Verifier roots; a non-nil CRLClient enables CRL checking.
type Options struct {
	Roots     trust.RootsOfTrust
	CRLClient *http.Client
}

// Authenticator authenticates a request using its leaf certificate's hash and key.
type Authenticator struct {
	o Options
}

var _ oid4vp.VerifierAuthenticator = (*Authenticator)(nil)

// New constructs an Authenticator, requiring Roots.
func New(o Options) (*Authenticator, error) {
	if errconfig.IsNilPort(o.Roots) {
		return nil, fmt.Errorf("%w: x509hash: roots are required", errconfig.ErrConfig)
	}
	return &Authenticator{o: o}, nil
}

// Prefix returns the x509_hash Client Identifier Prefix.
func (a *Authenticator) Prefix() presentation.Prefix { return presentation.PrefixX509Hash }

// Authenticate authenticates r against the configured Verifier roots at the current clock time.
func (a *Authenticator) Authenticate(ctx context.Context, r oid4vp.SignedRequest, verification credential.VerificationTime) (presentation.Authentication, error) {
	var result presentation.Authentication
	if a == nil {
		return result, fmt.Errorf("%w: x509hash: use New to configure the authenticator", errconfig.ErrConfig)
	}
	roots, err := trust.LoadRoots(ctx, a.o.Roots, credential.TrustPurposeVerifiers)
	if err != nil {
		return result, fmt.Errorf("x509hash: roots: %w", err)
	}
	var anchors [][]byte
	for _, root := range roots {
		if len(root.Certificate) == 0 {
			continue
		}
		if _, err := x509.ParseCertificate(root.Certificate); err != nil {
			return result, fmt.Errorf("%w: x509hash: root certificate: %w", errconfig.ErrConfig, err)
		}
		anchors = append(anchors, root.Certificate)
	}
	if len(anchors) == 0 {
		return result, fmt.Errorf("%w: x509hash: no certificate roots", errconfig.ErrConfig)
	}
	protected, err := r.ProtectedHeader()
	if err != nil {
		return result, fmt.Errorf("x509hash: %w", err)
	}
	var header struct {
		X5C []string `json:"x5c"`
	}
	// JOSE permits unknown non-critical header parameters (RFC 7515 §4).
	if err := json.Unmarshal(protected, &header); err != nil {
		return result, fmt.Errorf("%w: x509hash: header: %w", presentation.ErrRefused, err)
	}
	ders, err := x509chain.DecodeJOSE(header.X5C)
	if err != nil {
		return result, fmt.Errorf("%w: x509hash: %w", presentation.ErrRefused, err)
	}
	certs, err := x509chain.Parse(ders)
	if err != nil {
		return result, fmt.Errorf("%w: x509hash: %w", presentation.ErrRefused, err)
	}
	if r.ClientID != string(a.Prefix())+":"+x509chain.Hash(certs[0].Raw) {
		return result, fmt.Errorf("%w: x509hash: client_id differs from leaf hash", presentation.ErrRefused)
	}
	compact := string(r.SigningInput) + "." + base64.RawURLEncoding.EncodeToString(r.Signature)
	message, err := jws.Parse(compact, jws.Algorithms())
	if err != nil {
		return result, fmt.Errorf("%w: x509hash: request signature: %w", presentation.ErrRefused, err)
	}
	if _, err := message.Verify(certs[0].PublicKey); err != nil {
		return result, fmt.Errorf("%w: x509hash: request signature: %w", presentation.ErrRefused, err)
	}
	o := x509chain.Options{Roots: anchors, Now: verification.Now, ClockSkew: verification.ClockSkew}
	if a.o.CRLClient != nil {
		o.CRL = &x509chain.CRLOptions{Client: a.o.CRLClient}
	}
	path, err := x509chain.Verify(ctx, ders, o)
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) {
			return result, fmt.Errorf("x509hash: certificate path: %w", err)
		}
		if errors.Is(err, x509chain.ErrCRLUnavailable) {
			return result, fmt.Errorf("%w: x509hash: %w", porterr.ErrUnavailable, err)
		}
		if errors.Is(err, x509chain.ErrUntrusted) || errors.Is(err, x509chain.ErrMalformed) {
			return result, fmt.Errorf("%w: x509hash: %w", presentation.ErrRefused, err)
		}
		return result, fmt.Errorf("x509hash: certificate path: %w", err)
	}
	result = presentation.Authentication{Prefix: a.Prefix(), ClientID: r.ClientID, Root: x509chain.Hash(path[len(path)-1].Raw)}
	for _, organization := range path[0].Subject.Organization {
		result.Identity = append(result.Identity, presentation.IdentityClaim{Attribute: "organization", Value: organization, Source: presentation.SourceCertificate})
	}
	for _, dns := range path[0].DNSNames {
		result.Identity = append(result.Identity, presentation.IdentityClaim{Attribute: "dns", Value: dns, Source: presentation.SourceCertificate})
	}
	for _, uri := range path[0].URIs {
		result.Identity = append(result.Identity, presentation.IdentityClaim{Attribute: "uri", Value: uri.String(), Source: presentation.SourceCertificate})
	}
	return result, nil
}
