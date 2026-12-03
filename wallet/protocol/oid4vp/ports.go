package oid4vp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// PresentationOperations is the Wallet contract used by the OID4VP client.
type PresentationOperations interface {
	StartSession(context.Context, presentation.Request) (*presentation.Session, error)
	RestoreSession(context.Context, presentation.Request, wallet.SessionInput) (*presentation.Session, error)
	BuildPresentations(context.Context, *presentation.Session) ([]presentation.Presentation, error)
	ValidateVerifier(presentation.Request) error
}

// SignedRequest carries one request signature and its platform delivery context.
// The parser binds ClientID, ResponseURI and ResponseMode to the signed header or payload.
type SignedRequest struct {
	ClientID     string
	SigningInput []byte
	Signature    []byte
	ResponseURI  string
	ResponseMode string
	Origin       string // Platform-asserted for DC API delivery; empty for redirect delivery.
	multisigned  bool
}

// ProtectedHeader decodes the header from SigningInput without verifying the signature.
func (r SignedRequest) ProtectedHeader() (json.RawMessage, error) {
	encoded, _, ok := strings.Cut(string(r.SigningInput), ".")
	if !ok || encoded == "" {
		return nil, fmt.Errorf("%w: oid4vp: missing protected header", presentation.ErrMalformed)
	}
	header, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: oid4vp: protected header: %w", presentation.ErrMalformed, err)
	}
	return header, nil
}

// VerifierAuthenticator authenticates requests under one Client Identifier Prefix.
type VerifierAuthenticator interface {
	Prefix() presentation.Prefix
	Authenticate(ctx context.Context, request SignedRequest, verification credential.VerificationTime) (presentation.Authentication, error)
}

// MetadataAuthenticator returns the policy-applied relying-party metadata with its authentication.
type MetadataAuthenticator interface {
	Prefix() presentation.Prefix
	Authenticate(ctx context.Context, request SignedRequest, verification credential.VerificationTime) (presentation.Authentication, error)
	AuthenticateMetadata(ctx context.Context, request SignedRequest, verification credential.VerificationTime) (presentation.Authentication, json.RawMessage, error)
}
