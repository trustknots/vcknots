// Package presentation holds the Session aggregate for one presentation exchange,
// the authenticated Request it answers, and the pure DCQL Match it selects from.
package presentation

import (
	"fmt"
	"maps"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

// Channel is how a request reached the wallet.
type Channel int

const (
	ChannelRedirect Channel = iota + 1
	ChannelDCAPI
)

// Prefix is a Client Identifier Prefix (OpenID4VP §5.9).
type Prefix string

const (
	PrefixRedirectURI             Prefix = "redirect_uri"
	PrefixX509SANDNS              Prefix = "x509_san_dns"
	PrefixX509Hash                Prefix = "x509_hash"
	PrefixDecentralizedIdentifier Prefix = "decentralized_identifier"
	PrefixVerifierAttestation     Prefix = "verifier_attestation"
	PrefixOpenIDFederation        Prefix = "openid_federation"
	// PrefixOrigin is reserved for the DC API audience and is refused in requests (OpenID4VP §5.9.3).
	PrefixOrigin Prefix = "origin"
)

// Authentication is one verified signature of a request and what its mechanism verified about the Verifier.
type Authentication struct {
	Prefix   Prefix
	ClientID string // identifier established by the authenticator
	Root     string // where the chain or Trust Chain ended; "" for redirect_uri
	Identity []IdentityClaim
}

// Verifier is what the wallet established about the party asking.
type Verifier struct {
	Authentications []Authentication // 0: unsigned DC API; >1: multi-signed
}

// Identity returns the IdentityClaims the Authentications verified, each once (S7).
func (v Verifier) Identity() []IdentityClaim {
	var out []IdentityClaim
	for _, a := range v.Authentications {
		for _, c := range a.Identity {
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out
}

// Identity sources: the mechanisms an IdentityClaim may come from (S7); the platform-asserted origin is Request.Origin.
const (
	SourceCertificate  = "certificate"
	SourceFederation   = "federation"
	SourceVerifierInfo = "verifier_info"
)

// IdentityClaim is one authenticated value the consent screen may show about the Verifier.
type IdentityClaim struct {
	Attribute, Value string // e.g. "organization", "dns", "entity_id", "origin"
	Source           string
}

// ValidateSource rejects identity claims from unsupported authentication sources.
func (c IdentityClaim) ValidateSource() error {
	switch c.Source {
	case SourceCertificate, SourceFederation, SourceVerifierInfo:
		return nil
	default:
		return fmt.Errorf("presentation: identity %q from source %q", c.Attribute, c.Source)
	}
}

// Policy governs request authentication and holder key binding for presentations.
type Policy struct {
	Prefixes           []Prefix
	AllowUnsignedDCAPI bool
	AlwaysKeyBinding   bool // bind confirmed credentials even when the request waives holder binding
}

// Validate requires an authentication prefix and reserves origin for the platform.
func (p Policy) Validate() error {
	if len(p.Prefixes) == 0 {
		return fmt.Errorf("%w: no verifier authentication prefixes", errconfig.ErrConfig)
	}
	if slices.Contains(p.Prefixes, PrefixOrigin) {
		return fmt.Errorf("%w: prefix %s is reserved", errconfig.ErrConfig, PrefixOrigin)
	}
	return nil
}

// TransactionData is one transaction_data entry the holder authorizes with a presentation (OpenID4VP §5.1).
type TransactionData struct {
	Type           string
	CredentialIDs  []string // Credential Query ids that may authorize it; one of them does
	Encoded        string   // the base64url string as received; a Format hashes it
	HashAlgorithms []string
}

// Request is an authenticated presentation request.
type Request struct {
	Channel           Channel
	Verifier          Verifier
	Origin            string // platform-asserted, unprefixed; DC API only
	ProofAudience     string `json:",omitempty"` // recipient of the holder proof
	Nonce             string
	SessionTranscript []byte `json:",omitempty"` // Encoded device authentication transcript, supplied by the request adapter.
	Query             Query
	TransactionData   []TransactionData
	// Algorithms maps a format to the holder proof algorithms vp_formats_supported allows; an absent format has no limit.
	Algorithms map[string][]string
	// IssuerAlgorithms limits the verified issuer proof names by credential format.
	IssuerAlgorithms map[string][]string `json:",omitempty"`
}

// AllowsIssuerProof reports whether c meets the verifier's issuer proof requirements.
func (r Request) AllowsIssuerProof(c credential.Credential) bool {
	if len(r.IssuerAlgorithms) == 0 {
		return true
	}
	allowed, constrained := r.IssuerAlgorithms[c.ParsedCredential().Format]
	return !constrained || slices.Contains(allowed, c.Verification().Algorithm)
}

// RequiresKeyBinding reports whether the request, format or Wallet requires a holder proof for c.
func (r Request) RequiresKeyBinding(queryID string, c Candidate, alwaysKeyBinding bool) bool {
	q, _ := r.Query.credential(queryID)
	return q.RequireKeyBinding || c.RequireKeyBinding || alwaysKeyBinding && c.Credential.BoundKey() != ""
}

// Audience returns the proof recipient, deriving it when omitted.
func (r Request) Audience() string {
	switch {
	case r.ProofAudience != "":
		return r.ProofAudience
	case r.Channel == ChannelDCAPI:
		return string(PrefixOrigin) + ":" + r.Origin
	case len(r.Verifier.Authentications) == 1:
		return r.Verifier.Authentications[0].ClientID
	default:
		return ""
	}
}

// VerifierID returns the first authenticated identifier or the platform origin.
func (r Request) VerifierID() string {
	if len(r.Verifier.Authentications) > 0 {
		return r.Verifier.Authentications[0].ClientID
	}
	return string(PrefixOrigin) + ":" + r.Origin
}

// validate validates r against p (S5); p has passed Validate.
func (r Request) validate(p Policy) error {
	if r.Nonce == "" {
		return fmt.Errorf("%w: empty nonce", ErrMalformed)
	}
	if err := p.CheckVerifierAllowed(r); err != nil {
		return err
	}
	if err := r.Query.validate(); err != nil {
		return err
	}
	for i, td := range r.TransactionData {
		if td.Type == "" || td.Encoded == "" || len(td.CredentialIDs) == 0 || len(td.HashAlgorithms) == 0 || slices.Contains(td.HashAlgorithms, "") {
			return fmt.Errorf("%w: transaction_data[%d] lacks type, credential_ids, hash algorithms or its encoding", ErrInvalidTransaction, i)
		}
		for _, id := range td.CredentialIDs {
			q, ok := r.Query.credential(id)
			if !ok {
				return fmt.Errorf("%w: transaction_data[%d] names credential query %q, which the query lacks", ErrInvalidTransaction, i, id)
			}
			if !q.RequireKeyBinding {
				return fmt.Errorf("%w: transaction_data[%d] names credential query %q, which waives holder binding (OpenID4VP B.3.3)", ErrInvalidTransaction, i, id)
			}
		}
	}
	return nil
}

func (r Request) clone() Request {
	r.SessionTranscript = slices.Clone(r.SessionTranscript)
	r.IssuerAlgorithms = cloneSets(r.IssuerAlgorithms)
	r.Verifier.Authentications = slices.Clone(r.Verifier.Authentications)
	for i := range r.Verifier.Authentications {
		r.Verifier.Authentications[i].Identity = slices.Clone(r.Verifier.Authentications[i].Identity)
	}
	r.Query = r.Query.clone()
	r.TransactionData = slices.Clone(r.TransactionData)
	for i := range r.TransactionData {
		r.TransactionData[i].CredentialIDs = slices.Clone(r.TransactionData[i].CredentialIDs)
		r.TransactionData[i].HashAlgorithms = slices.Clone(r.TransactionData[i].HashAlgorithms)
	}
	r.Algorithms = cloneSets(r.Algorithms)
	return r
}

func cloneSets(m map[string][]string) map[string][]string {
	if m == nil {
		return nil
	}
	out := maps.Clone(m)
	for k, v := range out {
		out[k] = slices.Clone(v)
	}
	return out
}

// CheckVerifierAllowed checks the request's channel and Verifier against p.
func (p Policy) CheckVerifierAllowed(r Request) error {
	if err := p.Validate(); err != nil {
		return err
	}
	auths := r.Verifier.Authentications
	switch {
	case r.Channel != ChannelRedirect && r.Channel != ChannelDCAPI:
		return fmt.Errorf("presentation: unknown channel %d", r.Channel)
	case r.Channel == ChannelDCAPI && r.Origin == "":
		return fmt.Errorf("%w: DC API request without origin", ErrMalformed)
	case r.Channel == ChannelRedirect && r.Origin != "":
		return fmt.Errorf("presentation: redirect request with a platform origin")
	case r.Channel == ChannelDCAPI && len(auths) == 0 && !p.AllowUnsignedDCAPI:
		return fmt.Errorf("%w: unsigned DC API request", ErrUnauthenticated)
	case r.Channel == ChannelRedirect && len(auths) != 1:
		return fmt.Errorf("%w: redirect request with %d authentications, want 1", ErrUnauthenticated, len(auths))
	}
	for _, a := range auths {
		// Validate keeps origin out of Prefixes, so this also refuses it.
		if !slices.Contains(p.Prefixes, a.Prefix) {
			return fmt.Errorf("%w: %q", ErrPrefix, a.Prefix)
		}
		if a.ClientID == "" {
			return fmt.Errorf("%w: authentication has no verifier identifier", ErrMalformed)
		}
		for _, c := range a.Identity {
			if err := c.ValidateSource(); err != nil {
				return err
			}
		}
	}
	return nil
}
