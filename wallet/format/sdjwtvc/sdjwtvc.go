// Package sdjwtvc implements SD-JWT VC parsing, verification and selective presentation.
// The caller's HTTP client must restrict destinations to prevent SSRF (SD-JWT VC §7.1).
package sdjwtvc

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/logging"
	"github.com/trustknots/vcknots/wallet/internal/porterr"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// MetadataPolicy decides whether unavailable Type Metadata refuses a credential.
type MetadataPolicy int

const (
	MetadataPolicyIfAvailable MetadataPolicy = iota
	MetadataPolicyRequired
)

// Options supplies the metadata fetcher, its policy and the logger.
type Options struct {
	TypeMetadata TypeMetadata
	Policy       MetadataPolicy
	Logger       *slog.Logger
}

// Option configures a Format built with NewFormat.
type Option struct {
	apply func(*Options)
}

// WithRequiredMetadata requires Type Metadata when verifying a credential.
func WithRequiredMetadata() Option {
	return Option{apply: func(o *Options) { o.Policy = MetadataPolicyRequired }}
}

// WithLogger sets the logger used during verification.
func WithLogger(logger *slog.Logger) Option {
	return Option{apply: func(o *Options) { o.Logger = logger }}
}

// NewFormat returns a Format using source. Later options override earlier ones.
func NewFormat(source TypeMetadata, opts ...Option) (*Format, error) {
	o := Options{TypeMetadata: source}
	for _, opt := range opts {
		if opt.apply == nil {
			return nil, fmt.Errorf("%w: sdjwtvc: empty option", errconfig.ErrConfig)
		}
		opt.apply(&o)
	}
	return New(o)
}

// Format implements format.Format for dc+sd-jwt credentials; use New before calling its operations.
type Format struct {
	metadata TypeMetadata
	policy   MetadataPolicy
	logger   *slog.Logger
}

var (
	_ format.Format                                = (*Format)(nil)
	_ format.TransactionDataHashAlgorithmsProvider = (*Format)(nil)
)

// New returns a Format using o.TypeMetadata, with MetadataPolicyIfAvailable as the default policy.
func New(o Options) (*Format, error) {
	if o.Policy != MetadataPolicyIfAvailable && o.Policy != MetadataPolicyRequired {
		return nil, fmt.Errorf("%w: sdjwtvc: unknown metadata policy %d", errconfig.ErrConfig, o.Policy)
	}
	if errconfig.IsNilPort(o.TypeMetadata) {
		return nil, fmt.Errorf("%w: sdjwtvc: TypeMetadata is required", errconfig.ErrConfig)
	}
	o.Logger = logging.OrDiscard(o.Logger)
	return &Format{metadata: o.TypeMetadata, policy: o.Policy, logger: o.Logger}, nil
}

// ID returns the SD-JWT VC format identifier.
func (*Format) ID() string { return "dc+sd-jwt" }

// TransactionDataHashAlgorithms returns the hash algorithms this Format can bind in a KB-JWT.
func (*Format) TransactionDataHashAlgorithms() []string {
	return []string{"sha-256", "sha-384", "sha-512"}
}

// Parse parses raw without fetching metadata or verifying its signature.
func (f *Format) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	if err := f.validate(); err != nil {
		return credential.ParsedCredential{}, err
	}
	p, err := parse(raw)
	if err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	return p.fields, nil
}

// VerifyProof verifies raw under the first working candidate and validates available Type Metadata.
func (f *Format) VerifyProof(ctx context.Context, raw []byte, keys []credential.ResolvedKeys, at credential.VerificationTime) (credential.ProofVerification, error) {
	if err := f.validate(); err != nil {
		return credential.ProofVerification{}, err
	}
	if err := at.Validate(); err != nil {
		return credential.ProofVerification{}, err
	}
	p, err := parse(raw)
	if err != nil {
		return credential.ProofVerification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	if len(keys) != 1 {
		return credential.ProofVerification{}, fmt.Errorf("%w: sdjwtvc: one issuer key locator required", credential.ErrRefused)
	}
	if len(keys[0].Candidates) == 0 {
		return credential.ProofVerification{}, fmt.Errorf("%w: sdjwtvc: no issuer key candidates", credential.ErrRefused)
	}
	v := credential.ProofVerification{Algorithm: p.message.Header.Algorithm, RawDigest: p.fields.Digest(), At: at.Now}
	var failures []error
	verified := false
	for n, candidate := range keys[0].Candidates {
		pub, err := candidate.CryptoKey()
		if err != nil {
			failures = append(failures, fmt.Errorf("sdjwtvc: issuer candidate: %w", err))
			continue
		}
		if _, err := p.message.Verify(pub); err != nil {
			failures = append(failures, err)
			continue
		}
		v.Candidates = []int{n}
		verified = true
		break
	}
	if !verified {
		return credential.ProofVerification{}, fmt.Errorf("%w: sdjwtvc: no candidate verifies: %w", credential.ErrRefused, errors.Join(failures...))
	}
	metadata, err := f.fetchMetadata(ctx, p.fields.Types[0], p.fields.Claims["vct#integrity"], map[string]bool{})
	if err != nil {
		if errors.Is(err, porterr.ErrUnavailable) && f.policy == MetadataPolicyIfAvailable {
			// Optional metadata is unused in its entirety when any document is unavailable.
			f.logger.WarnContext(ctx, "sdjwtvc: type metadata unavailable", "count", 1, "cause", "unavailable")
			return v, nil
		}
		return credential.ProofVerification{}, err
	}
	if err := p.validateClaims(metadata.claims); err != nil {
		return credential.ProofVerification{}, fmt.Errorf("%w: sdjwtvc: claim metadata: %w", credential.ErrRefused, err)
	}
	v.Meta = map[string][][]string{"vct_values": {metadata.types}}
	v.Display = metadata.display
	for _, claim := range metadata.claims {
		for _, display := range claim.display {
			v.ClaimDisplay = append(v.ClaimDisplay, credential.ClaimDisplay{Path: claim.path, Locale: display.Locale, Label: display.Label, Description: display.Description})
		}
	}
	return v, nil
}

// CreatePresentation presents the disclosure closure and signs a KB-JWT exactly when Holder is set.
func (f *Format) CreatePresentation(ctx context.Context, in presentation.TokenInput, sign format.HolderSigner) (presentation.Presentation, error) {
	if err := f.validate(); err != nil {
		return presentation.Presentation{}, err
	}
	if len(in.TransactionData) > 0 && in.Holder == nil {
		return presentation.Presentation{}, errors.New("sdjwtvc: transaction data requires holder binding")
	}
	p, err := parse(in.Raw)
	if err != nil {
		return presentation.Presentation{}, fmt.Errorf("sdjwtvc: presentation input: %w", err)
	}
	selected := map[string]bool{}
	for _, path := range in.Disclose {
		known := slices.ContainsFunc(p.fields.Disclosure.Mandatory, path.Equal)
		for _, d := range p.disclosures {
			if d.path.Equal(path) {
				known = true
				selected[pathKey(d.path)] = true
				for _, required := range d.requires {
					selected[pathKey(required)] = true
				}
			}
		}
		if !known {
			return presentation.Presentation{}, fmt.Errorf("sdjwtvc: unknown disclosure path %v", path)
		}
	}
	out := presentation.Presentation{CredentialID: credential.ID(p.fields.Digest()), Disclosed: slices.Clone(p.fields.Disclosure.Mandatory)}
	combined := p.compact + "~"
	for _, d := range p.disclosures {
		if selected[pathKey(d.path)] {
			combined += d.encoded + "~"
			out.Disclosed = append(out.Disclosed, d.path)
		}
	}
	if in.Holder != nil {
		if sign == nil {
			return presentation.Presentation{}, errors.New("sdjwtvc: holder presentation requires a signer")
		}
		binding := p.fields.KeyBinding
		if binding == nil || in.Audience == "" || in.Nonce == "" {
			return presentation.Presentation{}, errors.New("sdjwtvc: key binding, audience and nonce required")
		}
		if in.Now.IsZero() {
			return presentation.Presentation{}, errors.New("sdjwtvc: presentation time is required for key binding")
		}
		if len(in.Algorithms) > 0 && !slices.Contains(in.Algorithms, string(in.Holder.Algorithm)) {
			return presentation.Presentation{}, fmt.Errorf("%w: sdjwtvc: holder algorithm %q outside verifier algorithms", presentation.ErrRefused, in.Holder.Algorithm)
		}
		want, err := binding.Public.Thumbprint()
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("sdjwtvc: holder binding requires a public key: %w", err)
		}
		got, err := in.Holder.Public.Thumbprint()
		if err != nil {
			return presentation.Presentation{}, err
		}
		if got != want {
			return presentation.Presentation{}, fmt.Errorf("%w: sdjwtvc: holder differs from cnf key", credential.ErrKeyBinding)
		}
		hash, err := digest([]byte(combined), p.algorithm)
		if err != nil {
			return presentation.Presentation{}, err
		}
		claims := map[string]any{"aud": in.Audience, "nonce": in.Nonce, "iat": in.Now.Unix(), "sd_hash": hash}
		if len(in.TransactionData) > 0 {
			algorithm := in.TransactionDataAlgorithm
			var hashes []string
			for _, entry := range in.TransactionData {
				hash, err := digest([]byte(entry.Encoded), algorithm)
				if err != nil {
					return presentation.Presentation{}, err
				}
				hashes = append(hashes, hash)
			}
			claims["transaction_data_hashes"], claims["transaction_data_hashes_alg"] = hashes, algorithm
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("sdjwtvc: KB-JWT claims: %w", err)
		}
		signingAlgorithm := jose.SignatureAlgorithm(in.Holder.Algorithm)
		kb, err := jws.Sign(signingAlgorithm, map[string]any{"typ": "kb+jwt"}, payload, func(message []byte) ([]byte, error) {
			return sign(ctx, message)
		})
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("sdjwtvc: KB-JWT: %w", err)
		}
		signed, err := jws.Parse(kb, []jose.SignatureAlgorithm{signingAlgorithm})
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("sdjwtvc: signed KB-JWT: %w", err)
		}
		public, err := in.Holder.Public.CryptoKey()
		if err != nil {
			return presentation.Presentation{}, err
		}
		if _, err := signed.Verify(public); err != nil {
			return presentation.Presentation{}, fmt.Errorf("%w: sdjwtvc: holder signature: %w", presentation.ErrRefused, err)
		}
		combined += kb
		out.KeyBound = true
	}
	out.Token, err = json.Marshal(combined)
	if err != nil {
		return presentation.Presentation{}, fmt.Errorf("sdjwtvc: presentation token: %w", err)
	}
	return out, nil
}

func (f *Format) validate() error {
	if f == nil || f.metadata == nil {
		return fmt.Errorf("%w: sdjwtvc: use New to configure the format", errconfig.ErrConfig)
	}
	return nil
}
