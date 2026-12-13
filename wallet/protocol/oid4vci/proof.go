package oid4vci

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"

	"github.com/btcsuite/btcd/address/v2/base58"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
)

type keyProof struct {
	name           string
	bindingMethods []string
	algorithm      func(key.Algorithm) string
	sign           func(context.Context, *Flow, configuration, []key.Ref, string) ([]any, error)
}

var keyProofs = []keyProof{
	{"jwt", []string{"jwk", "did:jwk", "did:key"}, func(alg key.Algorithm) string { return string(alg) }, signJWTProof},
	{"di_vp", []string{"did:jwk"}, diVPAlgorithm, signDIVPProof},
	{"attestation", []string{"jwk", "did:jwk"}, nil, signAttestationProof},
}

func selectKeyProof(config configuration, algs []key.Algorithm, hasAttester bool) (*keyProof, key.Algorithm, error) {
	cause := errors.ErrUnsupported
	for _, candidate := range keyProofs {
		metadata, ok := config.ProofTypes[candidate.name]
		if !ok || candidate.name == "di_vp" && metadata.Attestation != nil || !slices.ContainsFunc(candidate.bindingMethods, config.supportsProofBinding) {
			continue
		}
		if (candidate.name == "attestation" || metadata.Attestation != nil) && !hasAttester {
			cause = errors.Join(cause, wallet.ErrConfig)
			continue
		}
		if candidate.name != "jwt" || config.supportsProofBinding("jwk") || config.supportsProofBinding("did:jwk") {
			cause = errors.Join(cause, key.ErrUnsupported)
		}
		for _, alg := range algs {
			if !slices.Contains(key.Algorithms(), alg) || candidate.name == "jwt" && jwtProofBinding(config, alg) == "" {
				continue
			}
			if candidate.algorithm == nil {
				return &candidate, alg, nil
			}
			if name := candidate.algorithm(alg); name != "" && slices.Contains(metadata.Algorithms, name) {
				return &candidate, alg, nil
			}
		}
	}
	return nil, "", fmt.Errorf("%w: no supported key proof and binding method", cause)
}

func jwtProofBinding(config configuration, alg key.Algorithm) string {
	for _, method := range []string{"jwk", "did:jwk", "did:key"} {
		if config.supportsProofBinding(method) && (method != "did:key" || alg == key.AlgorithmES256) {
			return method
		}
	}
	return ""
}

func (c configuration) supportsProofBinding(method string) bool {
	// The proof carries a JWK and the mdoc issuer writes the same key as a COSE_Key.
	return slices.Contains(c.BindingMethods, method) ||
		method == "jwk" && c.Format == "mso_mdoc" && slices.Contains(c.BindingMethods, "cose_key")
}

func didKeyID(ref key.Ref) (string, error) {
	public, err := ref.Public.CryptoKey()
	if err != nil {
		return "", fmt.Errorf("did:key public key: %w", err)
	}
	point, ok := public.(*ecdsa.PublicKey)
	if ref.Algorithm != key.AlgorithmES256 || !ok || point.Curve != elliptic.P256() {
		return "", fmt.Errorf("%w: did:key requires an ES256 P-256 key", errors.ErrUnsupported)
	}
	uncompressed, err := point.Bytes()
	if err != nil {
		return "", fmt.Errorf("did:key P-256 point: %w", err)
	}
	compressed := append([]byte{2 | uncompressed[64]&1}, uncompressed[1:33]...)
	// p256-pub (0x1200) is the canonical varint 0x80, 0x24.
	multibase := "z" + base58.Encode(append([]byte{0x80, 0x24}, compressed...))
	return "did:key:" + multibase + "#" + multibase, nil
}

func (f *Flow) bindKeys(ctx context.Context, config configuration) (*keyProof, int, error) {
	if len(config.BindingMethods) == 0 {
		return nil, 0, nil
	}
	count, capacity, err := f.batchSize()
	if err != nil {
		return nil, 0, err
	}
	refs := f.issuance.BoundKeys()
	var algs []key.Algorithm
	if len(refs) != 0 {
		algs = []key.Algorithm{refs[0].Algorithm}
	} else {
		algs, err = f.client.issuances.HolderKeyAlgorithms(ctx)
		if err != nil {
			return nil, 0, err
		}
	}
	proof, alg, err := selectKeyProof(config, algs, f.client.options.KeyAttester != nil)
	if err != nil {
		return nil, 0, err
	}

	if len(refs) != 0 {
		return proof, capacity, nil
	}
	if err := f.gate.checkBeforeEffect(ctx); err != nil {
		return nil, 0, err
	}
	_, err = f.client.issuances.BindKeys(ctx, f.issuance, key.Spec{Algorithm: alg, Count: count, Protection: attestationProtection(config.ProofTypes[proof.name]), Use: key.UseCredentialBinding})
	return proof, capacity, err
}

func (f *Flow) signProofs(ctx context.Context, config configuration, nonce string, proofType *keyProof) (map[string]any, error) {
	if proofType == nil {
		return nil, nil
	}
	if err := f.gate.checkBeforeEffect(ctx); err != nil {
		return nil, err
	}
	proofs, err := proofType.sign(ctx, f, config, f.issuance.BoundKeys(), nonce)
	if err != nil {
		return nil, err
	}
	return map[string]any{proofType.name: proofs}, nil
}

func signJWTProof(ctx context.Context, f *Flow, config configuration, refs []key.Ref, nonce string) ([]any, error) {
	var proofs []any
	var attestation string
	if metadata := config.ProofTypes["jwt"]; metadata.Attestation != nil {
		var err error
		attestation, err = f.attestKeys(ctx, metadata, refs, nonce, true)
		if err != nil {
			return nil, err
		}
		refs = refs[:1]
	}
	for _, ref := range refs {
		header := map[string]any{"typ": "openid4vci-proof+jwt"}
		if attestation != "" {
			header["key_attestation"] = attestation
		}
		switch jwtProofBinding(config, ref.Algorithm) {
		case "jwk":
			header["jwk"] = jsontext.Value(ref.Public.JWK())
		case "did:jwk":
			header["kid"] = "did:jwk:" + base64.RawURLEncoding.EncodeToString(ref.Public.JWK()) + "#0"
		case "did:key":
			id, err := didKeyID(ref)
			if err != nil {
				return nil, err
			}
			header["kid"] = id
		default:
			return nil, fmt.Errorf("%w: no JWT binding for %s", errors.ErrUnsupported, ref.Algorithm)
		}
		claims := map[string]any{"aud": f.metadata.CredentialIssuer, "iat": f.client.options.Now().Unix()}
		if nonce != "" {
			claims["nonce"] = nonce
		}
		if f.clientID != "" {
			claims["iss"] = f.clientID
		}
		proof, err := signJWT(ref.Algorithm, header, claims, func(message []byte) ([]byte, error) {
			return f.client.issuances.SignHolderProof(ctx, f.issuance, ref.ID, message)
		})
		if err != nil {
			return nil, err
		}
		proofs = append(proofs, proof)
	}
	return proofs, nil
}

func diVPAlgorithm(alg key.Algorithm) string {
	if alg == key.AlgorithmEdDSA {
		return dataintegrity.CryptosuiteEdDSARDFC2022
	}
	return ""
}

func signDIVPProof(ctx context.Context, f *Flow, _ configuration, refs []key.Ref, nonce string) ([]any, error) {
	var proofs []any
	for _, ref := range refs {
		holder := "did:jwk:" + base64.RawURLEncoding.EncodeToString(ref.Public.JWK())
		document, err := wire.Marshal(map[string]any{
			"@context": []string{"https://www.w3.org/ns/credentials/v2"},
			"type":     "VerifiablePresentation", "holder": holder,
		})
		if err != nil {
			return nil, err
		}
		proof, err := dataintegrity.SignEdDSARDFC2022(document, dataintegrity.ProofOptions{
			VerificationMethod: holder + "#0", ProofPurpose: dataintegrity.ProofPurposeAuthentication,
			Created: f.client.options.Now(), Challenge: nonce, Domain: f.metadata.CredentialIssuer,
		}, dataintegrity.Contexts(), func(message []byte) ([]byte, error) {
			return f.client.issuances.SignHolderProof(ctx, f.issuance, ref.ID, message)
		})
		if err != nil {
			return nil, fmt.Errorf("oid4vci: sign di_vp proof: %w", err)
		}
		proofs = append(proofs, jsontext.Value(proof))
	}
	return proofs, nil
}

func attestationProtection(metadata proofMetadata) key.Protection {
	if metadata.Attestation == nil {
		return key.Protection{}
	}
	return key.Protection{Storage: slices.Clone(metadata.Attestation.Storage), UserAuthentication: slices.Clone(metadata.Attestation.UserAuthentication)}
}

func (f *Flow) attestKeys(ctx context.Context, metadata proofMetadata, refs []key.Ref, nonce string, requireExpiry bool) (string, error) {
	public := make([]key.PublicKey, len(refs))
	for i, ref := range refs {
		public[i] = ref.Public
	}
	token, err := f.client.options.KeyAttester.Attest(ctx, KeyAttestationRequest{Keys: public, Nonce: nonce, Audience: f.metadata.CredentialIssuer, Required: attestationProtection(metadata)})
	if err != nil {
		return "", err
	}
	message, claims, err := wire.ParseAttestation(token, "key-attestation+jwt", f.client.options.Now())
	if err != nil {
		return "", err
	}
	if !slices.Contains(metadata.Algorithms, message.Header.Algorithm) || requireExpiry && claims.ExpiresAt == nil {
		return "", fmt.Errorf("%w: attestation algorithm or expiration", ErrMalformed)
	}
	if err := wire.CheckAttestationAudience(claims.Audience, f.metadata.CredentialIssuer); err != nil {
		return "", err
	}
	if claims.Nonce != nonce {
		return "", fmt.Errorf("%w: key attestation nonce mismatch", ErrMalformed)
	}
	if len(claims.Keys) != len(refs) || len(refs) == 0 {
		return "", fmt.Errorf("%w: attested key count mismatch", ErrMalformed)
	}
	expected := make(map[string]bool, len(refs))
	for _, ref := range refs {
		thumbprint, err := ref.Public.Thumbprint()
		if err != nil {
			return "", fmt.Errorf("%w: bound key: %w", ErrMalformed, err)
		}
		expected[thumbprint] = true
	}
	for _, raw := range claims.Keys {
		public, err := key.ParsePublicKey(raw)
		if err != nil {
			return "", fmt.Errorf("%w: attested key: %w", ErrMalformed, err)
		}
		thumbprint, err := public.Thumbprint()
		if err != nil {
			return "", fmt.Errorf("%w: attested key: %w", ErrMalformed, err)
		}
		if !expected[thumbprint] {
			return "", fmt.Errorf("%w: attested key mismatch", ErrMalformed)
		}
		delete(expected, thumbprint)
	}
	required := attestationProtection(metadata)
	if len(expected) != 0 || !matchesProtection(required.Storage, claims.Storage) || !matchesProtection(required.UserAuthentication, claims.UserAuthentication) {
		return "", fmt.Errorf("%w: key attestation protection mismatch", ErrMalformed)
	}
	return token, nil
}

func matchesProtection(required, asserted []string) bool {
	return len(required) == 0 || slices.ContainsFunc(asserted, func(value string) bool { return slices.Contains(required, value) })
}

func signAttestationProof(ctx context.Context, f *Flow, config configuration, refs []key.Ref, nonce string) ([]any, error) {
	token, err := f.attestKeys(ctx, config.ProofTypes["attestation"], refs, nonce, false)
	if err != nil {
		return nil, err
	}
	return []any{token}, nil
}
