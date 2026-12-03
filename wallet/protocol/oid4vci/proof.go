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
	"github.com/trustknots/vcknots/wallet/key"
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
		if !ok || candidate.name == "di_vp" && metadata.Attestation != nil || !slices.ContainsFunc(candidate.bindingMethods, func(method string) bool { return slices.Contains(config.BindingMethods, method) }) {
			continue
		}
		if (candidate.name == "attestation" || metadata.Attestation != nil) && !hasAttester {
			cause = errors.Join(cause, wallet.ErrConfig)
			continue
		}
		if candidate.name != "jwt" || slices.Contains(config.BindingMethods, "jwk") || slices.Contains(config.BindingMethods, "did:jwk") {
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
		if slices.Contains(config.BindingMethods, method) && (method != "did:key" || alg == key.AlgorithmES256) {
			return method
		}
	}
	return ""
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
	_, err = f.client.issuances.BindKeys(ctx, f.issuance, key.Spec{Algorithm: alg, Count: count, Protection: attestationProtection(config.ProofTypes[proof.name]), Use: key.UseCredentialBinding})
	return proof, capacity, err
}

func (f *Flow) signProofs(ctx context.Context, config configuration, nonce string, proofType *keyProof) (map[string]any, error) {
	if proofType == nil {
		return nil, nil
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
