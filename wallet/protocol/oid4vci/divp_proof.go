package oid4vci

import (
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	"fmt"

	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/key"
)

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
		document, err := marshalMessage(map[string]any{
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
