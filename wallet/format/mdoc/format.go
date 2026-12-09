// Package mdoc implements the ISO mdoc credential format.
package mdoc

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/veraison/go-cose"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/mdocalg"
	"github.com/trustknots/vcknots/wallet/key"
)

// Format implements ISO mdoc credentials and device-signed presentations.
type Format struct{}

// RequiresHolderBinding reports that an mdoc DeviceResponse requires a device signature.
func (Format) RequiresHolderBinding() bool { return true }

var _ format.Format = Format{}

var documentSigningUsages = []asn1.ObjectIdentifier{
	{1, 0, 18013, 5, 1, 2}, // mdlDS
	{1, 0, 23220, 4, 1, 2}, // mdocDS
}

// ID returns the credential format identifier.
func (Format) ID() string { return "mso_mdoc" }

// Parse reads an IssuerSigned credential carried as unpadded base64url.
func (Format) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	doc, err := parse(raw)
	if err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: %w: %w", credential.ErrRefused, credential.ErrMalformed, err)
	}
	return doc.fields, nil
}

// VerifyProof verifies IssuerAuth using the resolved document-signing key.
func (Format) VerifyProof(_ context.Context, raw []byte, keys []credential.ResolvedKeys, at credential.VerificationTime) (credential.ProofVerification, error) {
	if err := at.Validate(); err != nil {
		return credential.ProofVerification{}, err
	}
	doc, err := parse(raw)
	if err != nil {
		return credential.ProofVerification{}, fmt.Errorf("%w: %w: %w", credential.ErrRefused, credential.ErrMalformed, err)
	}
	if err := doc.fields.Validity.CheckAt(at.Now, at.ClockSkew); err != nil {
		return credential.ProofVerification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	if len(keys) != 1 {
		return credential.ProofVerification{}, fmt.Errorf("%w: mdoc requires one issuer key locator", credential.ErrRefused)
	}
	leaf, err := x509.ParseCertificate(doc.fields.KeyLocators[0].X5C[0])
	if err != nil {
		return credential.ProofVerification{}, fmt.Errorf("%w: mdoc document signer certificate: %w", credential.ErrRefused, err)
	}
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		!slices.ContainsFunc(documentSigningUsages, func(usage asn1.ObjectIdentifier) bool {
			return slices.ContainsFunc(leaf.UnknownExtKeyUsage, usage.Equal)
		}) {
		return credential.ProofVerification{}, fmt.Errorf("%w: mdoc certificate does not permit document signing", credential.ErrRefused)
	}
	signed := doc.mso.Validity.Signed
	if signed.Before(leaf.NotBefore) || signed.After(leaf.NotAfter) {
		return credential.ProofVerification{}, fmt.Errorf("%w: mdoc MSO was signed outside the certificate validity interval", credential.ErrRefused)
	}
	var failures []error
	for n, candidate := range keys[0].Candidates {
		pub, err := candidate.CryptoKey()
		if err != nil {
			failures = append(failures, err)
			continue
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil || !bytes.Equal(der, leaf.RawSubjectPublicKeyInfo) {
			continue
		}
		verifier, err := newVerifier(doc.algorithm, pub)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if err := doc.auth.Verify(nil, verifier); err != nil {
			failures = append(failures, err)
			continue
		}
		return credential.ProofVerification{
			RawDigest: doc.fields.Digest(), Algorithm: mdocalg.Name(int64(doc.algorithm)), Candidates: []int{n}, At: at.Now,
		}, nil
	}
	return credential.ProofVerification{}, errors.Join(
		fmt.Errorf("%w: mdoc no document signing candidate verifies", credential.ErrRefused),
		errors.Join(failures...),
	)
}

func issuerChain(headers cose.Headers) ([][]byte, error) {
	if _, ok := headers.Protected[cose.HeaderLabelX5Chain]; ok {
		return nil, errors.New("mdoc: x5chain must be unprotected")
	}
	value := headers.Unprotected[cose.HeaderLabelX5Chain]
	switch v := value.(type) {
	case []byte:
		if len(v) > 0 {
			return [][]byte{v}, nil
		}
	case []any:
		if len(v) == 0 {
			break
		}
		chain := make([][]byte, len(v))
		for i, entry := range v {
			der, ok := entry.([]byte)
			if !ok || len(der) == 0 {
				return nil, errors.New("mdoc: malformed x5chain")
			}
			chain[i] = der
		}
		return chain, nil
	}
	return nil, errors.New("mdoc: IssuerAuth has no valid x5chain")
}

func deviceKey(dec cbor.DecMode, raw cbor.RawMessage) (*credential.KeyBinding, error) {
	var k cose.Key
	if err := dec.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("mdoc: device key: %w", err)
	}
	if _, private := k.Params[cose.KeyLabelEC2D]; private {
		return nil, errors.New("mdoc: device key contains private material")
	}
	public, err := k.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("mdoc: device key: %w", err)
	}
	jwk, err := json.Marshal(jose.JSONWebKey{Key: public})
	if err != nil {
		return nil, err
	}
	parsed, err := key.ParsePublicKey(jwk)
	if err != nil {
		return nil, err
	}
	return &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: parsed}, nil
}
