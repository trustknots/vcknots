// Package ldpvc implements the ldp_vc format with pinned JSON-LD contexts and EdDSA Data Integrity proofs.
package ldpvc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/bslentry"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/vcdm"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

const vcType = "https://www.w3.org/2018/credentials#VerifiableCredential"

// Options supplies the clock used for verification and holder proofs; nil Now uses time.Now.
type Options struct {
	Now func() time.Time
}

// Format implements the wallet Format port for eddsa-rdfc-2022 credentials; use New before calling its operations.
type Format struct {
	now func() time.Time
}

// New returns a Format, defaulting Now to time.Now.
func New(options Options) (*Format, error) {
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Format{now: options.Now}, nil
}

// ID returns the OpenID credential format identifier.
func (f *Format) ID() string { return "ldp_vc" }

// Parse parses a credential without resolving its keys or verifying its proofs.
func (f *Format) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	if f == nil || f.now == nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: use New to configure the format", errconfig.ErrConfig)
	}
	expanded, err := dataintegrity.Expand(raw, dataintegrity.Contexts())
	if err != nil {
		return credential.ParsedCredential{}, refuseDocument(err)
	}
	if hasIndex(expanded) {
		return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: @index is not signed", credential.ErrRefused)
	}
	if len(expanded) != 1 {
		return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: one credential is required", credential.ErrRefused)
	}
	root, ok := expanded[0].(map[string]any)
	if !ok {
		return credential.ParsedCredential{}, fmt.Errorf("ldpvc: unexpected expanded root %T", expanded[0])
	}
	expandedTypes, err := vcdm.Strings(root["@type"])
	if err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: expanded types: %w", credential.ErrRefused, err)
	}
	if !slices.Contains(expandedTypes, vcType) {
		return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: VerifiableCredential type required", credential.ErrRefused)
	}
	// VC vocabularies add claims, so the document remains an open object.
	var document map[string]any
	if err := jsonv2.Unmarshal(raw, &document); err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: document: %w", credential.ErrRefused, err)
	}
	if !hasSubjects(document["credentialSubject"]) {
		return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: credentialSubject requires one or more objects", credential.ErrRefused)
	}
	compactTypes, err := vcdm.Strings(document["type"])
	if err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: type: %w", credential.ErrRefused, err)
	}
	types := slices.Clone(compactTypes)
	for _, typ := range expandedTypes {
		if !slices.Contains(types, typ) {
			types = append(types, typ)
		}
	}
	locators, err := proofLocators(document["proof"])
	if err != nil {
		return credential.ParsedCredential{}, err
	}
	issuer, err := identifier(document["issuer"])
	if err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: issuer: %w", credential.ErrRefused, err)
	}
	validity, err := validityOf(document)
	if err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: validity: %w", credential.ErrRefused, err)
	}
	var status []credential.StatusReference
	if value := document["credentialStatus"]; value != nil {
		status, err = bslentry.Decode(value)
		if err != nil {
			return credential.ParsedCredential{}, fmt.Errorf("%w: ldpvc: credentialStatus: %w", credential.ErrRefused, err)
		}
	}
	fields := credential.ParsedCredential{
		Format: f.ID(), ClaimedIssuer: issuer, Types: types,
		Meta:   map[string][][]string{"type_values": {expandedTypes}},
		Claims: credential.Claims(document), Validity: validity, Status: status, KeyLocators: locators,
	}
	if subject, ok := document["credentialSubject"].(map[string]any); ok {
		if id, ok := subject["id"].(string); ok && strings.HasPrefix(id, "did:") {
			fields.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodDID, ID: id}
		}
	}
	return credential.NewParsedCredential(raw, fields)
}

// VerifyProof verifies every proof against the resolved keys in locator order.
func (f *Format) VerifyProof(ctx context.Context, raw []byte, keys []credential.IssuerKey) (credential.ProofVerification, error) {
	parsed, err := f.Parse(ctx, raw)
	if err != nil {
		return credential.ProofVerification{}, err
	}
	if len(keys) != len(parsed.KeyLocators) {
		return credential.ProofVerification{}, fmt.Errorf("%w: ldpvc: one resolved key set per proof required", credential.ErrRefused)
	}
	documents, err := proofDocuments(raw)
	if err != nil {
		return credential.ProofVerification{}, err
	}
	now := f.now()
	candidates := make([]int, len(keys))
	for i, locator := range parsed.KeyLocators {
		candidate, err := verifyProof(documents[i], locator, keys[i].Candidates, now)
		if err != nil {
			return credential.ProofVerification{}, fmt.Errorf("ldpvc: proof %d: %w", i, err)
		}
		candidates[i] = candidate
	}
	return credential.ProofVerification{
		Candidates: candidates, Algorithm: dataintegrity.CryptosuiteEdDSARDFC2022,
		RawDigest: parsed.Digest(), At: now,
	}, nil
}

// Present presents the whole credential, signing a VP when a holder key is supplied.
func (f *Format) Present(ctx context.Context, in presentation.PresentInput, store key.Store) (presentation.Presentation, error) {
	parsed, err := f.Parse(ctx, in.Raw)
	if err != nil {
		return presentation.Presentation{}, err
	}
	if len(in.TransactionData) != 0 {
		return presentation.Presentation{}, fmt.Errorf("ldpvc: transaction data has no ldp_vc profile")
	}
	result := presentation.Presentation{Token: bytes.Clone(in.Raw), Disclosed: claimPaths(map[string]any(parsed.Claims), nil)}
	if in.Holder == nil {
		return result, nil
	}
	if in.Holder.Algorithm != key.AlgorithmEdDSA || len(in.Algorithms) != 0 && !slices.Contains(in.Algorithms, dataintegrity.CryptosuiteEdDSARDFC2022) {
		return presentation.Presentation{}, fmt.Errorf("%w: ldpvc: eddsa-rdfc-2022 requires an Ed25519 holder key and an allowed cryptosuite", key.ErrUnsupported)
	}
	holder, fragment, ok := strings.Cut(in.HolderMethod, "#")
	if !ok || fragment == "" || !strings.HasPrefix(holder, "did:") || holder == "did:" || in.Nonce == "" || in.Audience == "" || store == nil {
		return presentation.Presentation{}, fmt.Errorf("ldpvc: holder DID URL, nonce, audience and store are required")
	}
	if parsed.KeyBinding == nil || (parsed.KeyBinding.Method != credential.KeyBindingMethodDID || parsed.KeyBinding.ID != holder && parsed.KeyBinding.ID != in.HolderMethod) {
		return presentation.Presentation{}, fmt.Errorf("%w: ldpvc: holder does not match the credential subject", credential.ErrRefused)
	}
	document, err := json.Marshal(map[string]any{
		"@context": []string{"https://www.w3.org/ns/credentials/v2"},
		"type":     "VerifiablePresentation", "holder": holder,
		"verifiableCredential": []json.RawMessage{in.Raw},
	})
	if err != nil {
		return presentation.Presentation{}, fmt.Errorf("ldpvc: encode presentation: %w", err)
	}
	result.Token, err = dataintegrity.SignEdDSARDFC2022(document, dataintegrity.ProofOptions{
		VerificationMethod: in.HolderMethod, ProofPurpose: dataintegrity.ProofPurposeAuthentication,
		Created: f.now(), Challenge: in.Nonce, Domain: in.Audience,
	}, dataintegrity.Contexts(), func(message []byte) ([]byte, error) {
		return store.Sign(ctx, in.Holder.ID, key.AlgorithmEdDSA, message)
	})
	if err != nil {
		return presentation.Presentation{}, fmt.Errorf("ldpvc: sign presentation: %w", err)
	}
	public, err := in.Holder.Public.CryptoKey()
	if err != nil {
		return presentation.Presentation{}, err
	}
	ed, ok := public.(ed25519.PublicKey)
	if !ok {
		return presentation.Presentation{}, key.ErrUnsupported
	}
	if err := dataintegrity.VerifyEdDSARDFC2022(result.Token, dataintegrity.Contexts(), []ed25519.PublicKey{ed}, dataintegrity.VerifyOptions{
		VerificationMethod: in.HolderMethod, ProofPurpose: dataintegrity.ProofPurposeAuthentication, Challenge: in.Nonce, Domain: in.Audience, Now: f.now(),
	}); err != nil {
		return presentation.Presentation{}, fmt.Errorf("%w: ldpvc: holder signature: %w", credential.ErrRefused, err)
	}
	result.KeyBound = true
	return result, nil
}

// Isolating a proof lets two proofs name the same verificationMethod without an ambiguous selector.
func proofDocuments(raw []byte) ([][]byte, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, fmt.Errorf("ldpvc: decode parsed credential: %w", err)
	}
	proof := bytes.TrimSpace(document["proof"])
	if proof[0] != '[' {
		return [][]byte{raw}, nil
	}
	var proofs []json.RawMessage
	if err := json.Unmarshal(proof, &proofs); err != nil {
		return nil, fmt.Errorf("ldpvc: decode parsed proofs: %w", err)
	}
	var documents [][]byte
	for _, proof := range proofs {
		document["proof"] = proof
		encoded, err := json.Marshal(document)
		if err != nil {
			return nil, fmt.Errorf("ldpvc: isolate proof: %w", err)
		}
		documents = append(documents, encoded)
	}
	return documents, nil
}

func verifyProof(raw []byte, locator credential.KeyLocator, candidates []key.PublicKey, now time.Time) (int, error) {
	if len(candidates) == 0 {
		return 0, fmt.Errorf("%w: ldpvc: no verification candidates", credential.ErrRefused)
	}
	var refused []error
	for n, candidate := range candidates {
		material, err := candidate.CryptoKey()
		if err != nil {
			return 0, fmt.Errorf("ldpvc: resolver returned an invalid key: %w", err)
		}
		public, ok := material.(ed25519.PublicKey)
		if !ok {
			refused = append(refused, fmt.Errorf("ldpvc: proof requires Ed25519"))
			continue
		}
		err = dataintegrity.VerifyEdDSARDFC2022(raw, dataintegrity.Contexts(), []ed25519.PublicKey{public}, dataintegrity.VerifyOptions{
			VerificationMethod: locator.VerificationMethod,
			ProofPurpose:       dataintegrity.ProofPurposeAssertionMethod,
			Now:                now,
		})
		if err == nil {
			return n, nil
		}
		if !errors.Is(refuseDocument(err), credential.ErrRefused) {
			return 0, err
		}
		refused = append(refused, err)
	}
	return 0, fmt.Errorf("%w: ldpvc: no candidate verifies: %w", credential.ErrRefused, errors.Join(refused...))
}

func refuseDocument(err error) error {
	for _, expected := range []error{
		dataintegrity.ErrContextNotPinned, dataintegrity.ErrInvalidDocument,
		dataintegrity.ErrCanonicalization, dataintegrity.ErrCanonicalizationTooComplex,
		dataintegrity.ErrInvalidProof, dataintegrity.ErrBaseDirectionUnsupported,
	} {
		if errors.Is(err, expected) {
			return fmt.Errorf("%w: ldpvc: %w", credential.ErrRefused, err)
		}
	}
	return err
}

func hasIndex(value any) bool {
	switch value := value.(type) {
	case map[string]any:
		if _, ok := value["@index"]; ok {
			return true
		}
		for _, child := range value {
			if hasIndex(child) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(value, hasIndex)
	}
	return false
}

func proofLocators(value any) ([]credential.KeyLocator, error) {
	proofs, ok := value.([]any)
	if !ok {
		proofs = []any{value}
	}
	if len(proofs) == 0 {
		return nil, fmt.Errorf("%w: ldpvc: proof required", credential.ErrRefused)
	}
	var locators []credential.KeyLocator
	for _, value := range proofs {
		proof, ok := value.(map[string]any)
		if !ok || proof["type"] != dataintegrity.ProofType || proof["cryptosuite"] != dataintegrity.CryptosuiteEdDSARDFC2022 {
			return nil, fmt.Errorf("%w: ldpvc: only eddsa-rdfc-2022 DataIntegrityProof supported", credential.ErrRefused)
		}
		method, methodOK := proof["verificationMethod"].(string)
		purpose, purposeOK := proof["proofPurpose"].(string)
		if !methodOK || !purposeOK || strings.TrimSpace(method) == "" || purpose == "" {
			return nil, fmt.Errorf("%w: ldpvc: verificationMethod and proofPurpose required", credential.ErrRefused)
		}
		locators = append(locators, credential.KeyLocator{VerificationMethod: method, ProofPurpose: purpose})
	}
	return locators, nil
}

func identifier(value any) (string, error) {
	if object, ok := value.(map[string]any); ok {
		value = object["id"]
	}
	if text, ok := value.(string); ok && text != "" {
		parsed, err := url.Parse(text)
		if err != nil {
			return "", fmt.Errorf("identifier: %w", err)
		}
		if parsed.IsAbs() {
			return text, nil
		}
	}
	return "", fmt.Errorf("absolute identifier required")
}

func hasSubjects(value any) bool {
	switch value := value.(type) {
	case map[string]any:
		return len(value) != 0
	case []any:
		return len(value) != 0 && !slices.ContainsFunc(value, func(subject any) bool {
			object, ok := subject.(map[string]any)
			return !ok || len(object) == 0
		})
	}
	return false
}

func validityOf(document map[string]any) (credential.Validity, error) {
	var validity credential.Validity
	for _, field := range []struct {
		name string
		to   *time.Time
	}{{"validFrom", &validity.NotBefore}, {"validUntil", &validity.NotAfter}, {"issuanceDate", &validity.NotBefore}, {"expirationDate", &validity.NotAfter}} {
		value, present := document[field.name]
		if !present {
			continue
		}
		text, ok := value.(string)
		if !ok {
			return validity, fmt.Errorf("%s is not a timestamp", field.name)
		}
		parsed, err := time.Parse(time.RFC3339Nano, text)
		if err != nil {
			return validity, fmt.Errorf("%s: %w", field.name, err)
		}
		if !field.to.IsZero() && !field.to.Equal(parsed) {
			return validity, fmt.Errorf("conflicting validity timestamps")
		}
		*field.to = parsed
	}
	return validity, nil
}

func claimPaths(value any, path credential.ClaimPath) []credential.ClaimPath {
	var paths []credential.ClaimPath
	switch value := value.(type) {
	case map[string]any:
		var names []string
		for name := range value {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			paths = append(paths, claimPaths(value[name], append(slices.Clone(path), name))...)
		}
	case []any:
		for i, child := range value {
			paths = append(paths, claimPaths(child, append(slices.Clone(path), i))...)
		}
	default:
		paths = append(paths, path)
	}
	return paths
}
