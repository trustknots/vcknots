// Package jwtvc implements the jwt_vc_json credential format.
package jwtvc

import (
	"context"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/bslentry"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/vcdm"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// Format handles jwt_vc_json credentials and can wrap them in holder-signed VP JWTs.
type Format struct{}

// ID returns the OpenID format identifier.
func (Format) ID() string { return "jwt_vc_json" }

// Parse parses raw without verifying its signature or resolving keys.
func (f Format) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	r, _, err := f.parse(raw)
	return r, err
}

func (f Format) parse(raw []byte) (credential.ParsedCredential, *jws.Message, error) {
	message, err := jws.Parse(string(raw), jws.Algorithms())
	if err != nil {
		return credential.ParsedCredential{}, nil, fmt.Errorf("%w: %w: %w", credential.ErrRefused, credential.ErrMalformed, err)
	}
	r, err := f.fields(raw, message)
	if err != nil {
		return credential.ParsedCredential{}, nil, fmt.Errorf("%w: %w: %w", credential.ErrRefused, credential.ErrMalformed, err)
	}
	r, err = credential.NewParsedCredential(raw, r)
	return r, message, err
}

func (f Format) fields(raw []byte, message *jws.Message) (credential.ParsedCredential, error) {
	var payload map[string]jsontext.Value
	if err := json.Unmarshal(message.UnverifiedPayload(), &payload); err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("jwtvc: payload: %w", err)
	}
	var vc map[string]any
	if err := json.Unmarshal(payload["vc"], &vc, json.WithUnmarshalers(json.UnmarshalFromFunc(func(dec *jsontext.Decoder, value *any) error {
		if dec.PeekKind() != '0' {
			return errors.ErrUnsupported
		}
		raw, err := dec.ReadValue()
		if err != nil {
			return err
		}
		*value = jsonv1.Number(raw)
		return nil
	}))); err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("jwtvc: vc: %w", err)
	}
	if vc == nil {
		return credential.ParsedCredential{}, errors.New("jwtvc: vc must be an object")
	}
	types, err := vcdm.Strings(vc["type"])
	if err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("jwtvc: type: %w", err)
	}
	issuer := vc["issuer"]
	if object, ok := issuer.(map[string]any); ok {
		issuer = object["id"]
	}
	issuerID, ok := issuer.(string)
	if !ok || !vcdm.IsAbsoluteURI(issuerID) {
		return credential.ParsedCredential{}, errors.New("jwtvc: issuer must name an absolute URI")
	}
	subjects := []any{vc["credentialSubject"]}
	if array, ok := vc["credentialSubject"].([]any); ok {
		subjects = array
	}
	if len(subjects) == 0 {
		return credential.ParsedCredential{}, errors.New("jwtvc: credentialSubject must not be empty")
	}
	objects := make([]map[string]any, len(subjects))
	for i, subject := range subjects {
		object, ok := subject.(map[string]any)
		if !ok || len(object) == 0 {
			return credential.ParsedCredential{}, errors.New("jwtvc: credentialSubject must contain objects")
		}
		objects[i] = object
	}
	r := credential.ParsedCredential{Format: f.ID(), ClaimedIssuer: issuerID, Types: types, Claims: credential.Claims(vc)}
	var subjectID string
	sub, hasSub := payload["sub"]
	if hasSub {
		if sub.Kind() != '"' {
			return credential.ParsedCredential{}, errors.New("jwtvc: sub must be a string")
		}
		if err := json.Unmarshal(sub, &subjectID); err != nil {
			return credential.ParsedCredential{}, fmt.Errorf("jwtvc: sub: %w", err)
		}
	}
	for _, subject := range objects {
		if value, exists := subject["id"]; exists {
			id, ok := value.(string)
			if !ok {
				return credential.ParsedCredential{}, errors.New("jwtvc: credentialSubject.id must be a string")
			}
			if hasSub && id != subjectID {
				return credential.ParsedCredential{}, errors.New("jwtvc: sub and credentialSubject.id differ")
			}
			if len(subjects) == 1 {
				subjectID = id
			}
		}
	}
	// This profile binds a single DID subject; resolution and authentication belong to admission.
	if len(subjects) == 1 && strings.HasPrefix(subjectID, "did:") {
		r.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodDID, ID: subjectID}
	}
	if r.Validity.NotBefore, err = validityTime(vc, "validFrom"); err != nil {
		return credential.ParsedCredential{}, err
	}
	if r.Validity.NotAfter, err = validityTime(vc, "validUntil"); err != nil {
		return credential.ParsedCredential{}, err
	}
	if raw, exists := payload["nbf"]; exists {
		at, err := numericTime(raw)
		if err != nil {
			return credential.ParsedCredential{}, fmt.Errorf("jwtvc: nbf: %w", err)
		}
		if r.Validity.NotBefore.IsZero() || at.After(r.Validity.NotBefore) {
			r.Validity.NotBefore = at
		}
	}
	if raw, exists := payload["exp"]; exists {
		at, err := numericTime(raw)
		if err != nil {
			return credential.ParsedCredential{}, fmt.Errorf("jwtvc: exp: %w", err)
		}
		if r.Validity.NotAfter.IsZero() || at.Before(r.Validity.NotAfter) {
			r.Validity.NotAfter = at
		}
	}
	if status, exists := vc["credentialStatus"]; exists {
		r.Status, err = bslentry.Decode(status)
		if err != nil {
			return credential.ParsedCredential{}, err
		}
	}
	if status, exists := payload["status"]; exists {
		refs, err := tokenReferences(status)
		if err != nil {
			return credential.ParsedCredential{}, err
		}
		r.Status = append(r.Status, refs...)
	}
	r.KeyLocators = []credential.KeyLocator{{X5C: message.X5C(), KeyID: message.Header.KeyID}}
	expanded, err := dataintegrity.ExpandTypes(payload["vc"], dataintegrity.Contexts())
	// JWT VC JSON-LD processing is optional; an expansion failure keeps compact types without type_values.
	if err == nil {
		var iris []string
		for _, node := range expanded {
			object, ok := node.(map[string]any)
			if !ok {
				continue
			}
			values, ok := object["@type"].([]any)
			if !ok {
				continue
			}
			for _, value := range values {
				if iri, ok := value.(string); ok && !slices.Contains(iris, iri) {
					iris = append(iris, iri)
				}
			}
		}
		if len(iris) > 0 {
			slices.Sort(iris)
			r.Meta = map[string][][]string{"type_values": {iris}}
			for _, iri := range iris {
				if !slices.Contains(r.Types, iri) {
					r.Types = append(r.Types, iri)
				}
			}
		}
	}
	return r, nil
}

func validityTime(vc map[string]any, name string) (time.Time, error) {
	value, exists := vc[name]
	if !exists {
		return time.Time{}, nil
	}
	text, ok := value.(string)
	if !ok {
		return time.Time{}, fmt.Errorf("jwtvc: %s must be a date-time string", name)
	}
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return time.Time{}, fmt.Errorf("jwtvc: %s: %w", name, err)
	}
	if at.IsZero() {
		return time.Time{}, fmt.Errorf("jwtvc: %s must not equal the absent bound", name)
	}
	return at, nil
}

func numericTime(raw []byte) (time.Time, error) {
	if jsontext.Value(raw).Kind() != '0' {
		return time.Time{}, errors.New("jwtvc: expected a NumericDate number")
	}
	seconds, ok := new(big.Rat).SetString(string(raw))
	if !ok {
		return time.Time{}, errors.New("jwtvc: expected a representable NumericDate")
	}
	nanos := seconds.Mul(seconds, big.NewRat(int64(time.Second), 1))
	if !nanos.IsInt() {
		return time.Time{}, errors.New("jwtvc: NumericDate precision is finer than a nanosecond")
	}
	whole, fraction := new(big.Int), new(big.Int)
	whole.QuoRem(nanos.Num(), big.NewInt(int64(time.Second)), fraction)
	// time.Unix adds an epoch offset internally; extreme seconds can overflow into the past.
	if !whole.IsInt64() || whole.Int64() >= 1<<62 || whole.Int64() <= -(1<<62) {
		return time.Time{}, errors.New("jwtvc: expected a representable NumericDate")
	}
	at := time.Unix(whole.Int64(), fraction.Int64()).UTC()
	if at.IsZero() {
		return time.Time{}, errors.New("jwtvc: NumericDate must not equal the absent bound")
	}
	return at, nil
}

func tokenReferences(raw []byte) ([]credential.StatusReference, error) {
	if jsontext.Value(raw).Kind() != '{' {
		return nil, errors.New("jwtvc: status must be an object")
	}
	var status struct {
		List jsontext.Value `json:"status_list"`
	}
	// Status mechanisms and token status references may carry future extension members.
	if err := json.Unmarshal(raw, &status); err != nil {
		return nil, fmt.Errorf("jwtvc: status: %w", err)
	}
	if status.List == nil {
		return nil, nil
	}
	var list struct {
		Index *int   `json:"idx"`
		URI   string `json:"uri"`
	}
	// Token status references may carry future extension members.
	if err := json.Unmarshal(status.List, &list); err != nil {
		return nil, fmt.Errorf("jwtvc: status_list: %w", err)
	}
	if list.Index == nil || *list.Index < 0 || !vcdm.IsAbsoluteURI(list.URI) {
		return nil, errors.New("jwtvc: status_list must contain a nonnegative idx and absolute uri")
	}
	return []credential.StatusReference{{Mechanism: credential.StatusMechanismTokenStatusList, URI: list.URI, Index: *list.Index}}, nil
}

// VerifyProof verifies the credential signature with the resolved candidates in order.
func (f Format) VerifyProof(_ context.Context, raw []byte, keys []credential.IssuerKey) (credential.ProofVerification, error) {
	r, message, err := f.parse(raw)
	if err != nil {
		return credential.ProofVerification{}, err
	}
	if len(keys) != 1 {
		return credential.ProofVerification{}, fmt.Errorf("%w: jwtvc: expected one resolved key locator", credential.ErrRefused)
	}
	failures := []error{jws.ErrSignature}
	for n, candidate := range keys[0].Candidates {
		public, err := candidate.CryptoKey()
		if err != nil {
			return credential.ProofVerification{}, fmt.Errorf("jwtvc: resolved candidate: %w", err)
		}
		if _, err := message.Verify(public); err != nil {
			failures = append(failures, err)
			continue
		}
		return credential.ProofVerification{Candidates: []int{n}, Algorithm: message.Header.Algorithm, RawDigest: r.Digest()}, nil
	}
	return credential.ProofVerification{}, fmt.Errorf("%w: jwtvc: proof: %w", credential.ErrRefused, errors.Join(failures...))
}

// Present presents the whole credential, signing a VP JWT when a holder key is supplied.
func (f Format) Present(ctx context.Context, in presentation.PresentInput, store key.Store) (presentation.Presentation, error) {
	r, err := f.Parse(ctx, in.Raw)
	if err != nil {
		return presentation.Presentation{}, err
	}
	token := string(in.Raw)
	if in.Holder != nil {
		if in.Audience == "" || in.Nonce == "" || !vcdm.IsAbsoluteURI(in.HolderMethod) {
			return presentation.Presentation{}, fmt.Errorf("%w: jwtvc: audience, nonce and holder method are required", presentation.ErrMalformed)
		}
		if len(in.Algorithms) > 0 && !slices.Contains(in.Algorithms, string(in.Holder.Algorithm)) {
			return presentation.Presentation{}, fmt.Errorf("%w: %w", presentation.ErrRefused, credential.ErrAlgorithm)
		}
		if store == nil {
			return presentation.Presentation{}, errors.New("jwtvc: holder store is required")
		}
		holder, fragment, ok := strings.Cut(in.HolderMethod, "#")
		if !ok || fragment == "" || r.KeyBinding == nil || r.KeyBinding.Method != credential.KeyBindingMethodDID || (r.KeyBinding.ID != holder && r.KeyBinding.ID != in.HolderMethod) {
			return presentation.Presentation{}, fmt.Errorf("%w: jwtvc: holder does not match the credential subject", credential.ErrRefused)
		}
		payload, err := json.Marshal(map[string]any{
			"iss": holder, "aud": in.Audience, "nonce": in.Nonce,
			"vp": map[string]any{
				"@context": []string{"https://www.w3.org/2018/credentials/v1"},
				"type":     []string{"VerifiablePresentation"}, "holder": holder, "verifiableCredential": []string{string(in.Raw)},
			},
		}, json.Deterministic(true))
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("jwtvc: VP payload: %w", err)
		}
		token, err = jws.Sign(jose.SignatureAlgorithm(in.Holder.Algorithm), map[string]any{"typ": "JWT", "kid": in.HolderMethod}, payload,
			func(message []byte) ([]byte, error) {
				return store.Sign(ctx, in.Holder.ID, in.Holder.Algorithm, message)
			})
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("jwtvc: VP signature: %w", err)
		}
		public, err := in.Holder.Public.CryptoKey()
		if err != nil {
			return presentation.Presentation{}, err
		}
		signed, err := jws.Parse(token, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(in.Holder.Algorithm)})
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("jwtvc: signed VP: %w", err)
		}
		if _, err := signed.Verify(public); err != nil {
			return presentation.Presentation{}, fmt.Errorf("%w: jwtvc: holder signature: %w", credential.ErrRefused, err)
		}
	}
	encoded, err := json.Marshal(token)
	if err != nil {
		return presentation.Presentation{}, fmt.Errorf("jwtvc: VP token: %w", err)
	}
	return presentation.Presentation{Token: encoded, KeyBound: in.Holder != nil, Disclosed: claimPaths(map[string]any(r.Claims), nil)}, nil
}

func claimPaths(value any, path credential.ClaimPath) []credential.ClaimPath {
	var paths []credential.ClaimPath
	switch value := value.(type) {
	case map[string]any:
		for _, name := range slices.Sorted(maps.Keys(value)) {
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
