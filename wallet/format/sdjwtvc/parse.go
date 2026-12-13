package sdjwtvc

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/jsonnumber"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/numericdate"
	"github.com/trustknots/vcknots/wallet/key"
)

var fixedClaims = []string{"iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status"}

type disclosure struct {
	encoded, name string
	value         any
	array         bool
	used          bool
	path          credential.ClaimPath
	requires      []credential.ClaimPath
}

type token struct {
	message     *jws.Message
	compact     string
	algorithm   string
	fields      credential.ParsedCredential
	disclosures []*disclosure
	byDigest    map[string]*disclosure
	seen        map[string]bool
	selective   map[string]bool
}

type location struct {
	path    credential.ClaimPath
	parents []credential.ClaimPath
}

func parse(raw []byte) (*token, error) {
	parts := strings.Split(string(raw), "~")
	if len(parts) < 2 {
		return nil, errors.New("sdjwtvc: combined serialization requires '~'")
	}
	message, err := jws.Parse(parts[0], jws.Algorithms())
	if err != nil {
		return nil, err
	}
	if message.Header.ExtraHeaders["typ"] != "dc+sd-jwt" {
		return nil, fmt.Errorf("sdjwtvc: unexpected typ %q", message.Header.ExtraHeaders["typ"])
	}
	var payload map[string]any
	// Application claims are open-ended in SD-JWT VC.
	if err := jsonnumber.Unmarshal(message.UnverifiedPayload(), &payload); err != nil {
		return nil, fmt.Errorf("sdjwtvc: payload: %w", err)
	}
	if payload == nil {
		return nil, errors.New("sdjwtvc: payload must be an object")
	}
	p := &token{message: message, compact: parts[0], algorithm: "sha-256", byDigest: map[string]*disclosure{}, seen: map[string]bool{}, selective: map[string]bool{}}
	if alg, exists := payload["_sd_alg"]; exists {
		var ok bool
		if p.algorithm, ok = alg.(string); !ok {
			return nil, errors.New("sdjwtvc: _sd_alg must be a string")
		}
	}
	if _, err := digest(nil, p.algorithm); err != nil {
		return nil, err
	}
	if parts[len(parts)-1] != "" {
		return nil, errors.New("sdjwtvc: stored credential must not include a key binding JWT")
	}
	for _, encoded := range parts[1 : len(parts)-1] {
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("sdjwtvc: disclosure: %w", err)
		}
		var values []any
		if err := jsonnumber.Unmarshal(decoded, &values); err != nil {
			return nil, fmt.Errorf("sdjwtvc: disclosure: %w", err)
		}
		if len(values) != 2 && len(values) != 3 {
			return nil, errors.New("sdjwtvc: disclosure must have two or three elements")
		}
		if _, ok := values[0].(string); !ok {
			return nil, errors.New("sdjwtvc: disclosure salt must be a string")
		}
		d := &disclosure{encoded: encoded, value: values[len(values)-1], array: len(values) == 2}
		if !d.array {
			var ok bool
			d.name, ok = values[1].(string)
			if !ok || slices.Contains([]string{"_sd", "_sd_alg", "..."}, d.name) {
				return nil, errors.New("sdjwtvc: invalid or reserved disclosure name")
			}
		}
		hash, err := digest([]byte(encoded), p.algorithm)
		if err != nil {
			return nil, err
		}
		if p.byDigest[hash] != nil {
			return nil, errors.New("sdjwtvc: repeated disclosure")
		}
		p.byDigest[hash] = d
		p.disclosures = append(p.disclosures, d)
	}
	claims, err := p.expand(payload, location{}, 0)
	if err != nil {
		return nil, err
	}
	p.fields.Claims = credential.Claims(claims.(map[string]any)) //nolint:errcheck // expand preserves the root payload object type.
	for _, d := range p.disclosures {
		if !d.used {
			return nil, errors.New("sdjwtvc: disclosure has no digest in the payload")
		}
		p.fields.Disclosure.Items = append(p.fields.Disclosure.Items, credential.DisclosableClaim{Path: d.path, Requires: d.requires})
	}
	p.fields.Disclosure.Selectable = true
	if err := p.unmarshalFields(); err != nil {
		return nil, err
	}
	p.fields, err = credential.NewParsedCredential(raw, p.fields)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (p *token) consume(raw any, at location, array bool) (*disclosure, error) {
	hash, ok := raw.(string)
	if !ok || hash == "" {
		return nil, errors.New("sdjwtvc: digest must be a nonempty string")
	}
	if p.seen[hash] {
		return nil, errors.New("sdjwtvc: duplicate digest in payload")
	}
	p.seen[hash] = true
	if len(at.path) > 0 && slices.Contains(fixedClaims, fmt.Sprint(at.path[0])) {
		return nil, errors.New("sdjwtvc: registered subclaim must not be selectively disclosed")
	}
	d := p.byDigest[hash]
	if d == nil {
		return nil, nil
	}
	if d.array != array {
		return nil, errors.New("sdjwtvc: disclosure does not match digest location")
	}
	d.used = true
	if !array {
		at.path = append(slices.Clone(at.path), d.name)
	}
	if len(at.path) > 0 && slices.Contains(fixedClaims, fmt.Sprint(at.path[0])) {
		return nil, errors.New("sdjwtvc: registered claim must not be selectively disclosed")
	}
	d.path, d.requires = at.path, slices.Clone(at.parents)
	p.selective[pathKey(at.path)] = true
	return d, nil
}

func (p *token) expand(node any, at location, depth int) (any, error) {
	if depth > 128 {
		return nil, errors.New("sdjwtvc: disclosure nesting exceeds 128")
	}
	switch value := node.(type) {
	case map[string]any:
		out := map[string]any{}
		for _, name := range sortedNames(value) {
			if name == "_sd" || name == "_sd_alg" {
				if name == "_sd_alg" && depth != 0 {
					return nil, errors.New("sdjwtvc: _sd_alg must occur only at the root")
				}
				continue
			}
			if name == "..." {
				return nil, errors.New("sdjwtvc: array placeholder outside an array")
			}
			child := location{append(slices.Clone(at.path), name), at.parents}
			var err error
			out[name], err = p.expand(value[name], child, depth+1)
			if err != nil {
				return nil, err
			}
			if len(at.parents) == 0 {
				p.fields.Disclosure.Mandatory = append(p.fields.Disclosure.Mandatory, child.path)
			}
		}
		if hashes, exists := value["_sd"]; exists {
			list, ok := hashes.([]any)
			if !ok {
				return nil, errors.New("sdjwtvc: _sd must be an array")
			}
			for _, hash := range list {
				d, err := p.consume(hash, at, false)
				if err != nil {
					return nil, err
				}
				if d == nil {
					continue
				}
				if _, exists := out[d.name]; exists {
					return nil, errors.New("sdjwtvc: duplicate claim name")
				}
				child := location{d.path, append(slices.Clone(at.parents), d.path)}
				out[d.name], err = p.expand(d.value, child, depth+1)
				if err != nil {
					return nil, err
				}
			}
		}
		return out, nil
	case []any:
		out := []any{}
		for _, item := range value {
			child := location{append(slices.Clone(at.path), len(out)), at.parents}
			if object, ok := item.(map[string]any); ok {
				if hash, exists := object["..."]; exists {
					if len(object) != 1 {
						return nil, errors.New("sdjwtvc: array placeholder has extra members")
					}
					d, err := p.consume(hash, child, true)
					if err != nil {
						return nil, err
					}
					if d == nil {
						continue
					}
					item = d.value
					child.parents = append(slices.Clone(at.parents), d.path)
				}
			}
			decoded, err := p.expand(item, child, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, decoded)
		}
		return out, nil
	default:
		return node, nil
	}
}

func (p *token) unmarshalFields() error {
	c := p.fields.Claims
	p.fields.Format = "dc+sd-jwt"
	vct, ok := c["vct"].(string)
	if !ok || vct == "" {
		return errors.New("sdjwtvc: vct must be a nonempty string")
	}
	p.fields.Types = []string{vct}
	if raw, exists := c["aka_vcts"]; exists {
		values, ok := raw.([]any)
		if !ok || len(values) == 0 {
			return errors.New("sdjwtvc: aka_vcts must be a nonempty array")
		}
		for _, value := range values {
			typ, ok := value.(string)
			if !ok || typ == "" || typ == vct {
				return errors.New("sdjwtvc: invalid aka_vcts entry")
			}
			if !slices.Contains(p.fields.Types, typ) {
				p.fields.Types = append(p.fields.Types, typ)
			}
		}
	}
	if integrity, exists := c["vct#integrity"]; exists {
		if text, ok := integrity.(string); !ok || text == "" {
			return errors.New("sdjwtvc: vct#integrity must be a nonempty string")
		}
	}
	p.fields.Meta = map[string][][]string{"vct_values": {slices.Clone(p.fields.Types)}}
	if raw, exists := c["iss"]; exists {
		var ok bool
		if p.fields.ClaimedIssuer, ok = raw.(string); !ok || p.fields.ClaimedIssuer == "" {
			return errors.New("sdjwtvc: iss must be a nonempty string")
		}
	}
	validity, err := parseValidity(c)
	if err != nil {
		return err
	}
	p.fields.Validity = validity
	if raw, exists := c["cnf"]; exists {
		var cnf struct {
			JWK jsontext.Value `json:"jwk"`
			KID string         `json:"kid"`
		}
		encoded, err := json.Marshal(raw, json.Deterministic(true))
		if err != nil {
			return err
		}
		// RFC 7800 permits additional confirmation members.
		if err := json.Unmarshal(encoded, &cnf); err != nil {
			return fmt.Errorf("sdjwtvc: cnf: %w", err)
		}
		binding := &credential.KeyBinding{}
		switch {
		case len(cnf.JWK) > 0 && cnf.KID == "":
			binding.Method = credential.KeyBindingMethodJWK
			binding.Public, err = key.ParsePublicKey(cnf.JWK)
			if err != nil {
				return fmt.Errorf("sdjwtvc: cnf JWK: %w", err)
			}
		default:
			return errors.New("sdjwtvc: unsupported cnf")
		}
		p.fields.KeyBinding = binding
	}
	var registered struct {
		Status jsontext.Value `json:"status"`
	}
	// The status index must keep its exact integer value, beyond float64 precision.
	if err := json.Unmarshal(p.message.UnverifiedPayload(), &registered); err != nil {
		return err
	}
	if registered.Status != nil {
		if err := p.unmarshalStatus(registered.Status); err != nil {
			return err
		}
	}
	var header struct {
		KID string   `json:"kid"`
		X5C []string `json:"x5c"`
	}
	encoded, _, _ := strings.Cut(p.compact, ".")
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	// Non-critical JOSE extensions do not affect key location.
	if err := json.Unmarshal(decoded, &header); err != nil {
		return fmt.Errorf("sdjwtvc: key locator: %w", err)
	}
	locator := credential.KeyLocator{KeyID: header.KID}
	for _, value := range header.X5C {
		der, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return fmt.Errorf("sdjwtvc: x5c: %w", err)
		}
		locator.X5C = append(locator.X5C, der)
	}
	p.fields.KeyLocators = []credential.KeyLocator{locator}
	return nil
}

func parseValidity(claims credential.Claims) (credential.Validity, error) {
	before, notBefore, err := validityBound(claims, "nbf")
	if err != nil {
		return credential.Validity{}, err
	}
	after, notAfter, err := validityBound(claims, "exp")
	if err != nil {
		return credential.Validity{}, err
	}
	if before != nil && after != nil && before.Cmp(after) > 0 {
		return credential.Validity{}, fmt.Errorf("%w: sdjwtvc: validity ends before it begins", credential.ErrMalformed)
	}
	return credential.Validity{NotBefore: notBefore, NotAfter: notAfter}, nil
}

func validityBound(claims credential.Claims, name string) (*big.Rat, time.Time, error) {
	raw, exists := claims[name]
	if !exists {
		return nil, time.Time{}, nil
	}
	encoded, ok := raw.(jsonv1.Number)
	if !ok {
		return nil, time.Time{}, fmt.Errorf("sdjwtvc: invalid %s NumericDate", name)
	}
	date, err := numericdate.Parse(jsontext.Value(encoded))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("sdjwtvc: invalid %s NumericDate: %w", name, err)
	}
	const maxSeconds = 1 << 53
	if date.Cmp(big.NewRat(-maxSeconds, 1)) < 0 || date.Cmp(big.NewRat(maxSeconds, 1)) > 0 {
		return nil, time.Time{}, fmt.Errorf("sdjwtvc: %s NumericDate exceeds supported range", name)
	}
	at, _, err := numericdate.Ceiling(date)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("sdjwtvc: invalid %s NumericDate: %w", name, err)
	}
	if at.IsZero() {
		return nil, time.Time{}, fmt.Errorf("sdjwtvc: explicit %s equals the absent validity bound", name)
	}
	return date, at, nil
}

func (p *token) unmarshalStatus(raw []byte) error {
	var status map[string]jsontext.Value
	if err := json.Unmarshal(raw, &status); err != nil {
		return fmt.Errorf("sdjwtvc: status: %w", err)
	}
	if status == nil {
		return errors.New("sdjwtvc: status must be an object")
	}
	refs, exists := status["status_list"]
	if !exists {
		return nil
	}
	list := []jsontext.Value{refs}
	if len(refs) > 0 && refs[0] == '[' {
		if err := json.Unmarshal(refs, &list); err != nil {
			return fmt.Errorf("sdjwtvc: status_list: %w", err)
		}
	}
	for _, value := range list {
		var ref struct {
			URI   string `json:"uri"`
			Index *int   `json:"idx"`
		}
		// Status list extensions do not change the entry's URI or index.
		if err := json.Unmarshal(value, &ref); err != nil {
			return fmt.Errorf("sdjwtvc: status_list reference: %w", err)
		}
		if ref.URI == "" || ref.Index == nil || *ref.Index < 0 {
			return errors.New("sdjwtvc: invalid status_list reference")
		}
		p.fields.StatusReferences = append(p.fields.StatusReferences, credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: ref.URI, Index: *ref.Index})
	}
	return nil
}

func digest(value []byte, algorithm string) (string, error) {
	var sum []byte
	switch algorithm {
	case "sha-256":
		h := sha256.Sum256(value)
		sum = h[:]
	case "sha-384":
		h := sha512.Sum384(value)
		sum = h[:]
	case "sha-512":
		h := sha512.Sum512(value)
		sum = h[:]
	default:
		return "", fmt.Errorf("sdjwtvc: unsupported hash algorithm %q", algorithm)
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

func pathKey(path credential.ClaimPath) string {
	encoded, _ := json.Marshal(path) //nolint:errcheck // Internal path components are strings and integer indices.
	return string(encoded)
}

func sortedNames(object map[string]any) []string {
	names := make([]string, 0, len(object))
	for name := range object {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
