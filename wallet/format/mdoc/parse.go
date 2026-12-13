package mdoc

import (
	"bytes"
	"crypto"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"github.com/trustknots/vcknots/wallet/credential"
)

const encodedCBOR = 24

var decoder, decoderError = cbor.DecOptions{
	DupMapKey:            cbor.DupMapKeyEnforcedAPF,
	IndefLength:          cbor.IndefLengthForbidden,
	MaxNestedLevels:      32,
	IntDec:               cbor.IntDecConvertSignedOrBigInt,
	DefaultMapType:       reflect.TypeFor[map[string]any](),
	UnrecognizedTagToAny: cbor.UnrecognizedTagContentToAny,
	TimeTagToAny:         cbor.TimeTagToRFC3339Nano,
}.DecMode()

type issuerSigned struct {
	Auth       cbor.RawMessage              `cbor:"issuerAuth"`
	Namespaces map[string][]cbor.RawMessage `cbor:"nameSpaces,omitempty"`
}

type mobileSecurityObject struct {
	Version string                       `cbor:"version"`
	DocType string                       `cbor:"docType"`
	Digest  string                       `cbor:"digestAlgorithm"`
	Digests map[string]map[uint64][]byte `cbor:"valueDigests"`
	Device  struct {
		Key cbor.RawMessage `cbor:"deviceKey"`
	} `cbor:"deviceKeyInfo"`
	Validity struct {
		Signed isoTimestamp `cbor:"signed"`
		From   isoTimestamp `cbor:"validFrom"`
		Until  isoTimestamp `cbor:"validUntil"`
		Update isoTimestamp `cbor:"expectedUpdate"`
	} `cbor:"validityInfo"`
}

type isoTimestamp struct{ time.Time }

func (t *isoTimestamp) UnmarshalCBOR(raw []byte) error {
	var tag cbor.RawTag
	if err := decoder.Unmarshal(raw, &tag); err != nil || tag.Number != 0 {
		return errors.New("mdoc: expected a tagged date-time")
	}
	var text string
	if err := decoder.Unmarshal(tag.Content, &text); err != nil {
		return err
	}
	value, err := time.Parse(time.RFC3339, text)
	if err != nil || value.UTC().Format(time.RFC3339) != text {
		return errors.New("mdoc: expected a UTC date-time without fractional seconds")
	}
	t.Time = value
	return nil
}

type issuerItem struct {
	DigestID *uint64         `cbor:"digestID"`
	Random   []byte          `cbor:"random"`
	Name     string          `cbor:"elementIdentifier"`
	Value    cbor.RawMessage `cbor:"elementValue"`
}

type disclosure struct {
	namespace string
	path      credential.ClaimPath
	wire      cbor.RawMessage
}

type document struct {
	signed      issuerSigned
	mso         mobileSecurityObject
	auth        cose.UntaggedSign1Message
	algorithm   cose.Algorithm
	fields      credential.ParsedCredential
	disclosures []disclosure
}

func parse(raw []byte) (document, error) {
	if len(raw) == 0 {
		return document{}, errors.New("mdoc: empty credential")
	}
	encoded := make([]byte, base64.RawURLEncoding.DecodedLen(len(raw)))
	n, err := base64.RawURLEncoding.Strict().Decode(encoded, raw)
	if err != nil || base64.RawURLEncoding.EncodeToString(encoded[:n]) != string(raw) {
		return document{}, errors.New("mdoc: credential is not canonical base64url")
	}
	if decoderError != nil {
		return document{}, decoderError
	}
	dec := decoder
	var doc document
	if err := dec.Unmarshal(encoded[:n], &doc.signed); err != nil {
		return document{}, fmt.Errorf("mdoc: IssuerSigned: %w", err)
	}
	doc.algorithm, err = parseAuth(dec, doc.signed.Auth, &doc.auth)
	if err != nil {
		return document{}, err
	}
	if err := decodeTagged(dec, doc.auth.Payload, &doc.mso); err != nil {
		return document{}, fmt.Errorf("mdoc: MSO: %w", err)
	}
	if doc.mso.Version != "1.0" || doc.mso.DocType == "" || len(doc.mso.Digests) == 0 {
		return document{}, errors.New("mdoc: invalid MSO version, document type, or digest table")
	}
	v := doc.mso.Validity
	if v.Signed.IsZero() || v.From.IsZero() || v.Signed.After(v.From.Time) || !v.Until.After(v.From.Time) {
		return document{}, errors.New("mdoc: invalid MSO validity interval")
	}
	chain, err := issuerChain(doc.auth.Headers)
	if err != nil {
		return document{}, err
	}
	holder, err := deviceKey(dec, doc.mso.Device.Key)
	if err != nil {
		return document{}, err
	}
	claims, disclosures, err := doc.readDisclosures(dec)
	if err != nil {
		return document{}, err
	}
	doc.disclosures = disclosures
	selectable := make([]credential.DisclosableClaim, len(disclosures))
	for n, item := range disclosures {
		selectable[n] = credential.DisclosableClaim{Path: item.path}
	}
	doc.fields, err = credential.NewParsedCredential(raw, credential.ParsedCredential{
		Format:     "mso_mdoc",
		Types:      []string{doc.mso.DocType},
		Meta:       map[string][][]string{"doctype_value": {{doc.mso.DocType}}},
		Claims:     claims,
		Disclosure: credential.Disclosure{Selectable: true, Items: selectable},
		// ISO 18013-5 includes the final instant. Wallet stores exclusive upper bounds.
		Validity:    credential.Validity{NotBefore: v.From.Time, NotAfter: v.Until.Add(time.Nanosecond)},
		KeyBinding:  holder,
		KeyLocators: []credential.KeyLocator{{X5C: chain}},
	})
	return doc, err
}

func parseAuth(dec cbor.DecMode, raw cbor.RawMessage, auth *cose.UntaggedSign1Message) (cose.Algorithm, error) {
	if len(raw) == 0 {
		return 0, errors.New("mdoc: missing IssuerAuth")
	}
	if raw[0]>>5 == 6 {
		return 0, errors.New("mdoc: IssuerAuth must be untagged")
	}
	if err := dec.Unmarshal(raw, auth); err != nil {
		return 0, fmt.Errorf("mdoc: IssuerAuth: %w", err)
	}
	if _, ok := auth.Headers.Protected[cose.HeaderLabelCritical]; ok {
		return 0, errors.New("mdoc: unsupported critical IssuerAuth headers")
	}
	if len(auth.Payload) == 0 {
		return 0, errors.New("mdoc: IssuerAuth has no MSO")
	}
	return auth.Headers.Protected.Algorithm()
}

func decodeTagged(dec cbor.DecMode, raw []byte, value any) error {
	var tag cbor.RawTag
	if err := dec.Unmarshal(raw, &tag); err != nil {
		return err
	}
	if tag.Number != encodedCBOR {
		return errors.New("expected CBOR tag 24")
	}
	var inner []byte
	if err := dec.Unmarshal(tag.Content, &inner); err != nil {
		return err
	}
	return dec.Unmarshal(inner, value)
}

func (doc document) readDisclosures(dec cbor.DecMode) (credential.Claims, []disclosure, error) {
	if len(doc.signed.Namespaces) == 0 {
		return nil, nil, errors.New("mdoc: no issuer namespaces")
	}
	hash, err := digestAlgorithm(doc.mso.Digest)
	if err != nil {
		return nil, nil, err
	}
	namespaces := make([]string, 0, len(doc.signed.Namespaces))
	for namespace := range doc.signed.Namespaces {
		namespaces = append(namespaces, namespace)
	}
	slices.Sort(namespaces)
	claims := make(credential.Claims, len(namespaces))
	var items []disclosure
	salts := map[string]bool{}
	for _, namespace := range namespaces {
		rawItems := doc.signed.Namespaces[namespace]
		if namespace == "" || len(rawItems) == 0 {
			return nil, nil, errors.New("mdoc: empty issuer namespace")
		}
		values := map[string]any{}
		seen := map[uint64]bool{}
		for _, raw := range rawItems {
			var item issuerItem
			if err := decodeTagged(dec, raw, &item); err != nil {
				return nil, nil, fmt.Errorf("mdoc: issuer item: %w", err)
			}
			if item.DigestID == nil || item.Name == "" || len(item.Value) == 0 || len(item.Random) < 16 {
				return nil, nil, errors.New("mdoc: incomplete issuer item")
			}
			if _, ok := values[item.Name]; ok || seen[*item.DigestID] || salts[string(item.Random)] {
				return nil, nil, errors.New("mdoc: duplicate issuer item, digest ID, or random value")
			}
			sum := hash.New()
			sum.Write(raw)
			if !bytes.Equal(sum.Sum(nil), doc.mso.Digests[namespace][*item.DigestID]) {
				return nil, nil, errors.New("mdoc: issuer item digest does not match MSO")
			}
			var value any
			if err := dec.Unmarshal(item.Value, &value); err != nil {
				return nil, nil, fmt.Errorf("mdoc: element value: %w", err)
			}
			values[item.Name] = normalizeClaimIntegers(value)
			seen[*item.DigestID] = true
			salts[string(item.Random)] = true
			items = append(items, disclosure{namespace: namespace, path: credential.ClaimPath{namespace, item.Name}, wire: raw})
		}
		claims[namespace] = values
	}
	return claims, items, nil
}

func normalizeClaimIntegers(value any) any {
	switch v := value.(type) {
	case big.Int:
		return json.Number(v.String())
	case map[string]any:
		for name, member := range v {
			v[name] = normalizeClaimIntegers(member)
		}
	case []any:
		for i, item := range v {
			v[i] = normalizeClaimIntegers(item)
		}
	}
	return value
}

func digestAlgorithm(name string) (crypto.Hash, error) {
	switch name {
	case "SHA-256":
		return crypto.SHA256, nil
	case "SHA-384":
		return crypto.SHA384, nil
	case "SHA-512":
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("mdoc: unsupported MSO digest algorithm %q", name)
	}
}
