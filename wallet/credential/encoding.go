package credential

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"math"
	"reflect"
	"strings"

	"github.com/trustknots/vcknots/wallet/key"
)

// Validate validates a Record's storage encoding and normalization without changing the Record.
// Causes use %v instead of %w so invalid inputs remain plain argument faults.
func (r Record) Validate() error {
	if r.Schema != RecordSchema {
		return fmt.Errorf("credential: record schema %d, want %d", r.Schema, RecordSchema)
	}
	if r.HolderPublic != nil {
		if r.BoundKey == "" {
			return fmt.Errorf("credential: HolderPublic without BoundKey")
		}
		if _, err := NormalizeHolderPublic(r.HolderPublic); err != nil {
			return fmt.Errorf("credential: invalid holder public: %v", err) //nolint:errorlint // Record validation reports argument faults without exposing cause classifications.
		}
	}
	normalized, err := normalizeRecord(r)
	if err != nil {
		return fmt.Errorf("credential: invalid record: %v", err) //nolint:errorlint // Record validation reports argument faults without exposing cause classifications.
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("credential: invalid record: %v", err) //nolint:errorlint // Record validation reports argument faults without exposing cause classifications.
	}
	var decoded Record
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return fmt.Errorf("credential: invalid record: %v", err) //nolint:errorlint // Record validation reports argument faults without exposing cause classifications.
	}
	decoded, err = normalizeRecord(decoded)
	if err != nil {
		return fmt.Errorf("credential: invalid record: %v", err) //nolint:errorlint // Record validation reports argument faults without exposing cause classifications.
	}
	if !reflect.DeepEqual(normalized, decoded) {
		return fmt.Errorf("credential: record changes during storage encoding")
	}
	return nil
}

func normalizeRecord(r Record) (Record, error) {
	var err error
	r.HolderPublic, err = NormalizeHolderPublic(r.HolderPublic)
	if err != nil {
		return Record{}, err
	}
	r.Verification, r.Issuance, err = normalizeRecorded(r.Verification, r.Issuance)
	if err != nil {
		return Record{}, err
	}
	// Compare instants without the monotonic clock or location metadata JSON does not retain.
	r.Verification.At = r.Verification.At.UTC()
	r.LastPresented = r.LastPresented.UTC()
	r.Status = cloneStatusChecks(r.Status)
	for i := range r.Status {
		r.Status[i].CheckedAt = r.Status[i].CheckedAt.UTC()
		r.Status[i].ValidUntil = r.Status[i].ValidUntil.UTC()
		r.Status[i].RecheckAfter = r.Status[i].RecheckAfter.UTC()
	}
	return r, nil
}

// Enums stored in a Record encode as these names, so a Record decodes the same after constants are reordered.
var (
	meaningNames = newEnumNames(map[Meaning]string{
		MeaningUnknown: "unknown", MeaningValid: "valid", MeaningRevoked: "revoked", MeaningSuspended: "suspended",
		MeaningRefresh: "refresh", MeaningMessage: "message", MeaningApplicationSpecific: "application-specific", MeaningListRefused: "list-refused",
	})
	issuerKindNames       = newEnumNames(map[IssuerKind]string{IssuerKindURL: "url", IssuerKindDID: "did", IssuerKindX509Subject: "x509-subject"})
	bindingNames          = newEnumNames(map[Binding]string{BindingNone: "none", BindingSAN: "san", BindingMapping: "mapping"})
	keyBindingMethodNames = newEnumNames(map[KeyBindingMethod]string{KeyBindingMethodJWK: "jwk", KeyBindingMethodDID: "did"})
	subjectNames          = newEnumNames(map[KeySubject]string{KeySubjectCredentialIssuer: "credential_issuer", KeySubjectStatusIssuer: "status_issuer", KeySubjectHolder: "holder"})
	purposeNames          = newEnumNames(map[TrustPurpose]string{TrustPurposeIssuerKeys: "issuer_keys", TrustPurposeStatusLists: "status_lists", TrustPurposeVerifiers: "verifiers"})
)

func (m Meaning) MarshalText() ([]byte, error)          { return marshalName(meaningNames, m) }
func (m *Meaning) UnmarshalText(b []byte) error         { return unmarshalName(meaningNames, m, b) }
func (k IssuerKind) MarshalText() ([]byte, error)       { return marshalName(issuerKindNames, k) }
func (k *IssuerKind) UnmarshalText(b []byte) error      { return unmarshalName(issuerKindNames, k, b) }
func (b Binding) MarshalText() ([]byte, error)          { return marshalName(bindingNames, b) }
func (b *Binding) UnmarshalText(t []byte) error         { return unmarshalName(bindingNames, b, t) }
func (m KeyBindingMethod) MarshalText() ([]byte, error) { return marshalName(keyBindingMethodNames, m) }

func (m *KeyBindingMethod) UnmarshalText(b []byte) error {
	return unmarshalName(keyBindingMethodNames, m, b)
}

// MarshalText encodes s as its wire name.
func (s KeySubject) MarshalText() ([]byte, error) { return marshalName(subjectNames, s) }

// UnmarshalText decodes a defined key subject name.
func (s *KeySubject) UnmarshalText(b []byte) error { return unmarshalName(subjectNames, s, b) }

// MarshalText encodes p as its wire name.
func (p TrustPurpose) MarshalText() ([]byte, error) { return marshalName(purposeNames, p) }

// UnmarshalText decodes a defined trust purpose name.
func (p *TrustPurpose) UnmarshalText(b []byte) error { return unmarshalName(purposeNames, p, b) }

type enumNames[T comparable] struct {
	byValue map[T]string
	byName  map[string]T
}

func newEnumNames[T comparable](names map[T]string) enumNames[T] {
	values := make(map[string]T, len(names))
	for value, name := range names {
		values[name] = value
	}
	return enumNames[T]{byValue: names, byName: values}
}

func marshalName[T comparable](names enumNames[T], v T) ([]byte, error) {
	name, ok := names.byValue[v]
	if !ok {
		return nil, fmt.Errorf("credential: unknown %T %v", v, v)
	}
	return []byte(name), nil
}

func unmarshalName[T comparable](names enumNames[T], v *T, b []byte) error {
	value, ok := names.byName[string(b)]
	if !ok {
		return fmt.Errorf("%w: unknown %T %q", ErrMalformed, *v, b)
	}
	*v = value
	return nil
}

func isKnown[T comparable](names enumNames[T], v T) bool {
	_, ok := names.byValue[v]
	return ok
}

// normalize rewrites p's numbers as int in place, refusing elements DCQL does not allow;
// a Format or a JSON decoder hands over float64 or json.Number.
func (p ClaimPath) normalize() error {
	for i, e := range p {
		switch n := e.(type) {
		case string, nil:
		case int:
			if n < 0 {
				return fmt.Errorf("%w: path element %d: negative index", ErrMalformed, i)
			}
		case float64:
			if n < 0 || n != math.Trunc(n) || n >= -float64(math.MinInt) {
				return fmt.Errorf("%w: path element %d: %v is not an index", ErrMalformed, i, n)
			}
			p[i] = int(n)
		case json.Number:
			v, err := n.Int64()
			if err != nil {
				return fmt.Errorf("%w: path element %d: %v is not an index: %w", ErrMalformed, i, n, err)
			}
			if v < 0 || v > math.MaxInt {
				return fmt.Errorf("%w: path element %d: %v is not an index", ErrMalformed, i, n)
			}
			p[i] = int(v)
		default:
			return fmt.Errorf("%w: path element %d: type %T", ErrMalformed, i, e)
		}
	}
	return nil
}

// isNormal reports whether every element of p is a string, nil or a non-negative int.
func (p ClaimPath) isNormal() bool {
	for _, e := range p {
		switch n := e.(type) {
		case string, nil:
		case int:
			if n < 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func normalizeClaimDisplay(ds []ClaimDisplay) error {
	for _, d := range ds {
		if err := d.Path.normalize(); err != nil {
			return err
		}
	}
	return nil
}

// MarshalJSON writes the stable historical key representation.
func (r Record) MarshalJSON() ([]byte, error) {
	type plain Record
	public, err := NormalizeHolderPublic(r.HolderPublic)
	if err != nil {
		return nil, err
	}
	r.HolderPublic = public
	return json.Marshal(plain(r))
}

// UnmarshalJSON distinguishes a required null from an absent historical identity.
func (r *Record) UnmarshalJSON(raw []byte) error {
	if !jsontext.Value(raw).IsValid() {
		return fmt.Errorf("%w: invalid record JSON", ErrSchema)
	}
	type plain Record
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for name := range fields {
		if name != "HolderPublic" && strings.EqualFold(name, "HolderPublic") {
			return fmt.Errorf("%w: ambiguous HolderPublic member", ErrSchema)
		}
	}
	if _, ok := fields["HolderPublic"]; !ok {
		return fmt.Errorf("%w: missing HolderPublic", ErrSchema)
	}
	if holder := fields["HolderPublic"]; !bytes.Equal(bytes.TrimSpace(holder), []byte("null")) {
		var wrapper map[string]json.RawMessage
		if err := json.Unmarshal(holder, &wrapper); err != nil || len(wrapper) != 1 || wrapper["JWK"] == nil {
			return fmt.Errorf("%w: invalid HolderPublic wrapper", ErrSchema)
		}
	}
	var decoded plain
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	public, err := NormalizeHolderPublic(decoded.HolderPublic)
	if err != nil {
		return err
	}
	decoded.HolderPublic = public
	*r = Record(decoded)
	return nil
}

// NormalizeHolderPublic returns an independent normalized signing public key, or nil for nil.
// It preserves all JWK metadata and number lexemes and refuses duplicates and invalid keys.
func NormalizeHolderPublic(public *key.PublicKey) (*key.PublicKey, error) {
	if public == nil {
		return nil, nil
	}
	raw := public.JWK()
	if !jsontext.Value(raw).IsValid() {
		return nil, fmt.Errorf("credential: invalid holder JWK JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var members map[string]any
	if err := decoder.Decode(&members); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(members)
	if err != nil {
		return nil, err
	}
	copied, err := key.ParsePublicKey(canonical)
	if err != nil {
		return nil, err
	}
	want, err := public.Thumbprint()
	if err != nil {
		return nil, err
	}
	got, err := copied.Thumbprint()
	if err != nil || got != want {
		return nil, fmt.Errorf("credential: holder normalization changed thumbprint: %v", err) //nolint:errorlint // This reports a normalization failure without exposing a cause classification.
	}
	crypto, err := copied.CryptoKey()
	if err != nil {
		return nil, err
	}
	if _, err := key.AlgorithmOf(crypto); err != nil {
		return nil, err
	}
	return &copied, nil
}

func validateHolderBinding(rec Record, binding *KeyBinding) error {
	invalid := func() error { return fmt.Errorf("%w: record holder binding differs", ErrMalformed) }
	if binding == nil {
		if rec.BoundKey != "" || rec.HolderPublic != nil {
			return invalid()
		}
		return nil
	}
	if rec.BoundKey == "" {
		return invalid()
	}
	switch binding.Method {
	case KeyBindingMethodDID:
		if rec.HolderPublic == nil {
			return invalid()
		}
	case KeyBindingMethodJWK:
		if rec.HolderPublic != nil {
			return invalid()
		}
	default:
		return invalid()
	}
	return nil
}
