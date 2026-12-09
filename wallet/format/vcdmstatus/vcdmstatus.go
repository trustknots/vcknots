// Package vcdmstatus decodes VC Data Model credentialStatus entries into status references.
//
// One Codec serves jwt_vc_json and ldp_vc. Each format hands it a private copy of one entry:
//
//   - jwt_vc_json passes the entry as signed, so member names, value types and array order are as written.
//     The entry's type member selects the codec.
//   - ldp_vc passes a view built from the entry's signed JSON-LD node under the pinned contexts. The expanded
//     type IRIs select the codec. A member is named by its pinned term, such as statusPurpose, or by its
//     absolute IRI when no pinned term names it; the pinned v2 context has no @vocab, so a third-party entry
//     names its properties and type by absolute IRIs. A literal takes the JSON type of its datatype however it
//     was written: an integer is a json.Number in canonical form, a boolean a bool, anything else a string.
//     An identified node is seen by its id alone: an @id-typed term holds the IRI as a string, any other name
//     holds {"id": IRI}. Only the entry and nodes without an id show their members. A member with one value is
//     bare, and one with several is an array sorted by JSON encoding with equal literals and references once,
//     because the signed graph neither orders nor repeats them. So statusMessage, whose valid form has at least
//     two messages, is always an array.
//
// So a Codec that serves both formats lists its type's compact name and IRI, reads members by the names above,
// accepts a single value bare as well as in an array, and gives no meaning to the order of a set.
//
// ldp_vc refuses an entry whose members are not all in its one description (a second description elsewhere,
// or a reverse property that makes the entry a subject), an entry that only references its node, blank node
// labels, doubles, language strings, lists, JSON literals, reverse properties in an entry, a literal or node
// that contradicts its term's type, and terms defined only by an inline context. Each would let one signed
// graph reach a codec in two forms, or has no form a JWT entry shares; a new mechanism that needs one should
// first show its meaning survives this view. A reference to the entry elsewhere, one with only a reverse
// property included, states nothing about it and is accepted.
//
// ldp_vc signs credentialStatus as a set, so its references follow the JSON encoding of the entries' views,
// not the order the document writes them in. Entries with equal views yield equal references.
package vcdmstatus

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/bslentry"
	"github.com/trustknots/vcknots/wallet/internal/vcdm"
)

// Codec decodes the entries that declare one of its Types.
// Types holds compact names and IRIs alike; ldp_vc matches expanded IRIs and jwt_vc_json matches type members.
// Decode receives a private copy of one entry in the form the package documentation gives; it must not perform I/O.
type Codec struct {
	Types  []string
	Decode func(entry map[string]any) (credential.StatusReference, error)
}

// Bitstring returns the Bitstring Status List entry codec.
func Bitstring() Codec {
	return Codec{
		Types:  []string{"BitstringStatusListEntry", "https://www.w3.org/ns/credentials/status#BitstringStatusListEntry"},
		Decode: bslentry.DecodeEntry,
	}
}

// Registry selects one Codec by an entry's declared types.
// Its zero value holds only the Bitstring codec; a Registry is immutable.
type Registry struct{ table *table }

type table struct {
	codecs []Codec
	byType map[string]int
}

var bitstringOnly = mustTable(Bitstring())

// NewRegistry returns a Registry of codecs whose declared types do not overlap.
func NewRegistry(codecs ...Codec) (Registry, error) {
	t, err := newTable(codecs)
	if err != nil {
		return Registry{}, err
	}
	return Registry{t}, nil
}

func mustTable(codecs ...Codec) *table {
	t, err := newTable(codecs)
	if err != nil {
		panic(err)
	}
	return t
}

func newTable(codecs []Codec) (*table, error) {
	if len(codecs) == 0 {
		return nil, errors.New("vcdmstatus: at least one codec is required")
	}
	t := &table{codecs: make([]Codec, len(codecs)), byType: make(map[string]int)}
	for i, codec := range codecs {
		if codec.Decode == nil || len(codec.Types) == 0 {
			return nil, fmt.Errorf("vcdmstatus: codec %d requires types and a decoder", i)
		}
		for _, typ := range codec.Types {
			if typ == "" {
				return nil, fmt.Errorf("vcdmstatus: codec %d declares an empty type", i)
			}
			if owner, ok := t.byType[typ]; ok && owner != i {
				return nil, fmt.Errorf("vcdmstatus: type %q is declared by codecs %d and %d", typ, owner, i)
			}
			t.byType[typ] = i
		}
		t.codecs[i] = Codec{Types: slices.Clone(codec.Types), Decode: codec.Decode}
	}
	return t, nil
}

func (r Registry) entries() *table {
	if r.table == nil {
		return bitstringOnly
	}
	return r.table
}

// Entry is one credentialStatus object and the types its format authenticates for it.
// A format builds Value only from data its proof covers, in the form the package documentation gives.
type Entry struct {
	Types []string
	Value map[string]any
}

// Objects returns the entries of a credentialStatus value: one object or a nonempty array of objects.
func Objects(value any) ([]map[string]any, error) {
	values := []any{value}
	if array, ok := value.([]any); ok {
		values = array
	}
	if len(values) == 0 {
		return nil, errors.New("vcdmstatus: credentialStatus must not be empty")
	}
	objects := make([]map[string]any, len(values))
	for i, value := range values {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, errors.New("vcdmstatus: credentialStatus must contain objects")
		}
		objects[i] = object
	}
	return objects, nil
}

// Decode decodes a credentialStatus value whose entries declare their types in their type member.
func (r Registry) Decode(value any) ([]credential.StatusReference, error) {
	objects, err := Objects(value)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, len(objects))
	for i, object := range objects {
		types, err := vcdm.Strings(object["type"])
		if err != nil {
			return nil, fmt.Errorf("vcdmstatus: credentialStatus type: %w", err)
		}
		entries[i] = Entry{Types: types, Value: object}
	}
	return r.DecodeEntries(entries)
}

// DecodeEntries decodes entries in order, refusing an entry whose types select no codec or several codecs.
func (r Registry) DecodeEntries(entries []Entry) ([]credential.StatusReference, error) {
	t := r.entries()
	refs := make([]credential.StatusReference, len(entries))
	for i, entry := range entries {
		selected := -1
		for _, typ := range entry.Types {
			n, ok := t.byType[typ]
			if !ok || n == selected {
				continue
			}
			if selected >= 0 {
				return nil, fmt.Errorf("vcdmstatus: credentialStatus %d declares types of two codecs", i)
			}
			selected = n
		}
		if selected < 0 {
			return nil, fmt.Errorf("vcdmstatus: credentialStatus %d declares no supported type %q", i, entry.Types)
		}
		ref, err := t.codecs[selected].Decode(cloneObject(entry.Value))
		if err != nil {
			return nil, fmt.Errorf("vcdmstatus: credentialStatus %d: %w", i, err)
		}
		if err := ref.Validate(); err != nil {
			return nil, fmt.Errorf("vcdmstatus: credentialStatus %d: %w", i, err)
		}
		if err := bslentry.ValidateIfBitstring(ref); err != nil {
			return nil, fmt.Errorf("vcdmstatus: credentialStatus %d: %w", i, err)
		}
		refs[i] = ref.Clone()
	}
	return refs, nil
}

func cloneObject(object map[string]any) map[string]any {
	object = maps.Clone(object)
	for name, value := range object {
		object[name] = cloneValue(value)
	}
	return object
}

func cloneValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		return cloneObject(value)
	case []any:
		array := make([]any, len(value))
		for i, item := range value {
			array[i] = cloneValue(item)
		}
		return array
	}
	return value
}
