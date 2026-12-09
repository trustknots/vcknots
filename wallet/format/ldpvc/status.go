package ldpvc

import (
	"cmp"
	jsonv1 "encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/trustknots/vcknots/wallet/format/vcdmstatus"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/vcdm"
)

const (
	xsd = "http://www.w3.org/2001/XMLSchema#"
	// ambiguous marks a term whose pinned definitions coerce its values differently.
	ambiguous = "?"
)

// integerTypes are the integer datatypes; the pinned v2 context types statusSize with the https form.
var integerTypes = map[string]bool{xsd + "integer": true, "https://www.w3.org/2001/XMLSchema#integer": true}

// statusEntries returns each credentialStatus entry as the codec's view of its signed node.
//
// The proof signs an RDF graph, and one graph has many compact spellings: an inline context or a full IRI can
// name a pinned term, a number or a value object can write one literal, a property's values are an unordered set,
// and a node's members may sit wherever its id occurs. So the view is built from the node the pinned contexts
// expand, not from the compact object: names are the pinned term for each IRI or the IRI, literals take the one
// JSON form of their datatype, one value is bare and several are a sorted array without repeats. An identified
// node is seen by its id alone, except the entry itself, whose members must all be in its one description.
// The graph does not order credentialStatus either, so the entries are sorted by their views.
func statusEntries(document, root map[string]any) ([]vcdmstatus.Entry, error) {
	signed, expanded := root[credentialStatusIRI]
	value := document["credentialStatus"]
	if value == nil {
		if expanded {
			return nil, errors.New("status is not under its credentialStatus member")
		}
		return nil, nil
	}
	objects, err := vcdmstatus.Objects(value)
	if err != nil {
		return nil, err
	}
	var contexts []any
	for _, context := range arrayOf(document["@context"]) {
		if url, ok := context.(string); ok {
			contexts = append(contexts, url)
		}
	}
	// An inline context can define a status term the wallet does not know, so the entries must mean
	// under the pinned contexts alone what the proof signs.
	reference, err := jsonv1.Marshal(map[string]any{"@context": contexts, "type": document["type"], "credentialStatus": withoutContexts(value)})
	if err != nil {
		return nil, fmt.Errorf("encode pinned interpretation: %w", err)
	}
	pinnedDocument, err := dataintegrity.Expand(reference, dataintegrity.Contexts())
	if err != nil {
		return nil, fmt.Errorf("pinned interpretation: %w", err)
	}
	var nodes []any
	if len(pinnedDocument) == 1 {
		if credential, ok := pinnedDocument[0].(map[string]any); ok {
			if values, ok := credential[credentialStatusIRI].([]any); ok {
				nodes = values
			}
		}
	}
	if !reflect.DeepEqual(nodes, signed) || len(nodes) != len(objects) {
		return nil, errors.New("entries must have the meaning the pinned contexts sign")
	}
	descriptions := map[string]int{}
	countDescriptions(root, false, descriptions)
	type keyed struct {
		key   string
		entry vcdmstatus.Entry
	}
	views := make([]keyed, len(objects))
	for i := range objects {
		node, ok := nodes[i].(map[string]any)
		if !ok {
			return nil, errors.New("entries must be nodes")
		}
		if id, ok := node["@id"].(string); ok {
			if !describes(node) {
				return nil, fmt.Errorf("entry %d: an entry must describe its node, not only reference it", i)
			}
			if descriptions[id] != 1 {
				return nil, fmt.Errorf("entry %d: its node is described elsewhere in the credential", i)
			}
		}
		view, err := project(node)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		types, err := vcdm.Strings(node["@type"])
		if err != nil {
			return nil, fmt.Errorf("entry %d type: %w", i, err)
		}
		key, err := jsonv1.Marshal(view)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		views[i] = keyed{string(key), vcdmstatus.Entry{Types: slices.Compact(slices.Sorted(slices.Values(types))), Value: view}}
	}
	slices.SortStableFunc(views, func(a, b keyed) int { return cmp.Compare(a.key, b.key) })
	entries := make([]vcdmstatus.Entry, len(views))
	for i, view := range views {
		entries[i] = view.entry
	}
	return entries, nil
}

func arrayOf(value any) []any {
	if array, ok := value.([]any); ok {
		return array
	}
	return []any{value}
}

// withoutContexts copies value without embedded contexts.
func withoutContexts(value any) any {
	switch value := value.(type) {
	case map[string]any:
		object := make(map[string]any, len(value))
		for name, child := range value {
			if name != "@context" {
				object[name] = withoutContexts(child)
			}
		}
		return object
	case []any:
		array := make([]any, len(value))
		for i, child := range value {
			array[i] = withoutContexts(child)
		}
		return array
	}
	return value
}

// countDescriptions counts, per id, the expanded objects that state something about that node as subject: an
// object with a nonempty member besides @id and @reverse, or a value of a reverse property. A reference, including an
// object whose only other member is @reverse, puts the node in object position and states nothing about it.
func countDescriptions(value any, reverseValue bool, counts map[string]int) {
	switch value := value.(type) {
	case map[string]any:
		if id, ok := value["@id"].(string); ok && (reverseValue || describes(value)) {
			counts[id]++
		}
		for name, child := range value {
			if reverse, ok := child.(map[string]any); ok && name == "@reverse" {
				for _, values := range reverse {
					countDescriptions(values, true, counts)
				}
				continue
			}
			countDescriptions(child, false, counts)
		}
	case []any:
		for _, child := range value {
			countDescriptions(child, reverseValue, counts)
		}
	}
}

// describes reports whether an expanded node object states something with its node as subject.
// An empty array states nothing.
func describes(node map[string]any) bool {
	for name, value := range node {
		if values, ok := value.([]any); name != "@id" && name != "@reverse" && (!ok || len(values) > 0) {
			return true
		}
	}
	return false
}

// project returns the codec's view of an entry or blank node from its expanded node.
func project(node map[string]any) (map[string]any, error) {
	view := map[string]any{}
	for name, values := range node {
		switch name {
		case "@id":
			id, ok := values.(string)
			if !ok || !absolute(id) {
				return nil, errors.New("id must be an absolute IRI")
			}
			view["id"] = id
		case "@type":
			iris, err := vcdm.Strings(values)
			if err != nil {
				return nil, err
			}
			names := make([]any, len(iris))
			for i, iri := range iris {
				if !absolute(iri) {
					return nil, errors.New("types must be absolute IRIs")
				}
				names[i] = canonicalName(iri)
			}
			if view["type"], err = set(names); err != nil {
				return nil, err
			}
		default:
			if strings.HasPrefix(name, "@") {
				return nil, fmt.Errorf("%s is not supported", name)
			}
			if !absolute(name) {
				return nil, errors.New("properties must be absolute IRIs")
			}
			term := canonicalName(name)
			array, ok := values.([]any)
			if !ok {
				return nil, errors.New("unexpected expansion")
			}
			if len(array) == 0 {
				continue // an empty array states nothing
			}
			projected := make([]any, len(array))
			for i, value := range array {
				var err error
				if projected[i], err = projectValue(value, pinned.coercions[name]); err != nil {
					return nil, fmt.Errorf("%s: %w", term, err)
				}
			}
			var err error
			if view[term], err = set(projected); err != nil {
				return nil, fmt.Errorf("%s: %w", term, err)
			}
		}
	}
	return view, nil
}

var canonicalInteger = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

// projectValue returns the one JSON form of a signed value, refusing one whose kind contradicts its term.
func projectValue(value any, coercion string) (any, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("unexpected expansion")
	}
	literal, isLiteral := object["@value"]
	if !isLiteral {
		if coercion != "" && coercion != "@id" {
			return nil, errors.New("a node where the term types a literal")
		}
		id, identified := object["@id"].(string)
		if !identified {
			return project(object)
		}
		if !absolute(id) {
			return nil, errors.New("references must be absolute IRIs")
		}
		// Members written here could as well sit wherever else the id occurs, so the view keeps only the id.
		if coercion == "@id" {
			return id, nil
		}
		return map[string]any{"id": id}, nil
	}
	datatype, typed := object["@type"].(string)
	if _, present := object["@type"]; present && !typed {
		return nil, errors.New("a literal must have one datatype")
	}
	members := 1
	if datatype != "" {
		members = 2
	}
	if len(object) != members || coercion == "@id" || coercion != "" && datatype != coercion {
		return nil, errors.New("a literal must carry only its term's datatype")
	}
	// A JSON number or boolean and a string under the same datatype can sign the same literal,
	// so integer and boolean literals take their JSON form however they were written.
	switch literal := literal.(type) {
	case bool:
		if datatype == "" || datatype == xsd+"boolean" {
			return literal, nil
		}
	case float64:
		if (datatype == "" || integerTypes[datatype]) && literal == math.Trunc(literal) && math.Abs(literal) < 1e21 {
			if literal == 0 {
				return jsonv1.Number("0"), nil
			}
			return jsonv1.Number(strconv.FormatFloat(literal, 'f', 0, 64)), nil
		}
	case string:
		switch {
		case integerTypes[datatype]:
			if canonicalInteger.MatchString(literal) {
				return jsonv1.Number(literal), nil
			}
		case datatype == xsd+"boolean":
			if literal == "true" || literal == "false" {
				return literal == "true", nil
			}
		case datatype != xsd+"double" && datatype != "@json":
			return literal, nil
		}
	}
	return nil, errors.New("a literal must be a string, a boolean or an integer in canonical form")
}

// set returns one value bare and several as an array sorted by JSON encoding. Equal literals and references
// are one value in the graph, so they appear once; separate blank nodes stay separate.
func set(values []any) (any, error) {
	type item struct {
		key   string
		value any
	}
	items := make([]item, 0, len(values))
	for _, value := range values {
		encoded, err := jsonv1.Marshal(value)
		if err != nil {
			return nil, err
		}
		key := string(encoded)
		if blankNode(value) || !slices.ContainsFunc(items, func(i item) bool { return i.key == key }) {
			items = append(items, item{key, value})
		}
	}
	slices.SortStableFunc(items, func(a, b item) int { return cmp.Compare(a.key, b.key) })
	if len(items) == 1 {
		return items[0].value, nil
	}
	sorted := make([]any, len(items))
	for i, item := range items {
		sorted[i] = item.value
	}
	return sorted, nil
}

// blankNode reports whether a view value is a node without an id.
func blankNode(value any) bool {
	object, ok := value.(map[string]any)
	if !ok {
		return false
	}
	_, identified := object["id"]
	return !identified
}

func absolute(iri string) bool { return !strings.HasPrefix(iri, "_:") && vcdm.IsAbsoluteURI(iri) }

// canonicalName is the pinned term for an IRI, or the IRI when no pinned term names it.
func canonicalName(iri string) string {
	if term, ok := pinned.terms[iri]; ok {
		return term
	}
	return iri
}

// pinnedTerms holds terms by IRI, IRIs by term, coercions by IRI, and namespace prefixes.
type pinnedTerms struct{ iris, terms, coercions, prefixes map[string]string }

// pinned maps each IRI the pinned contexts name to its term and value coercion, and each term to its IRI.
// An IRI with two terms would make the codec's names depend on spelling, so it stops the package from loading.
// An IRI the contexts coerce in two ways has no single literal form, so its values are refused.
var pinned = func() pinnedTerms {
	m := pinnedTerms{map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}}
	var scopes []map[string]any
	contexts := dataintegrity.Contexts()
	for _, url := range slices.Sorted(maps.Keys(contexts)) {
		var document struct {
			Context map[string]any `json:"@context"`
		}
		if err := jsonv1.Unmarshal(contexts[url], &document); err != nil {
			panic(fmt.Errorf("ldpvc: pinned context %s: %w", url, err))
		}
		scopes = appendScopes(scopes, document.Context)
	}
	for _, scope := range scopes {
		for term, definition := range scope {
			if iri, ok := definition.(string); ok && (strings.HasSuffix(iri, "#") || strings.HasSuffix(iri, "/")) {
				m.prefixes[term] = iri
			}
		}
	}
	named := map[string]bool{}
	for _, scope := range scopes {
		for term, definition := range scope {
			var iri, coercion string
			switch definition := definition.(type) {
			case string:
				iri = definition
			case map[string]any:
				if id, ok := definition["@id"].(string); ok {
					iri = id
				}
				if typ, ok := definition["@type"].(string); ok {
					coercion = typ
				}
			}
			if strings.HasPrefix(term, "@") || iri == "" || strings.HasPrefix(iri, "@") || m.prefixes[term] != "" {
				continue
			}
			iri, coercion = compactIRI(iri, m.prefixes), compactIRI(coercion, m.prefixes)
			if known, ok := m.terms[iri]; ok && known != term {
				panic(fmt.Errorf("ldpvc: pinned IRI %s is named %q and %q", iri, known, term))
			}
			if known, ok := m.coercions[iri]; ok && known != coercion {
				coercion = ambiguous
			}
			m.terms[iri], m.coercions[iri] = term, coercion
			if known, ok := m.iris[term]; ok && known != iri {
				named[term] = true
			}
			m.iris[term] = iri
		}
	}
	// A term naming two IRIs in different scopes would merge two properties, so those IRIs keep their own names.
	for iri, term := range m.terms {
		if named[term] {
			delete(m.terms, iri)
			delete(m.iris, term)
		}
	}
	return m
}()

func appendScopes(scopes []map[string]any, context map[string]any) []map[string]any {
	scopes = append(scopes, context)
	for _, definition := range context {
		if definition, ok := definition.(map[string]any); ok {
			if scoped, ok := definition["@context"].(map[string]any); ok {
				scopes = appendScopes(scopes, scoped)
			}
		}
	}
	return scopes
}

// compactIRI expands a prefixed name; other text is returned unchanged.
func compactIRI(name string, prefixes map[string]string) string {
	if prefix, suffix, ok := strings.Cut(name, ":"); ok && !strings.HasPrefix(suffix, "//") {
		if namespace, ok := prefixes[prefix]; ok {
			return namespace + suffix
		}
	}
	return name
}
