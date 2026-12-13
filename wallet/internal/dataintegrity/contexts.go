package dataintegrity

import (
	_ "embed"
	json "encoding/json/v2"
	"fmt"
	"runtime"
	"slices"

	"github.com/piprate/json-gold/ld"
)

var (
	//go:embed testdata/credentials-v1.jsonld
	credentialsV1 string
	//go:embed testdata/credentials-v2.jsonld
	credentialsV2 string
	//go:embed testdata/data-integrity-v2.jsonld
	dataIntegrityV2 string
)

// Contexts returns independent copies of the embedded VC and Data Integrity contexts.
func Contexts() PinnedContexts {
	return PinnedContexts{
		"https://www.w3.org/2018/credentials/v1":      []byte(credentialsV1),
		"https://www.w3.org/ns/credentials/v2":        []byte(credentialsV2),
		"https://w3id.org/security/data-integrity/v2": []byte(dataIntegrityV2),
	}
}

// Expand expands one I-JSON object using only the caller's pinned contexts.
func Expand(document []byte, contexts PinnedContexts) ([]any, error) {
	loader, err := newPinnedLoader(contexts)
	if err != nil {
		return nil, err
	}
	object, _, err := parseObject(document)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDocument, err)
	}
	expanded, err := expandPinned(object, loader)
	if loader.refused != nil {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDocument, err)
	}
	return expanded, nil
}

// ExpandTypes derives only the credential node's types, including same-node @nest members.
func ExpandTypes(document []byte, contexts PinnedContexts) (expanded []any, err error) {
	loader, err := newPinnedLoader(contexts)
	if err != nil {
		return nil, err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			cause, ok := recovered.(*runtime.TypeAssertionError)
			if !ok {
				panic(recovered)
			}
			expanded = nil
			err = fmt.Errorf("%w: type selection: %w", ErrInvalidDocument, cause)
		}
	}()
	object, _, err := parseObject(document)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDocument, err)
	}
	options := ld.NewJsonLdOptions("")
	options.ProcessingMode = ld.JsonLd_1_1
	options.DocumentLoader = loader
	options.SafeMode = true
	active := ld.NewContext(nil, options)
	if context, ok := object["@context"]; ok {
		active, err = active.Parse(context)
		if err != nil {
			return nil, typeSelectionError(loader, err)
		}
	}
	typeContext := active
	preTypeKeys := make(map[string]bool)
	selector := typeSelector{}
	for _, name := range ld.GetOrderedKeys(object) {
		property, err := active.ExpandIri(name, false, true, nil, nil)
		if err != nil {
			return nil, typeSelectionError(loader, err)
		}
		if property != "@type" {
			continue
		}
		preTypeKeys[name] = true
		selector.typeKey = name
		var types []string
		for _, value := range ld.Arrayify(object[name]) {
			text, ok := value.(string)
			if !ok {
				return nil, typeSelectionError(loader, ld.NewJsonLdError(ld.InvalidTypeValue, "@type must contain strings"))
			}
			types = append(types, text)
		}
		slices.Sort(types)
		for _, typ := range types {
			if term := typeContext.GetTermDefinition(typ); term != nil && term.HasContext {
				// Only term interpretation is observed here; final expansion owns propagation to child nodes.
				active, err = active.Parse(term.Context)
				if err != nil {
					return nil, typeSelectionError(loader, err)
				}
			}
		}
	}
	selector.context = active
	projection, err := selector.project(object, preTypeKeys, false)
	if err != nil {
		return nil, typeSelectionError(loader, err)
	}
	if projection == nil {
		return nil, nil
	}
	raw, err := json.Marshal(projection)
	if err != nil {
		return nil, fmt.Errorf("%w: type projection: %w", ErrInvalidDocument, err)
	}
	return Expand(raw, contexts)
}

func typeSelectionError(loader *pinnedLoader, err error) error {
	if loader.refused != nil {
		return loader.refused
	}
	return fmt.Errorf("%w: type selection: %w", ErrInvalidDocument, err)
}

type typeSelector struct {
	context *ld.Context
	typeKey string
}

func (s typeSelector) project(object map[string]any, preTypeKeys map[string]bool, nested bool) (map[string]any, error) {
	projection := make(map[string]any)
	for _, name := range ld.GetOrderedKeys(object) {
		value := object[name]
		if name == "@context" {
			projection[name] = value
			continue
		}
		property, err := s.context.ExpandIri(name, false, true, nil, nil)
		if err != nil {
			return nil, err
		}
		if property == "@value" {
			if nested {
				return nil, ld.NewJsonLdError(ld.InvalidNestValue, "nested value must be a node object")
			}
			return nil, nil
		}
		// These keys also control scope application and expandObject's inputType, even after remapping.
		if preTypeKeys[name] || (nested && name == s.typeKey) {
			projection[name] = value
			continue
		}
		switch property {
		case "@nest":
			projected, err := s.projectNest(value)
			if err != nil {
				return nil, err
			}
			projection[name] = projected
		case "@graph", "@included", "@reverse", "@set", "@list":
			// Other nodes do not supply this credential's types; root @list is skipped by the engine.
		default:
			if ld.IsKeyword(property) {
				projection[name] = value
			}
		}
	}
	return projection, nil
}

func (s typeSelector) projectNest(value any) (any, error) {
	if array, ok := value.([]any); ok {
		projected := make([]any, 0, len(array))
		for _, item := range array {
			node, err := s.projectNest(item)
			if err != nil {
				return nil, err
			}
			projected = append(projected, node)
		}
		return projected, nil
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, ld.NewJsonLdError(ld.InvalidNestValue, "nested value must be a node object")
	}
	// @nest merges into the current node without reapplying context or type scopes.
	return s.project(object, nil, true)
}

func expandPinned(document map[string]any, loader *pinnedLoader) ([]any, error) {
	options := ld.NewJsonLdOptions("")
	options.ProcessingMode = ld.JsonLd_1_1
	options.DocumentLoader = loader
	options.SafeMode = true
	processor := ld.NewJsonLdProcessor()
	expanded, err := func() (expanded []any, err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				cause, ok := recovered.(*runtime.TypeAssertionError)
				if !ok {
					panic(recovered)
				}
				expanded = nil
				err = fmt.Errorf("json-gold expansion: %w", cause)
			}
		}()
		return processor.Expand(document, options)
	}()
	if loader.refused != nil {
		return nil, fmt.Errorf("%w: %w", loader.refused, err)
	}
	return expanded, err
}
