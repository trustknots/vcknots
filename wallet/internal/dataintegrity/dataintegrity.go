// Package dataintegrity creates and verifies VC Data Integrity 1.0 proofs of the
// eddsa-rdfc-2022 cryptosuite.
//
// Canonicalization expands JSON-LD only against the contexts the caller pins: a
// context fetched at verification time would let its server change what the
// signature covers, so this package never loads one over the network.
package dataintegrity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/address/v2/base58"
	"github.com/piprate/json-gold/ld"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

const (
	ProofType                   = "DataIntegrityProof"
	CryptosuiteEdDSARDFC2022    = "eddsa-rdfc-2022"
	ProofPurposeAssertionMethod = "assertionMethod"
	ProofPurposeAuthentication  = "authentication"

	maxBlankNodes = 1024
	// RDFC-1.0 runs its exponential Hash N-Degree Quads step only on blank nodes
	// sharing a first-degree hash; each one past six costs about ten times more.
	maxAmbiguousBlankNodes = 6

	// jsonLiteralStandIn carries canonical JSON through ToRDF, which would
	// re-parse an rdf:JSON string; expansion never outputs a keyword datatype.
	jsonLiteralStandIn = "@canonical-json"
)

var (
	ErrContextNotPinned = errors.New("dataintegrity: JSON-LD context is not pinned")
	ErrInvalidDocument  = errors.New("dataintegrity: invalid document")
	// ErrCanonicalization reports a document refusal or a json-gold error during canonicalization.
	ErrCanonicalization           = errors.New("dataintegrity: RDFC-1.0 canonicalization failed")
	ErrCanonicalizationTooComplex = errors.New("dataintegrity: RDFC-1.0 canonicalization exceeds the blank node bounds")
	ErrInvalidProof               = errors.New("dataintegrity: proof is invalid")
	// ErrBaseDirectionUnsupported refuses @direction, which json-gold's ToRDF
	// drops, so the signature would not cover it.
	ErrBaseDirectionUnsupported = errors.New("dataintegrity: @direction is not supported")
)

// PinnedContexts maps a context URL to its JSON document (an object carrying
// "@context"); it is the whole set of remote contexts a document may name.
type PinnedContexts map[string][]byte

// ProofOptions are the proof configuration members a signer sets; Challenge and
// Domain are included only when non-empty.
type ProofOptions struct {
	VerificationMethod string
	ProofPurpose       string
	Created            time.Time
	Challenge          string
	Domain             string
}

// SignFunc returns the 64-byte Ed25519 signature over message.
type SignFunc func(message []byte) ([]byte, error)

// SignEdDSARDFC2022 returns the unsecured JSON document in minimal form with an
// eddsa-rdfc-2022 proof appended as its last member.
// The document must be one I-JSON object, and a number that would sign as another value is refused.
func SignEdDSARDFC2022(document []byte, options ProofOptions, contexts PinnedContexts, sign SignFunc) ([]byte, error) {
	if _, err := newPinnedLoader(contexts); err != nil {
		return nil, err
	}
	unsecured, text, err := parseObject(document)
	if err != nil {
		return nil, err
	}
	if _, secured := unsecured["proof"]; secured {
		return nil, fmt.Errorf("dataintegrity: the document already carries a proof")
	}
	if strings.TrimSpace(options.VerificationMethod) == "" {
		return nil, fmt.Errorf("dataintegrity: verificationMethod is required")
	}
	if options.ProofPurpose == "" {
		return nil, fmt.Errorf("dataintegrity: proofPurpose is required")
	}
	if options.Created.IsZero() {
		return nil, fmt.Errorf("dataintegrity: created is required")
	}
	if sign == nil {
		return nil, fmt.Errorf("dataintegrity: signer is required")
	}

	proof := map[string]any{
		"type":               ProofType,
		"cryptosuite":        CryptosuiteEdDSARDFC2022,
		"created":            options.Created.UTC().Format(time.RFC3339Nano),
		"proofPurpose":       options.ProofPurpose,
		"verificationMethod": options.VerificationMethod,
	}
	if options.Challenge != "" {
		proof["challenge"] = options.Challenge
	}
	if options.Domain != "" {
		proof["domain"] = options.Domain
	}

	hash, err := hashData(unsecured, proof, contexts)
	if err != nil {
		return nil, err
	}
	signature, err := sign(hash)
	if err != nil {
		return nil, fmt.Errorf("dataintegrity: sign: %w", err)
	}
	if len(signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("dataintegrity: an Ed25519 signature is %d bytes, the signer returned %d", ed25519.SignatureSize, len(signature))
	}
	proof["proofValue"] = "z" + base58.Encode(signature)

	encodedProof, err := json.Marshal(proof)
	if err != nil {
		return nil, fmt.Errorf("dataintegrity: encode proof: %w", err)
	}
	// Appending to the caller's text keeps its numbers, which a float64 re-marshal would round.
	secured := append(text[:len(text)-1:len(text)-1], `,"proof":`...)
	secured = append(secured, encodedProof...)
	return append(secured, '}'), nil
}

// VerifyOptions are a verifier's expectations of a proof; ProofPurpose and Now
// are required, and the other fields impose nothing when empty.
type VerifyOptions struct {
	ProofPurpose string
	// VerificationMethod also selects the proof to verify from a proof set.
	VerificationMethod string
	// Challenge and Domain are optional: a credential's proof carries neither.
	Challenge string
	// Domain must equal the proof's domain or one of its values.
	Domain string
	// Now refuses a proof created after it or expired before it, each with
	// ClockSkew of tolerance.
	Now       time.Time
	ClockSkew time.Duration
}

// VerifyEdDSARDFC2022 verifies the eddsa-rdfc-2022 proof of one I-JSON object under any of keys.
// Which keys the verificationMethod may name is the caller's decision; proof
// chains (previousProof) and numbers that would sign as another value are refused.
func VerifyEdDSARDFC2022(document []byte, contexts PinnedContexts, keys []ed25519.PublicKey, options VerifyOptions) error {
	if _, err := newPinnedLoader(contexts); err != nil {
		return err
	}
	if options.ProofPurpose == "" {
		return fmt.Errorf("dataintegrity: proofPurpose is required")
	}
	if options.Now.IsZero() {
		return fmt.Errorf("dataintegrity: verification time is required")
	}
	secured, _, err := parseObject(document)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDocument, err)
	}
	proof, err := findProof(secured["proof"], options.VerificationMethod)
	if err != nil {
		return err
	}
	if err := verifyProofOptions(proof, options); err != nil {
		return err
	}
	proofValue, ok := proof["proofValue"].(string)
	if !ok || !strings.HasPrefix(proofValue, "z") {
		return fmt.Errorf("%w: proofValue must be a base58-btc multibase string", ErrInvalidProof)
	}
	signature := base58.Decode(proofValue[1:])
	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: proofValue does not decode to an Ed25519 signature", ErrInvalidProof)
	}
	if len(keys) == 0 {
		return fmt.Errorf("%w: no verification key", ErrInvalidProof)
	}

	unsecured := maps.Clone(secured)
	delete(unsecured, "proof")
	proofConfig := maps.Clone(proof)
	delete(proofConfig, "proofValue")
	hash, err := hashData(unsecured, proofConfig, contexts)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if len(key) == ed25519.PublicKeySize && ed25519.Verify(key, hash, signature) {
			return nil
		}
	}
	return fmt.Errorf("%w: signature verification failed", ErrInvalidProof)
}

func findProof(member any, verificationMethod string) (map[string]any, error) {
	var proofs []any
	switch typed := member.(type) {
	case map[string]any:
		proofs = []any{typed}
	case []any:
		proofs = typed
	}
	if len(proofs) == 0 {
		return nil, fmt.Errorf("%w: the document must carry a proof object or a non-empty proof set", ErrInvalidProof)
	}
	var selected []map[string]any
	for _, entry := range proofs {
		proof, ok := entry.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: every proof must be an object", ErrInvalidProof)
		}
		if proof["type"] != ProofType || proof["cryptosuite"] != CryptosuiteEdDSARDFC2022 {
			continue
		}
		if verificationMethod != "" && proof["verificationMethod"] != verificationMethod {
			continue
		}
		selected = append(selected, proof)
	}
	switch len(selected) {
	case 0:
		return nil, fmt.Errorf("%w: no %s proof matches", ErrInvalidProof, CryptosuiteEdDSARDFC2022)
	case 1:
		return selected[0], nil
	default:
		return nil, fmt.Errorf("%w: several %s proofs match; name the verificationMethod", ErrInvalidProof, CryptosuiteEdDSARDFC2022)
	}
}

func verifyProofOptions(proof map[string]any, options VerifyOptions) error {
	if _, chained := proof["previousProof"]; chained {
		return fmt.Errorf("%w: proof chains are not supported", ErrInvalidProof)
	}
	if proof["proofPurpose"] != options.ProofPurpose {
		return fmt.Errorf("%w: proofPurpose does not match %q", ErrInvalidProof, options.ProofPurpose)
	}
	if method, ok := proof["verificationMethod"].(string); !ok || method == "" {
		return fmt.Errorf("%w: verificationMethod is required", ErrInvalidProof)
	}
	if options.Challenge != "" && proof["challenge"] != options.Challenge {
		return fmt.Errorf("%w: challenge does not match", ErrInvalidProof)
	}
	if options.Domain != "" && !hasDomain(proof["domain"], options.Domain) {
		return fmt.Errorf("%w: domain does not match", ErrInvalidProof)
	}
	created, err := proofTime(proof, "created")
	if err != nil {
		return err
	}
	expires, err := proofTime(proof, "expires")
	if err != nil {
		return err
	}
	if !created.IsZero() && created.After(options.Now.Add(options.ClockSkew)) {
		return fmt.Errorf("%w: proof was created in the future", ErrInvalidProof)
	}
	if !expires.IsZero() && !expires.After(options.Now.Add(-options.ClockSkew)) {
		return fmt.Errorf("%w: proof has expired", ErrInvalidProof)
	}
	return nil
}

func hasDomain(domain any, want string) bool {
	switch typed := domain.(type) {
	case string:
		return typed == want
	case []any:
		return slices.Contains(typed, any(want))
	default:
		return false
	}
}

// proofTime reads an optional dateTimeStamp member, which must carry a time zone.
func proofTime(proof map[string]any, name string) (time.Time, error) {
	raw, present := proof[name]
	if !present {
		return time.Time{}, nil
	}
	text, ok := raw.(string)
	if !ok {
		return time.Time{}, fmt.Errorf("%w: %s must be a dateTimeStamp", ErrInvalidProof, name)
	}
	instant, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %s must be a dateTimeStamp: %w", ErrInvalidProof, name, err)
	}
	return instant, nil
}

// hashData is the SHA-256 of the canonical proof configuration followed by the
// SHA-256 of the canonical unsecured document.
// The configuration's own @context is replaced by the document's (EdDSA §3.2.5).
func hashData(unsecured map[string]any, proofConfig map[string]any, contexts PinnedContexts) ([]byte, error) {
	documentContext, ok := unsecured["@context"]
	if !ok {
		return nil, fmt.Errorf("%w: @context is required", ErrInvalidDocument)
	}
	configDocument := maps.Clone(proofConfig)
	configDocument["@context"] = documentContext

	canonicalConfig, err := canonicalize(configDocument, contexts)
	if err != nil {
		return nil, err
	}
	canonicalDocument, err := canonicalize(unsecured, contexts)
	if err != nil {
		return nil, err
	}
	configHash := sha256.Sum256([]byte(canonicalConfig))
	documentHash := sha256.Sum256([]byte(canonicalDocument))
	return append(configHash[:], documentHash[:]...), nil
}

// canonicalize returns the RDFC-1.0 canonical N-Quads of a parsed document
// expanded against the pinned contexts only.
// A member json-gold would leave out of the dataset fails instead of going unsigned.
func canonicalize(document map[string]any, contexts PinnedContexts) (string, error) {
	loader, err := newPinnedLoader(contexts)
	if err != nil {
		return "", err
	}
	expanded, err := expandPinned(document, loader)
	if loader.refused != nil {
		return "", err
	}
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCanonicalization, err)
	}
	if err := encodeJSONLiterals(expanded); err != nil {
		return "", err
	}
	options := ld.NewJsonLdOptions("")
	rdfDataset, err := ld.NewJsonLdApi().ToRDF(expanded, options)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCanonicalization, err)
	}
	retypeJSONLiterals(rdfDataset)
	if err := checkNothingDropped(expanded, rdfDataset); err != nil {
		return "", err
	}
	if err := checkBlankNodeBounds(rdfDataset); err != nil {
		return "", err
	}
	options.Algorithm = ld.AlgorithmURDNA2015
	options.Format = "application/n-quads"
	normalized, err := ld.NewJsonLdApi().Normalize(rdfDataset, options)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCanonicalization, err)
	}
	nquads, ok := normalized.(string)
	if !ok {
		return "", fmt.Errorf("dataintegrity: unexpected canonicalization output %T", normalized)
	}
	return nquads, nil
}

// encodeJSONLiterals refuses @direction and rewrites every @json value to its
// RFC 8785 canonical text under jsonLiteralStandIn.
func encodeJSONLiterals(node any) error {
	switch typed := node.(type) {
	case []any:
		for _, item := range typed {
			if err := encodeJSONLiterals(item); err != nil {
				return err
			}
		}
	case map[string]any:
		if _, isValue := typed["@value"]; isValue {
			return encodeJSONLiteral(typed)
		}
		for _, member := range typed {
			if err := encodeJSONLiterals(member); err != nil {
				return err
			}
		}
	}
	return nil
}

func encodeJSONLiteral(value map[string]any) error {
	if _, directed := value["@direction"]; directed {
		return ErrBaseDirectionUnsupported
	}
	datatype, typed := value["@type"]
	if _, isString := datatype.(string); typed && !isString {
		// json-gold accepts an array and signs its first element as the datatype.
		return fmt.Errorf("%w: a value object @type must be one IRI", ErrCanonicalization)
	}
	// ToRDF re-canonicalises an rdf:JSON string, so "[1, 2]" would sign as "[1,2]".
	if datatype == ld.RDFJSONLiteral {
		return fmt.Errorf("%w: an rdf:JSON @type; use @json", ErrCanonicalization)
	}
	if datatype == "@json" {
		raw, err := json.Marshal(value["@value"])
		if err != nil {
			return fmt.Errorf("%w: JSON literal: %w", ErrInvalidDocument, err)
		}
		canonical := jsontext.Value(raw)
		if err := canonical.Canonicalize(); err != nil {
			return fmt.Errorf("%w: JSON literal: %w", ErrInvalidDocument, err)
		}
		value["@value"] = string(canonical)
		value["@type"] = jsonLiteralStandIn
		return nil
	}
	if number, ok := value["@value"].(float64); ok {
		lexical, numberType, err := lexicalForm(number, datatype)
		if err != nil {
			return err
		}
		// A string @value with a @type reaches the N-Quads as written, unlike json-gold's own number form.
		value["@value"], value["@type"] = lexical, numberType
	}
	return nil
}

// lexicalForm returns a native number's N-Quads lexical form and datatype by
// JSON-LD 1.1 toRdf, refusing a double whose 16-digit form names another double.
func lexicalForm(number float64, datatype any) (string, string, error) {
	typed, hasType := datatype.(string)
	if typed != ld.XSDDouble && hasIntegerForm(strconv.FormatFloat(number, 'e', -1, 64)) {
		if !hasType || typed == "" {
			typed = ld.XSDInteger
		}
		if number == 0 {
			return "0", typed, nil
		}
		return strconv.FormatFloat(number, 'f', 0, 64), typed, nil
	}
	if !hasType || typed == "" {
		typed = ld.XSDDouble
	}
	lexical := ld.GetCanonicalDouble(number)
	parsed, err := strconv.ParseFloat(lexical, 64)
	if err != nil {
		return "", "", fmt.Errorf("%w: parse canonical number: %w", ErrCanonicalization, err)
	}
	if parsed != number {
		return "", "", fmt.Errorf("%w: %v would sign as %s", ErrCanonicalization, number, lexical)
	}
	return lexical, typed, nil
}

// hasIntegerForm reports whether a JSON number is integral and below 1e21, the
// form JSON-LD 1.1 toRdf types xsd:integer and RFC 8785 writes in plain digits.
// A float64's shortest form is integral and below 1e21 exactly when it is.
func hasIntegerForm(number string) bool {
	_, digits, exponent, ok := decimal(number)
	return ok && exponent >= 0 && len(digits)+exponent <= 21
}

func retypeJSONLiterals(dataset *ld.RDFDataset) {
	for _, quads := range dataset.Graphs {
		for _, quad := range quads {
			if literal, ok := quad.Object.(ld.Literal); ok && literal.Datatype == jsonLiteralStandIn {
				quad.Object = ld.NewLiteral(literal.Value, ld.RDFJSONLiteral, "")
			}
		}
	}
}

// checkNothingDropped refuses a dataset missing a statement of its node map.
// ToRDF silently skips relative or invalid IRIs, blank-node predicates and bad
// language tags.
func checkNothingDropped(expanded []any, dataset *ld.RDFDataset) error {
	nodeMap := map[string]any{"@default": map[string]any{}}
	if _, err := ld.NewJsonLdApi().GenerateNodeMap(expanded, nodeMap, "@default", ld.NewIdentifierIssuer("_:b"), "", "", nil); err != nil {
		return fmt.Errorf("%w: %w", ErrCanonicalization, err)
	}
	expected := 0
	for _, rawGraph := range nodeMap {
		graph, ok := rawGraph.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: node map graph is not an object", ErrCanonicalization)
		}
		for _, rawNode := range graph {
			node, ok := rawNode.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: node map entry is not an object", ErrCanonicalization)
			}
			for property, rawValues := range node {
				if property != "@type" && ld.IsKeyword(property) {
					continue
				}
				values, ok := rawValues.([]any)
				if !ok {
					return fmt.Errorf("%w: node map property is not an array", ErrCanonicalization)
				}
				for _, value := range values {
					expected += statementsFor(value)
				}
			}
		}
	}
	actual := 0
	for _, quads := range dataset.Graphs {
		for _, quad := range quads {
			if quad.Subject == nil || quad.Predicate == nil || quad.Object == nil {
				return fmt.Errorf("%w: a statement has no object", ErrCanonicalization)
			}
			actual++
		}
	}
	if actual != expected {
		return fmt.Errorf("%w: %d of %d statements would be dropped", ErrCanonicalization, expected-actual, expected)
	}
	return nil
}

// statementsFor counts the quads a node map value becomes: one, plus rdf:first
// and rdf:rest for every item of a list.
func statementsFor(value any) int {
	object, ok := value.(map[string]any)
	if !ok {
		return 1
	}
	items, isList := object["@list"].([]any)
	if !isList {
		return 1
	}
	count := 1
	for _, item := range items {
		count += 1 + statementsFor(item)
	}
	return count
}

// checkBlankNodeBounds refuses a dataset whose canonicalization could take
// exponential time, counting blank nodes whose first-degree quads collide.
func checkBlankNodeBounds(dataset *ld.RDFDataset) error {
	quadsOf := map[string][]string{}
	for graphName, quads := range dataset.Graphs {
		for _, quad := range quads {
			graph := quad.Graph
			if graph == nil && strings.HasPrefix(graphName, "_:") {
				graph = ld.NewBlankNode(graphName)
			}
			nodes := []ld.Node{quad.Subject, quad.Predicate, quad.Object, graph}
			for _, node := range nodes {
				if node == nil || !ld.IsBlankNode(node) {
					continue
				}
				label := node.GetValue()
				if _, known := quadsOf[label]; !known && len(quadsOf) >= maxBlankNodes {
					return fmt.Errorf("%w: more than %d blank nodes", ErrCanonicalizationTooComplex, maxBlankNodes)
				}
				quadsOf[label] = append(quadsOf[label], firstDegreeQuad(nodes, label))
			}
		}
	}
	groups := map[string]int{}
	for _, quads := range quadsOf {
		slices.Sort(quads)
		groups[strings.Join(quads, "\n")]++
	}
	ambiguous := 0
	for _, size := range groups {
		if size > 1 {
			ambiguous += size
		}
	}
	if ambiguous > maxAmbiguousBlankNodes {
		return fmt.Errorf("%w: %d blank nodes share a first-degree hash, the limit is %d", ErrCanonicalizationTooComplex, ambiguous, maxAmbiguousBlankNodes)
	}
	return nil
}

// firstDegreeQuad encodes one quad with label as "_:a" and every other blank
// node as "_:z" (RDFC-1.0 §4.6); the encoding only needs to be injective.
func firstDegreeQuad(nodes []ld.Node, label string) string {
	parts := make([]string, len(nodes))
	for index, node := range nodes {
		switch {
		case node == nil:
			parts[index] = "-"
		case ld.IsBlankNode(node) && node.GetValue() == label:
			parts[index] = "_:a"
		case ld.IsBlankNode(node):
			parts[index] = "_:z"
		default:
			if literal, ok := node.(ld.Literal); ok {
				parts[index] = fmt.Sprintf("L%q^%q@%q", literal.Value, literal.Datatype, literal.Language)
			} else {
				parts[index] = fmt.Sprintf("I%q", node.GetValue())
			}
		}
	}
	return strings.Join(parts, " ")
}

// pinnedLoader records the first URL it refused, so the caller sees
// ErrContextNotPinned rather than json-gold's generic loading error.
type pinnedLoader struct {
	contexts map[string]any
	refused  error
}

func newPinnedLoader(contexts PinnedContexts) (*pinnedLoader, error) {
	loader := &pinnedLoader{contexts: make(map[string]any, len(contexts))}
	for url, document := range contexts {
		object, _, err := parseObject(document)
		if err != nil {
			return nil, fmt.Errorf("%w: pinned context %s: %w", errconfig.ErrConfig, url, err)
		}
		if _, ok := object["@context"]; !ok {
			return nil, fmt.Errorf("%w: pinned context %s must carry @context", errconfig.ErrConfig, url)
		}
		loader.contexts[url] = object
	}
	return loader, nil
}

func (l *pinnedLoader) LoadDocument(url string) (*ld.RemoteDocument, error) {
	document, ok := l.contexts[url]
	if !ok {
		if l.refused == nil {
			l.refused = fmt.Errorf("%w: %s", ErrContextNotPinned, url)
		}
		return nil, l.refused
	}
	return &ld.RemoteDocument{DocumentURL: url, Document: document}, nil
}

// parseObject parses an I-JSON (RFC 7493) object, returning it with every number
// as a float64 and its text in minimal form.
func parseObject(document []byte) (map[string]any, jsontext.Value, error) {
	text := jsontext.Value(bytes.Clone(document))
	if err := text.Format(); err != nil {
		return nil, nil, fmt.Errorf("dataintegrity: document: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, nil, fmt.Errorf("dataintegrity: document: %w", err)
	}
	object, ok := decoded.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("dataintegrity: a JSON object is required")
	}
	if err := convertNumbersToFloat64(object); err != nil {
		return nil, nil, fmt.Errorf("dataintegrity: document: %w", err)
	}
	return object, text, nil
}

func convertNumbersToFloat64(value any) error {
	var err error
	switch typed := value.(type) {
	case []any:
		for index, item := range typed {
			if number, ok := item.(json.Number); ok {
				typed[index], err = float64Of(number)
			} else {
				err = convertNumbersToFloat64(item)
			}
			if err != nil {
				return err
			}
		}
	case map[string]any:
		for name, member := range typed {
			if number, ok := member.(json.Number); ok {
				typed[name], err = float64Of(number)
			} else {
				err = convertNumbersToFloat64(member)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// float64Of returns the float64 nearest to number. It refuses a literal whose
// magnitude strconv misreads, and one whose text or float64 has an integer form
// other than the exact value: 999999999999999999999 would sign as 1.0E21.
func float64Of(number json.Number) (float64, error) {
	text := string(number)
	value, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return 0, err
	}
	shortest := strconv.FormatFloat(value, 'e', -1, 64)
	_, digits, exponent, ok := decimal(text)
	_, valueDigits, valueExponent, _ := decimal(shortest)
	// ParseFloat stops reading exponent digits at 10000, so 0.{10000 zeros}5e100003 reads as 0.5.
	orderGap := len(digits) + exponent - len(valueDigits) - valueExponent
	misread := !ok || (digits == "") != (value == 0) || orderGap < -1 || orderGap > 1
	integerForm := hasIntegerForm(text) || hasIntegerForm(shortest)
	inexactInteger := integerForm && !equalDecimals(text, strconv.FormatFloat(value, 'f', 0, 64))
	if misread || inexactInteger {
		return 0, fmt.Errorf("number %.40s would sign as %v", text, value)
	}
	return value, nil
}

func equalDecimals(a, b string) bool {
	negativeA, digitsA, exponentA, okA := decimal(a)
	negativeB, digitsB, exponentB, okB := decimal(b)
	return okA && okB && negativeA == negativeB && digitsA == digitsB && exponentA == exponentB
}

// decimal splits a JSON number into ±digits×10^exponent without leading or
// trailing zeros; zero has no sign and no digits.
func decimal(number string) (negative bool, digits string, exponent int, ok bool) {
	mantissa, exponentText, hasExponent := strings.Cut(strings.ToLower(number), "e")
	whole, fraction, _ := strings.Cut(strings.TrimPrefix(mantissa, "-"), ".")
	significant := strings.TrimLeft(whole+fraction, "0")
	if significant == "" {
		return false, "", 0, true
	}
	digits = strings.TrimRight(significant, "0")
	exponent = len(significant) - len(digits) - len(fraction)
	if hasExponent {
		shift, err := strconv.Atoi(exponentText)
		if err != nil {
			return false, "", 0, false
		}
		exponent += shift
	}
	return strings.HasPrefix(number, "-"), digits, exponent, true
}
