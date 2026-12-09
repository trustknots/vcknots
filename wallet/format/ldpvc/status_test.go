package ldpvc_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/format/vcdmstatus"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

const (
	statusNS = "https://www.w3.org/ns/credentials/status#"
	customNS = "https://status.example/ns#"
	xsd      = "http://www.w3.org/2001/XMLSchema#"
)

// echoRegistry decodes the custom entry type into a reference that carries the codec's whole input as received,
// so any difference in what the codec reads shows up in the parsed status.
func echoRegistry(t *testing.T) vcdmstatus.Registry {
	t.Helper()
	registry, err := vcdmstatus.NewRegistry(vcdmstatus.Bitstring(), vcdmstatus.Codec{
		Types: []string{customNS + "ExampleStatusEntry"},
		Decode: func(entry map[string]any) (credential.StatusReference, error) {
			input, err := json.Marshal(entry)
			if err != nil {
				return credential.StatusReference{}, err
			}
			return credential.StatusReference{Mechanism: "example-list", URI: "https://status.example/list", Purpose: string(input)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func bitstringEntry(index string) map[string]any {
	return map[string]any{"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": index, "statusListCredential": "https://issuer.example/status/42"}
}

func messages() []any {
	return []any{
		map[string]any{"status": "0x0", "message": "valid"},
		map[string]any{"status": "0x1", "message": "revoked"},
		map[string]any{"status": "0x2", "message": "pending"},
		map[string]any{"status": "0x3", "message": "unknown"},
	}
}

func customEntry() map[string]any {
	return map[string]any{
		"type": customNS + "ExampleStatusEntry", customNS + "list": "https://status.example/list",
		customNS + "lists": []any{"https://status.example/a", "https://status.example/b"}, customNS + "index": json.Number("7"),
		customNS + "flag": true, customNS + "detail": map[string]any{customNS + "note": "n"},
		customNS + "ref": map[string]any{"id": "https://status.example/ref"},
	}
}

// statusCredential signs a credential whose credentialStatus is entries.
func statusCredential(t *testing.T, entries ...any) []byte {
	t.Helper()
	doc := document()
	doc["credentialStatus"] = entries
	if len(entries) == 1 {
		doc["credentialStatus"] = entries[0]
	}
	return signed(t, doc, assertionOptions())
}

// rewrite changes the compact JSON of a signed credential and requires the proof to still verify,
// so the rewrite preserves the signed graph.
func rewrite(t *testing.T, raw []byte, change func(doc map[string]any)) []byte {
	t.Helper()
	doc := numberDocument(t, raw)
	change(doc)
	changed := encoded(t, doc)
	public, ok := fixture.Key(t, jose.EdDSA).Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("EdDSA fixture did not supply an ed25519.PublicKey")
	}
	if err := dataintegrity.VerifyEdDSARDFC2022(changed, dataintegrity.Contexts(), []ed25519.PublicKey{public}, dataintegrity.VerifyOptions{ProofPurpose: "assertionMethod", Now: fixture.Now}); err != nil {
		t.Fatalf("rewrite must keep the signed graph: %v\n%s", err, changed)
	}
	return changed
}

func numberDocument(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func statusOf(doc map[string]any, i int) map[string]any {
	if array, ok := doc["credentialStatus"].([]any); ok {
		if object, ok := array[i].(map[string]any); ok {
			return object
		}
		return nil
	}
	if object, ok := doc["credentialStatus"].(map[string]any); ok {
		return object
	}
	return nil
}

// sameOrRefused requires Parse and VerifyProof to agree and, for a rewrite that keeps the signed graph,
// to refuse it or yield exactly the original references. An accepted rewrite must not be refused.
func sameOrRefused(t *testing.T, f ldpvc.Format, original, changed []byte, accepted bool) {
	t.Helper()
	want, err := f.Parse(t.Context(), original)
	if err != nil {
		t.Fatalf("original Parse: %v", err)
	}
	got, parseErr := f.Parse(t.Context(), changed)
	_, verifyErr := f.VerifyProof(t.Context(), changed, []credential.ResolvedKeys{issuerKey(t)}, credential.VerificationTime{Now: fixture.Now})
	if (parseErr == nil) != (verifyErr == nil) {
		t.Fatalf("Parse = %v but VerifyProof = %v", parseErr, verifyErr)
	}
	if parseErr != nil {
		if accepted || !errors.Is(parseErr, credential.ErrRefused) {
			t.Fatalf("Parse = %v; want ErrRefused", parseErr)
		}
		return
	}
	if !reflect.DeepEqual(got.StatusReferences, want.StatusReferences) {
		t.Fatalf("same signed graph yields different status:\n got  %+v\n want %+v\n%s", got.StatusReferences, want.StatusReferences, changed)
	}
}

// TestLDPStatusRewritesOfOneSignedGraph rewrites the compact JSON of validly signed credentials in ways that keep
// the signature valid. A codec must not see the difference: each is refused or decodes to the original references.
func TestLDPStatusRewritesOfOneSignedGraph(t *testing.T) {
	sized := bitstringEntry("5")
	sized["statusSize"] = json.Number("2")
	sized["statusMessage"] = messages()
	sized["statusReference"] = []any{"https://issuer.example/a", "https://issuer.example/b"}
	seeAlso := func(id string) func(map[string]any) {
		return func(d map[string]any) {
			documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])[customNS+"seeAlso"] = map[string]any{"id": id}
		}
	}
	for _, row := range []struct {
		name    string
		entries []any
		change  func(map[string]any)
	}{
		{"full IRIs for pinned terms", []any{sized}, func(d map[string]any) {
			entry := statusOf(d, 0)
			var spelled []any
			for _, m := range documentField[[]any](t, "statusMessage", entry["statusMessage"]) {
				m := documentField[map[string]any](t, "message", m)
				spelled = append(spelled, map[string]any{statusNS + "status": m["status"], statusNS + "message": m["message"]})
			}
			delete(entry, "statusMessage")
			entry[statusNS+"statusMessage"] = spelled
			entry[statusNS+"statusPurpose"] = entry["statusPurpose"]
			delete(entry, "statusPurpose")
		}},
		{"value object for a coerced number", []any{sized}, func(d map[string]any) {
			statusOf(d, 0)["statusSize"] = map[string]any{"@value": "2", "@type": "https://www.w3.org/2001/XMLSchema#integer"}
		}},
		{"string for a coerced number", []any{sized}, func(d map[string]any) { statusOf(d, 0)["statusSize"] = "2" }},
		{"decimal spelling of an integer", []any{sized}, func(d map[string]any) { statusOf(d, 0)["statusSize"] = json.Number("2.0") }},
		{"reference as an object", []any{sized}, func(d map[string]any) {
			statusOf(d, 0)["statusListCredential"] = map[string]any{"id": "https://issuer.example/status/42"}
		}},
		{"reordered set", []any{sized}, func(d map[string]any) {
			statusOf(d, 0)["statusReference"] = []any{"https://issuer.example/b", "https://issuer.example/a"}
			m := documentField[[]any](t, "statusMessage", statusOf(d, 0)["statusMessage"])
			m[0], m[3] = m[3], m[0]
		}},
		{"reordered custom set", []any{customEntry()}, func(d map[string]any) {
			statusOf(d, 0)[customNS+"lists"] = []any{"https://status.example/b", "https://status.example/a"}
		}},
		{"duplicate literal", []any{customEntry()}, func(d map[string]any) {
			statusOf(d, 0)[customNS+"list"] = []any{"https://status.example/list", "https://status.example/list"}
		}},
		{"duplicate reference", []any{customEntry()}, func(d map[string]any) {
			statusOf(d, 0)[customNS+"ref"] = []any{map[string]any{"id": "https://status.example/ref"}, map[string]any{"id": "https://status.example/ref"}}
		}},
		{"duplicate reference under an id-typed term", []any{sized}, func(d map[string]any) {
			statusOf(d, 0)["statusReference"] = []any{"https://issuer.example/b", map[string]any{"id": "https://issuer.example/a"}, "https://issuer.example/a"}
		}},
		{"duplicate type", []any{customEntry()}, func(d map[string]any) {
			statusOf(d, 0)["type"] = []any{customNS + "ExampleStatusEntry", customNS + "ExampleStatusEntry"}
		}},
		{"nested array", []any{customEntry()}, func(d map[string]any) {
			statusOf(d, 0)[customNS+"lists"] = []any{[]any{"https://status.example/a"}, "https://status.example/b"}
		}},
		{"negative zero", []any{func() map[string]any { e := customEntry(); e[customNS+"index"] = json.Number("0"); return e }()}, func(d map[string]any) {
			statusOf(d, 0)[customNS+"index"] = json.Number("-0")
		}},
		{"one-element array", []any{customEntry()}, func(d map[string]any) {
			statusOf(d, 0)[customNS+"list"] = []any{"https://status.example/list"}
			statusOf(d, 0)["type"] = []any{customNS + "ExampleStatusEntry"}
		}},
		{"empty array and null member", []any{customEntry()}, func(d map[string]any) {
			statusOf(d, 0)[customNS+"extra"] = []any{}
			statusOf(d, 0)[customNS+"none"] = nil
		}},
		{"no-op inline context", []any{customEntry()}, func(d map[string]any) { statusOf(d, 0)["@context"] = map[string]any{} }},
		{"entry described in two places", []any{func() map[string]any {
			entry := bitstringEntry("5")
			entry["id"] = "https://issuer.example/status/42#e"
			return entry
		}()}, func(d map[string]any) {
			moved := map[string]any{"id": "https://issuer.example/status/42#e", "statusListIndex": statusOf(d, 0)["statusListIndex"], "type": "BitstringStatusListEntry"}
			delete(statusOf(d, 0), "statusListIndex")
			documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])[customNS+"seeAlso"] = moved
		}},
		{"nested reference given a description", []any{func() map[string]any {
			entry := customEntry()
			entry[customNS+"detail"] = map[string]any{"id": "https://status.example/detail"}
			return entry
		}()}, func(d map[string]any) {
			statusOf(d, 0)[customNS+"detail"] = map[string]any{"id": "https://status.example/detail", customNS + "note": "n"}
			documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])[customNS+"seeAlso"] = map[string]any{"id": "https://status.example/detail"}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := ldpvc.Format{Status: echoRegistry(t)}
			doc := document()
			doc["credentialStatus"] = row.entries
			// The original references the node from the subject, so the rewrite only moves statements.
			if prepare, ok := map[string]func(map[string]any){
				"entry described in two places": seeAlso("https://issuer.example/status/42#e"),
				"nested reference given a description": func(d map[string]any) {
					documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])[customNS+"seeAlso"] = map[string]any{"id": "https://status.example/detail", customNS + "note": "n"}
				},
			}[row.name]; ok {
				prepare(doc)
			}
			original := signed(t, doc, assertionOptions())
			// Only a rewrite that describes one entry in two places leaves the contract.
			refused := row.name == "entry described in two places"
			sameOrRefused(t, f, original, rewrite(t, original, row.change), !refused)
		})
	}
}

// TestLDPStatusSupportedShapes signs entries inside and outside the supported shape. Refused credentials state
// one node in two places, or a value no codec input can carry; Parse and VerifyProof refuse them alike.
func TestLDPStatusSupportedShapes(t *testing.T) {
	sized := bitstringEntry("5")
	sized["id"] = "https://issuer.example/status/42#5"
	sized["statusSize"] = json.Number("2")
	sized["statusMessage"] = messages()
	sized["statusReference"] = []any{"https://issuer.example/b", "https://issuer.example/a"}
	bitstring := credential.StatusReference{
		Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status/42", Index: 5, Purpose: "revocation", Size: 2,
		Messages: []credential.StatusMessage{{Value: 0, Message: "valid"}, {Value: 1, Message: "revoked"}, {Value: 2, Message: "pending"}, {Value: 3, Message: "unknown"}},
	}
	custom := credential.StatusReference{Mechanism: "example-list", URI: "https://status.example/list", Purpose: `{"https://status.example/ns#detail":{"https://status.example/ns#note":"n"},"https://status.example/ns#flag":true,"https://status.example/ns#index":7,"https://status.example/ns#list":"https://status.example/list","https://status.example/ns#lists":["https://status.example/a","https://status.example/b"],"https://status.example/ns#ref":{"id":"https://status.example/ref"},"type":"https://status.example/ns#ExampleStatusEntry"}`}
	for _, row := range []struct {
		name    string
		change  func(map[string]any)
		entries []any
		want    []credential.StatusReference
	}{
		{"bitstring with size, messages and references", nil, []any{sized}, []credential.StatusReference{bitstring}},
		{"custom entry next to bitstring", nil, []any{customEntry(), bitstringEntry("6")}, []credential.StatusReference{custom, {
			Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status/42", Index: 6, Purpose: "revocation", Size: 1,
		}}},
		{"pinned type written as its IRI", func(d map[string]any) {
			statusOf(d, 0)["type"] = []any{customNS + "ExampleStatusEntry", "https://www.w3.org/2018/credentials#VerifiableCredential"}
		}, []any{customEntry()}, []credential.StatusReference{{Mechanism: "example-list", URI: "https://status.example/list", Purpose: strings.Replace(custom.Purpose,
			`"type":"https://status.example/ns#ExampleStatusEntry"`, `"type":["VerifiableCredential","https://status.example/ns#ExampleStatusEntry"]`, 1)}}},
		{"nested node with an id is seen by its id", func(d map[string]any) {
			statusOf(d, 0)[customNS+"detail"] = map[string]any{"id": "https://status.example/detail", customNS + "note": "n"}
		}, []any{customEntry()}, []credential.StatusReference{{Mechanism: "example-list", URI: "https://status.example/list", Purpose: strings.Replace(custom.Purpose,
			`"https://status.example/ns#detail":{"https://status.example/ns#note":"n"}`, `"https://status.example/ns#detail":{"id":"https://status.example/detail"}`, 1)}}},
		{"entry referenced elsewhere", func(d map[string]any) {
			documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])[customNS+"seeAlso"] = map[string]any{"id": sized["id"]}
		}, []any{sized}, []credential.StatusReference{bitstring}},
		{"entry referenced from a reverse property's value", func(d map[string]any) {
			documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])["@reverse"] = map[string]any{
				customNS + "of": map[string]any{"id": "https://status.example/z", customNS + "points": map[string]any{"id": sized["id"]}},
			}
		}, []any{sized}, []credential.StatusReference{bitstring}},
		{"entry referenced with only a reverse property", func(d map[string]any) {
			documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])[customNS+"seeAlso"] = map[string]any{
				"id": sized["id"], "@reverse": map[string]any{customNS + "of": map[string]any{"id": "https://status.example/z"}},
			}
		}, []any{sized}, []credential.StatusReference{bitstring}},
		{"entry referenced with only an empty member", func(d map[string]any) {
			documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])[customNS+"seeAlso"] = map[string]any{"id": sized["id"], customNS + "extra": []any{}}
		}, []any{sized}, []credential.StatusReference{bitstring}},
		{"entry id is the issuer", func(d map[string]any) {
			statusOf(d, 0)["id"] = issuer
		}, []any{bitstringEntry("5")}, []credential.StatusReference{{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status/42", Index: 5, Purpose: "revocation", Size: 1}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := ldpvc.Format{Status: echoRegistry(t)}
			doc := document()
			doc["credentialStatus"] = row.entries
			if row.change != nil {
				row.change(doc)
			}
			raw := signed(t, doc, assertionOptions())
			parsed, err := f.Parse(t.Context(), raw)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(parsed.StatusReferences, row.want) {
				t.Fatalf("status = %+v\nwant %+v", parsed.StatusReferences, row.want)
			}
			if _, err := f.VerifyProof(t.Context(), raw, []credential.ResolvedKeys{issuerKey(t)}, credential.VerificationTime{Now: fixture.Now}); err != nil {
				t.Fatal(err)
			}
		})
	}
	described := func() map[string]any {
		entry := bitstringEntry("5")
		entry["id"] = "https://issuer.example/status/42#e"
		return entry
	}
	for name, change := range map[string]func(map[string]any){
		"one id for two entries": func(d map[string]any) {
			second := described()
			second["statusPurpose"] = "suspension"
			d["credentialStatus"] = []any{described(), second}
		},
		"entry described in the subject": func(d map[string]any) {
			d["credentialStatus"] = described()
			documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])[customNS+"seeAlso"] = map[string]any{"id": "https://issuer.example/status/42#e", customNS + "note": "n"}
		},
		"entry described by a reverse property": func(d map[string]any) {
			d["credentialStatus"] = described()
			documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])["@reverse"] = map[string]any{customNS + "of": map[string]any{"id": "https://issuer.example/status/42#e"}}
		},
		"entry that only references its described node": func(d map[string]any) {
			d["credentialStatus"] = []any{described(), map[string]any{"id": "https://issuer.example/status/42#e"}}
		},
		"entry that only references its described node with an empty member": func(d map[string]any) {
			d["credentialStatus"] = []any{described(), map[string]any{"id": "https://issuer.example/status/42#e", customNS + "extra": []any{}}}
		},
		"entry that only references a node described in the subject": func(d map[string]any) {
			d["credentialStatus"] = map[string]any{"id": "https://issuer.example/status/42#e"}
			documentField[map[string]any](t, "credentialSubject", d["credentialSubject"])[customNS+"seeAlso"] = described()
		},
		"blank node id": func(d map[string]any) {
			entry := customEntry()
			entry["id"] = "_:status"
			d["credentialStatus"] = entry
		},
		"double": func(d map[string]any) {
			entry := customEntry()
			entry[customNS+"index"] = json.Number("7.5")
			d["credentialStatus"] = entry
		},
		"language string": func(d map[string]any) {
			entry := customEntry()
			entry[customNS+"note"] = map[string]any{"@value": "n", "@language": "en"}
			d["credentialStatus"] = entry
		},
		"list": func(d map[string]any) {
			entry := customEntry()
			entry[customNS+"lists"] = map[string]any{"@list": []any{"a", "b"}}
			d["credentialStatus"] = entry
		},
		"reverse": func(d map[string]any) {
			entry := customEntry()
			entry["@reverse"] = map[string]any{customNS + "of": map[string]any{"id": "https://x.example"}}
			d["credentialStatus"] = entry
		},
		"literal where the term names a node": func(d map[string]any) {
			entry := bitstringEntry("5")
			delete(entry, "statusListCredential")
			entry[statusNS+"statusListCredential"] = map[string]any{"@value": "https://issuer.example/status/42"}
			d["credentialStatus"] = entry
		},
		"term defined only by the entry's inline context": func(d map[string]any) {
			entry := customEntry()
			entry["@context"] = map[string]any{"list": customNS + "list"}
			entry["list"] = entry[customNS+"list"]
			delete(entry, customNS+"list")
			d["credentialStatus"] = entry
		},
		"node where the term types a literal": func(d map[string]any) {
			entry := customEntry()
			entry["digestMultibase"] = map[string]any{"id": "https://status.example/digest"}
			d["credentialStatus"] = entry
		},
		"number where the term types another literal": func(d map[string]any) {
			entry := bitstringEntry("5")
			entry["statusSize"] = map[string]any{"@value": json.Number("1"), "@type": xsd + "integer"}
			d["credentialStatus"] = entry
		},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			f := ldpvc.Format{Status: echoRegistry(t)}
			doc := document()
			change(doc)
			raw := signed(t, doc, assertionOptions())
			_, err := f.Parse(t.Context(), raw)
			if !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("Parse = %v; want refusal", err)
			}
			// A reference carries no type, so a codec would refuse it too; the format refuses it first.
			if strings.Contains(name, "only references") && !strings.Contains(err.Error(), "not only reference it") {
				t.Fatalf("Parse = %v; want the format to refuse a reference-only entry", err)
			}
			if _, err := f.VerifyProof(t.Context(), raw, []credential.ResolvedKeys{issuerKey(t)}, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("VerifyProof = %v; want refusal", err)
			}
		})
	}
}

// TestLDPStatusViewProperty signs generated custom entries and applies graph-preserving rewrites: reordered
// arrays, repeated literals and references, and a single value bare or in an array. Every generated entry is
// accepted, and every rewrite reaches the codec unchanged.
func TestLDPStatusViewProperty(t *testing.T) {
	f := ldpvc.Format{Status: echoRegistry(t)}
	rapid.Check(t, func(r *rapid.T) {
		entry := map[string]any{"type": customNS + "ExampleStatusEntry"}
		for i := range rapid.IntRange(1, 4).Draw(r, "properties") {
			values := make([]any, rapid.IntRange(1, 4).Draw(r, "values"))
			for j := range values {
				switch rapid.IntRange(0, 4).Draw(r, "kind") {
				case 0:
					values[j] = fmt.Sprintf("s%d-%d", i, j)
				case 1:
					values[j] = json.Number(fmt.Sprint(rapid.IntRange(-1000, 1000).Draw(r, "integer") + j*2001))
				case 2:
					values[j] = map[string]any{customNS + "v": rapid.SampledFrom([]any{"a", true, json.Number("3")}).Draw(r, "nested")}
				case 3:
					values[j] = j%2 == 0
				default:
					values[j] = map[string]any{"id": fmt.Sprintf("https://status.example/n/%d/%d", i, j)}
				}
			}
			entry[fmt.Sprintf("%sp%d", customNS, i)] = values
		}
		original := statusCredential(t, entry)
		if _, err := f.Parse(t.Context(), original); err != nil {
			r.Fatalf("generated entry refused: %v", err)
		}
		changed := rewrite(t, original, func(d map[string]any) {
			for _, name := range slices.Sorted(maps.Keys(statusOf(d, 0))) {
				values, ok := statusOf(d, 0)[name].([]any)
				if !ok {
					continue
				}
				// A repeated literal or reference is the same value; a repeated blank node would be a second node.
				if object, ok := values[0].(map[string]any); (!ok || object["id"] != nil) && rapid.Bool().Draw(r, "repeat") {
					values = append(values, values[0])
				}
				permutation := rapid.Permutation(values).Draw(r, "order")
				if len(permutation) == 1 && rapid.Bool().Draw(r, "bare") {
					statusOf(d, 0)[name] = permutation[0]
				} else {
					statusOf(d, 0)[name] = permutation
				}
			}
		})
		sameOrRefused(t, f, original, changed, true)
	})
}

// TestLDPBitstringView shows the view a Bitstring codec receives: pinned terms, an integer statusSize, the
// statusMessage array and a sorted statusReference array, the same shapes a jwt_vc_json entry has.
func TestLDPBitstringView(t *testing.T) {
	var got map[string]any
	registry, err := vcdmstatus.NewRegistry(vcdmstatus.Codec{Types: vcdmstatus.Bitstring().Types, Decode: func(entry map[string]any) (credential.StatusReference, error) {
		got = entry
		return vcdmstatus.Bitstring().Decode(entry)
	}})
	if err != nil {
		t.Fatal(err)
	}
	entry := bitstringEntry("5")
	entry["statusSize"] = json.Number("2")
	entry["statusMessage"] = messages()
	entry["statusReference"] = []any{"https://issuer.example/b", "https://issuer.example/a"}
	if _, err := (ldpvc.Format{Status: registry}).Parse(t.Context(), statusCredential(t, entry)); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "5",
		"statusListCredential": "https://issuer.example/status/42", "statusSize": json.Number("2"),
		"statusReference": []any{"https://issuer.example/a", "https://issuer.example/b"},
		"statusMessage": []any{
			map[string]any{"message": "pending", "status": "0x2"},
			map[string]any{"message": "revoked", "status": "0x1"},
			map[string]any{"message": "unknown", "status": "0x3"},
			map[string]any{"message": "valid", "status": "0x0"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("codec input = %#v\nwant %#v", got, want)
	}
}

// TestLDPStatusCollectionProperty signs generated sets of Bitstring and custom entries, then reorders the
// credentialStatus array with the proof intact. The signed graph holds the entries as a set, so Parse and
// VerifyProof accept every order and Parse returns the same references in the same order, ties included.
// Entries otherwise differ in their index, as many identical blank nodes exceed the canonicalization bounds.
func TestLDPStatusCollectionProperty(t *testing.T) {
	f := ldpvc.Format{Status: echoRegistry(t)}
	rapid.Check(t, func(r *rapid.T) {
		var entries []any
		for i := range rapid.IntRange(2, 5).Draw(r, "entries") {
			if rapid.Bool().Draw(r, "custom") {
				entry := customEntry()
				entry[customNS+"index"] = json.Number(fmt.Sprint(i*4 + rapid.IntRange(0, 3).Draw(r, "custom index")))
				entries = append(entries, entry)
				continue
			}
			entry := bitstringEntry(fmt.Sprint(i*4 + rapid.IntRange(0, 3).Draw(r, "index")))
			entry["statusPurpose"] = rapid.SampledFrom([]string{"revocation", "suspension"}).Draw(r, "purpose")
			if rapid.Bool().Draw(r, "identified") {
				entry["id"] = fmt.Sprintf("https://issuer.example/status/42#%d", i)
			}
			entries = append(entries, entry)
		}
		// A second blank node with the same statements is a second entry that ties with the first.
		if entry, ok := entries[0].(map[string]any); ok && entry["id"] == nil && entry["type"] == "BitstringStatusListEntry" && rapid.Bool().Draw(r, "tie") {
			entries = append(entries, maps.Clone(entry))
		}
		original := statusCredential(t, entries...)
		if parsed, err := f.Parse(t.Context(), original); err != nil || len(parsed.StatusReferences) != len(entries) {
			r.Fatalf("Parse = %d references, %v; want %d", len(parsed.StatusReferences), err, len(entries))
		}
		changed := rewrite(t, original, func(d map[string]any) {
			d["credentialStatus"] = rapid.Permutation(documentField[[]any](t, "credentialStatus", d["credentialStatus"])).Draw(r, "order")
		})
		sameOrRefused(t, f, original, changed, true)
	})
}

// TestLDPStatusDecodeErrorsNumberViewOrder shows that a codec's refusal numbers the entries in view order, which
// is not the document order: the unsupported entry is written second and sorts first.
func TestLDPStatusDecodeErrorsNumberViewOrder(t *testing.T) {
	f := ldpvc.Format{Status: echoRegistry(t)}
	raw := statusCredential(t, bitstringEntry("5"), map[string]any{"type": customNS + "OtherStatusEntry", customNS + "list": "https://status.example/list"})
	_, err := f.Parse(t.Context(), raw)
	if !errors.Is(err, credential.ErrRefused) || !strings.Contains(err.Error(), "entries numbered in view order: vcdmstatus: credentialStatus 0 declares no supported type") {
		t.Fatalf("Parse = %v; want a refusal of view entry 0 that names view order", err)
	}
}
