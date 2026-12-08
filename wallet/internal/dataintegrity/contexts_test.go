package dataintegrity_test

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/piprate/json-gold/ld"

	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

func TestContexts(t *testing.T) {
	want := map[string]string{
		"https://www.w3.org/2018/credentials/v1":      "ab4ddd9a531758807a79a5b450510d61ae8d147eab966cc9a200c07095b0cdcc",
		"https://www.w3.org/ns/credentials/v2":        "59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734",
		"https://w3id.org/security/data-integrity/v2": "67f21e6e33a6c14e5ccfd2fc7865f7474fb71a04af7e94136cb399dfac8ae8f4",
	}
	first, second := dataintegrity.Contexts(), dataintegrity.Contexts()
	if len(first) != len(want) {
		t.Fatalf("contexts = %d, want %d", len(first), len(want))
	}
	for url, digest := range want {
		if got := fmt.Sprintf("%x", sha256.Sum256(first[url])); got != digest {
			t.Fatalf("%s SHA-256 = %s, want %s", url, got, digest)
		}
		first[url][0] = '!'
		delete(first, url)
	}
	first["https://example.test/context"] = []byte(`{"@context": {}}`)
	for _, contexts := range []dataintegrity.PinnedContexts{second, dataintegrity.Contexts()} {
		if len(contexts) != len(want) {
			t.Fatalf("mutating a copy changed the context set: %v", contexts)
		}
		for url, digest := range want {
			if got := fmt.Sprintf("%x", sha256.Sum256(contexts[url])); got != digest {
				t.Errorf("mutating a copy changed %s: SHA-256 = %s, want %s", url, got, digest)
			}
		}
	}
}

func TestExpandContexts(t *testing.T) {
	for _, url := range []string{"https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2"} {
		t.Run(url, func(t *testing.T) {
			document := []byte(`{"@context":"` + url + `","id":"urn:uuid:1","type":"VerifiableCredential","issuer":"did:example:issuer","credentialSubject":{"id":"did:example:holder"}}`)
			got, err := dataintegrity.Expand(document, dataintegrity.Contexts())
			if err != nil {
				t.Fatal(err)
			}
			var want []any
			if err := json.Unmarshal([]byte(`[{"@id":"urn:uuid:1","@type":["https://www.w3.org/2018/credentials#VerifiableCredential"],"https://www.w3.org/2018/credentials#issuer":[{"@id":"did:example:issuer"}],"https://www.w3.org/2018/credentials#credentialSubject":[{"@id":"did:example:holder"}]}]`), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("expanded = %#v, want %#v", got, want)
			}
		})
	}
	document := []byte(`{"@context":"https://w3id.org/security/data-integrity/v2","type":"DataIntegrityProof","cryptosuite":"eddsa-rdfc-2022"}`)
	got, err := dataintegrity.Expand(document, dataintegrity.Contexts())
	if err != nil {
		t.Fatal(err)
	}
	var want []any
	if err := json.Unmarshal([]byte(`[{"@type":["https://w3id.org/security#DataIntegrityProof"],"https://w3id.org/security#cryptosuite":[{"@value":"eddsa-rdfc-2022","@type":"https://w3id.org/security#cryptosuiteString"}]}]`), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expanded proof = %#v, want %#v", got, want)
	}
}

func TestExpandRefusesUnpinnedContextsWithoutRequests(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		if _, err := w.Write([]byte(`{"@context":{"name":"https://example.test/name"}}`)); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	for name, document := range map[string]string{
		"remote": `{"@context":"` + server.URL + `","name":"Alice"}`,
		"nested": `{"@context":{"child":"https://example.test/child"},"child":{"@context":"` + server.URL + `","name":"Alice"}}`,
		"scoped": `{"@context":{"child":{"@id":"https://example.test/child","@context":"` + server.URL + `"}},"child":{"name":"Alice"}}`,
		"import": `{"@context":{"@import":"` + server.URL + `"},"name":"Alice"}`,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := dataintegrity.Expand([]byte(document), dataintegrity.Contexts())
			if got != nil || !errors.Is(err, dataintegrity.ErrContextNotPinned) || errors.Is(err, dataintegrity.ErrInvalidDocument) || !strings.Contains(err.Error(), server.URL) {
				t.Fatalf("expanded = %v, error = %v, want nil and ErrContextNotPinned naming %s", got, err, server.URL)
			}
			var cause *ld.JsonLdError
			if !errors.As(err, &cause) {
				t.Errorf("JSON-LD loading cause lost: %v", err)
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("unpinned context received %d requests", got)
	}
	contexts := dataintegrity.PinnedContexts{server.URL: []byte(`{"@context":{"name":"https://example.test/name"}}`)}
	got, err := dataintegrity.Expand([]byte(`{"@context":"`+server.URL+`","name":"Alice"}`), contexts)
	want := []any{map[string]any{"https://example.test/name": []any{map[string]any{"@value": "Alice"}}}}
	if err != nil || !reflect.DeepEqual(got, want) || requests.Load() != 0 {
		t.Errorf("pinned URL: got %v, %v, %d requests; want %v, nil, 0 requests", got, err, requests.Load(), want)
	}
}

func TestExpandInvalidDocumentKeepsCause(t *testing.T) {
	for name, document := range map[string]string{
		"syntax":          `{"`,
		"context version": `{"@context":{"@version":2}}`,
		"undefined term":  `{"name":"Alice"}`,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := dataintegrity.Expand([]byte(document), dataintegrity.Contexts())
			if got != nil || !errors.Is(err, dataintegrity.ErrInvalidDocument) || errors.Is(err, errconfig.ErrConfig) {
				t.Fatalf("got %v, %v, want nil, ErrInvalidDocument", got, err)
			}
			if name == "syntax" {
				var cause *jsontext.SyntacticError
				if !errors.As(err, &cause) {
					t.Errorf("JSON cause lost: %v", err)
				}
			} else {
				var cause *ld.JsonLdError
				if !errors.As(err, &cause) {
					t.Errorf("JSON-LD cause lost: %v", err)
				}
			}
		})
	}
}

func TestExpandRequiresIJSONObject(t *testing.T) {
	for _, document := range []string{`null`, `[]`, `"text"`, `1`, `true`, `{} {}`, `{"@id":"urn:a","@id":"urn:b"}`} {
		got, err := dataintegrity.Expand([]byte(document), nil)
		if got != nil || !errors.Is(err, dataintegrity.ErrInvalidDocument) {
			t.Errorf("document %s: got %v, %v; want nil, ErrInvalidDocument", document, got, err)
		}
	}
}

func TestExpandTypeAssertionKeepsCause(t *testing.T) {
	for name, document := range map[string]string{
		"saved input": `{"":0}`,
		"nested":      `{"@context":{"child":"https://example.test/child"},"@id":"urn:private:credential","child":{"":0}}`,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := dataintegrity.Expand([]byte(document), dataintegrity.Contexts())
			var cause *runtime.TypeAssertionError
			if got != nil || !errors.Is(err, dataintegrity.ErrInvalidDocument) || !errors.As(err, &cause) {
				t.Fatalf("expanded = %v, error = %v; want nil, ErrInvalidDocument and type assertion cause", got, err)
			}
			if strings.Contains(err.Error(), "urn:private:credential") {
				t.Fatalf("error contains credential data: %v", err)
			}
		})
	}
}

func TestExpandPreservesEmptyMemberInJSONLiteral(t *testing.T) {
	document := []byte(`{"@context":{"data":{"@id":"https://example.test/data","@type":"@json"}},"data":{"":0}}`)
	got, err := dataintegrity.Expand(document, nil)
	want := []any{map[string]any{"https://example.test/data": []any{map[string]any{"@type": "@json", "@value": map[string]any{"": float64(0)}}}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("expanded = %#v, error = %v; want %#v, nil", got, err, want)
	}
}

func TestExpandInvalidConfigurationBeforeDocument(t *testing.T) {
	for _, context := range []string{"not JSON", "[]", "{}"} {
		for _, document := range []string{"not JSON", `{"@context":"https://example.test/context"}`} {
			contexts := dataintegrity.PinnedContexts{"https://example.test/context": []byte(context)}
			got, err := dataintegrity.Expand([]byte(document), contexts)
			if got != nil || !errors.Is(err, errconfig.ErrConfig) || errors.Is(err, dataintegrity.ErrInvalidDocument) || errors.Is(err, dataintegrity.ErrContextNotPinned) {
				t.Errorf("context %s, document %s: got %v, %v; want nil, ErrConfig alone", context, document, got, err)
			}
		}
	}
}

func TestExpandTypes(t *testing.T) {
	for _, test := range []struct {
		name, document string
		want           []any
	}{
		{"sample v1", `{"@context":"https://www.w3.org/2018/credentials/v1","type":["VerifiableCredential","UniversityDegreeCredential"],"credentialSubject":{"given_name":"Alice","degree":"BSc"}}`, []any{"https://www.w3.org/2018/credentials#VerifiableCredential", "UniversityDegreeCredential"}},
		{"defined term", `{"@context":{"type":"@type","Degree":"https://example.test/Degree"},"type":"Degree"}`, []any{"https://example.test/Degree"}},
		{"prefix", `{"@context":{"type":"@type","ex":{"@id":"https://example.test/","@prefix":true}},"type":"ex:Degree"}`, []any{"https://example.test/Degree"}},
		{"vocab order", `{"@context":[{"type":"@type","@vocab":"https://first.test/"},{"@vocab":"https://last.test/"}],"type":"Degree"}`, []any{"https://last.test/Degree"}},
		{"base order", `{"@context":[{"type":"@type","@base":"https://first.test/"},{"@base":"https://last.test/"}],"type":"Degree"}`, []any{"https://last.test/Degree"}},
		{"relative", `{"@context":{"type":"@type"},"type":"./Degree"}`, []any{"./Degree"}},
		{"scoped vocab does not reexpand types", `{"@context":{"type":"@type","@vocab":"https://outer.test/","A":{"@id":"urn:A","@context":{"@vocab":"https://scoped.test/"}}},"type":["B","A"]}`, []any{"https://outer.test/B", "urn:A"}},
		{"scoped contexts in lexical order", `{"@context":{"type":"@type","A":{"@id":"urn:A","@context":{"type":"urn:shadow","z":"urn:shadow"}},"B":{"@id":"urn:B","@context":{"type":"@type","z":"@type"}}},"type":["B","A"],"z":"urn:Z"}`, []any{"urn:B", "urn:A", "urn:Z"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := dataintegrity.ExpandTypes([]byte(test.document), dataintegrity.Contexts())
			want := []any{map[string]any{"@type": test.want}}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("expanded = %#v, %v; want %#v", got, err, want)
			}
			if test.name != "sample v1" {
				full, err := dataintegrity.Expand([]byte(test.document), dataintegrity.Contexts())
				if err != nil || !reflect.DeepEqual(got, full) {
					t.Fatalf("full engine = %#v, %v; projection = %#v", full, err, got)
				}
			}
		})
	}
}

func TestExpandTypesRefusesInvalidContexts(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { requests.Add(1); w.WriteHeader(http.StatusTeapot) }))
	defer server.Close()
	for name, document := range map[string]string{
		"remote":          `{"@context":"` + server.URL + `","type":"Degree"}`,
		"scoped remote":   `{"@context":{"type":"@type","Degree":{"@id":"urn:Degree","@context":"` + server.URL + `"}},"type":"Degree"}`,
		"import":          `{"@context":{"@import":"` + server.URL + `"},"type":"Degree"}`,
		"invalid context": `{"@context":42,"type":"Degree"}`,
		"protected":       `{"@context":[{"type":"@type","Degree":{"@id":"urn:first","@protected":true}},{"Degree":"urn:second"}],"type":"Degree"}`,
		"invalid type":    `{"@context":{"type":"@type"},"type":[42]}`,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := dataintegrity.ExpandTypes([]byte(document), dataintegrity.Contexts())
			if got != nil || err == nil {
				t.Fatalf("expanded = %v, %v; want no fallback", got, err)
			}
		})
	}
	if requests.Load() != 0 {
		t.Fatalf("unpinned context received %d requests", requests.Load())
	}
}

func TestExpandTypesRequiresJSONObject(t *testing.T) {
	for _, document := range []string{`null`, `[]`, `"text"`, `{`, `{"type":"A","type":"B"}`} {
		got, err := dataintegrity.ExpandTypes([]byte(document), dataintegrity.Contexts())
		if got != nil || !errors.Is(err, dataintegrity.ErrInvalidDocument) {
			t.Fatalf("document %s: got %v, %v", document, got, err)
		}
	}
}

func TestExpandTypesPreservesScopedKeywordMeaning(t *testing.T) {
	document := []byte(`{"@context":{"type":"@type","A":{"@id":"urn:A","@context":{"type":"urn:shadow"}}},"type":"A"}`)
	got, err := dataintegrity.ExpandTypes(document, dataintegrity.Contexts())
	want := []any{map[string]any{"urn:shadow": []any{map[string]any{"@value": "A"}}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("projection = %#v, %v; want %#v", got, err, want)
	}
	full, err := dataintegrity.Expand(document, dataintegrity.Contexts())
	if err != nil || !reflect.DeepEqual(got, full) {
		t.Fatalf("full engine = %#v, %v", full, err)
	}
}

func typeSet(expanded []any) []string {
	var types []string
	for _, node := range expanded {
		if object, ok := node.(map[string]any); ok {
			if values, ok := object["@type"].([]any); ok {
				for _, value := range values {
					if text, ok := value.(string); ok {
						types = append(types, text)
					}
				}
			}
		}
	}
	slices.Sort(types)
	return slices.Compact(types)
}

func TestExpandTypesSameNode(t *testing.T) {
	for _, test := range []struct {
		name, document string
		want           []string
	}{
		{"shadow", `{"@context":{"type":"@type","A":{"@id":"urn:A","@context":{"type":"urn:shadow"}}},"@type":"A","type":"UniversityDegreeCredential"}`, []string{"urn:A"}},
		{"alias", `{"@context":{"type":"@type","kind":"@type","A":"urn:A"},"type":"urn:Root","kind":"A"}`, []string{"urn:A", "urn:Root"}},
		{"late alias", `{"@context":{"type":"@type","A":{"@id":"urn:A","@context":{"z":"@type"}}},"type":"A","z":"urn:Late"}`, []string{"urn:A", "urn:Late"}},
		{"earlier ordinary becomes type", `{"@context":{"type":"@type","A":{"@id":"urn:A","@context":{"early":"@type"}}},"early":"urn:Early","type":"A"}`, []string{"urn:A", "urn:Early"}},
		{"pre type becomes ordinary", `{"@context":{"type":"@type","a":"@type","A":{"@id":"urn:A","@context":{"a":"urn:shadow"}}},"a":"A","type":"urn:Root"}`, []string{"urn:Root"}},
		{"null scope", `{"@context":{"A":{"@id":"urn:A","@context":null}},"@type":"A"}`, []string{"urn:A"}},
		{"empty scope", `{"@context":{"A":{"@id":"urn:A","@context":[]}},"@type":"A"}`, []string{"urn:A"}},
		{"propagate true", `{"@context":{"type":"@type","A":{"@id":"urn:A","@context":{"@propagate":true,"z":"@type"}}},"type":"A","z":"urn:Z"}`, []string{"urn:A", "urn:Z"}},
		{"propagate false", `{"@context":{"type":"@type","A":{"@id":"urn:A","@context":{"@propagate":false,"z":"@type"}}},"type":"A","z":"urn:Z"}`, []string{"urn:A", "urn:Z"}},
		{"scope array", `{"@context":{"type":"@type","A":{"@id":"urn:A","@context":[{"z":"urn:shadow"},{"z":"@type"}]}},"type":"A","z":"urn:Z"}`, []string{"urn:A", "urn:Z"}},
		{"pinned scope", `{"@context":{"A":{"@id":"urn:A","@context":"https://www.w3.org/2018/credentials/v1"}},"@type":"A","type":"UniversityDegreeCredential"}`, []string{"UniversityDegreeCredential", "urn:A"}},
		{"alias nest", `{"@context":{"type":"@type","bundle":"@nest","kind":"@type"},"type":"urn:Root","bundle":{"kind":"urn:Nested"}}`, []string{"urn:Nested", "urn:Root"}},
		{"array recursive nest", `{"@context":{"type":"@type"},"type":"urn:Root","@nest":[{"type":"urn:First"},{"@nest":{"type":"urn:Second"}}]}`, []string{"urn:First", "urn:Root", "urn:Second"}},
		{"multiple nest", `{"@context":{"type":"@type","bundle":"@nest"},"type":"urn:Root","bundle":{"type":"urn:First"},"@nest":{"type":"urn:Second"}}`, []string{"urn:First", "urn:Root", "urn:Second"}},
		{"nested context ignored", `{"@context":{"type":"@type","@vocab":"urn:outer:"},"type":"urn:Root","@nest":{"@context":{"@vocab":"urn:wrong:"},"type":"Child"}}`, []string{"urn:Root", "urn:outer:Child"}},
		{"nested type scope not applied", `{"@context":{"type":"@type","A":{"@id":"urn:A","@context":{"type":"urn:shadow"}}},"type":"urn:Root","@nest":{"type":"A"}}`, []string{"urn:A", "urn:Root"}},
		{"root list", `{"@context":{"type":"@type"},"type":"urn:Root","@list":[{"undefined":"claim"}]}`, []string{"urn:Root"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := []byte(test.document)
			got, err := dataintegrity.ExpandTypes(raw, dataintegrity.Contexts())
			if err != nil || !reflect.DeepEqual(typeSet(got), test.want) {
				t.Fatalf("types = %v, %v; want %v", typeSet(got), err, test.want)
			}
			full, err := dataintegrity.Expand(raw, dataintegrity.Contexts())
			if err != nil || !reflect.DeepEqual(typeSet(full), test.want) {
				t.Fatalf("full engine types = %v, %v; want %v", typeSet(full), err, test.want)
			}
			if string(raw) != test.document {
				t.Fatal("input changed")
			}
		})
	}
}

func TestExpandTypesSameNodeFailures(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { requests.Add(1); w.WriteHeader(http.StatusTeapot) }))
	defer server.Close()
	for name, document := range map[string]string{
		"protected alias scope": `{"@context":["https://www.w3.org/2018/credentials/v1",{"A":{"@id":"urn:A","@context":{"type":"urn:shadow"}}}],"@type":"A","type":"VerifiableCredential"}`,
		"unknown alias scope":   `{"@context":{"type":"@type","A":{"@id":"urn:A","@context":"` + server.URL + `"}},"@type":"A","type":"urn:Root"}`,
		"invalid alias scope":   `{"@context":{"type":"@type","A":{"@id":"urn:A","@context":42}},"@type":"A","type":"urn:Root"}`,
		"scalar nest":           `{"@context":{"type":"@type"},"type":"urn:Root","@nest":42}`,
		"value alias nest":      `{"@context":{"type":"@type","val":"@value"},"type":"urn:Root","@nest":{"val":"text"}}`,
		"inherited input type":  `{"@context":{"a":"@type","A":{"@id":"urn:A","@context":{"a":"urn:shadow"}}},"a":"A","@nest":{"a":42,"@type":"urn:Child"}}`,
		"keyword collision":     `{"@context":{"type":"@type","a":"@id","b":"@id"},"type":"urn:Root","a":"urn:A","b":"urn:B"}`,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := dataintegrity.ExpandTypes([]byte(document), dataintegrity.Contexts())
			if len(typeSet(got)) != 0 || err == nil {
				t.Fatalf("types = %v, %v; want refusal", typeSet(got), err)
			}
			if _, err := dataintegrity.Expand([]byte(document), dataintegrity.Contexts()); err == nil {
				t.Fatal("full engine accepted invalid same-node input")
			}
		})
	}
	if requests.Load() != 0 {
		t.Fatalf("context fetched %d times", requests.Load())
	}
}

func TestExpandTypesExcludesOtherNodes(t *testing.T) {
	for _, route := range []string{"credentialSubject", "@graph", "@included", "@reverse", "@set", "@list"} {
		for _, rootType := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/root=%t", route, rootType), func(t *testing.T) {
				document := map[string]any{"@context": map[string]any{"type": "@type"}, route: map[string]any{"@type": "urn:Other", "@context": "https://unpinned.example/context", "undefined": "claim"}}
				var want []string
				if rootType {
					document["type"] = "urn:Root"
					want = []string{"urn:Root"}
				}
				raw, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				got, err := dataintegrity.ExpandTypes(raw, dataintegrity.Contexts())
				if err != nil || !reflect.DeepEqual(typeSet(got), want) {
					t.Fatalf("types = %v, %v; want %v", typeSet(got), err, want)
				}
			})
		}
	}
	for _, document := range []string{`{"type":"Degree"}`, `{"@context":{"type":"@type"},"type":"urn:Datatype","@value":"text"}`, `{"@context":{"type":"@type","val":"@value"},"type":"@json","val":{}}`} {
		got, _ := dataintegrity.ExpandTypes([]byte(document), dataintegrity.Contexts()) //nolint:errcheck // Both refusal and an empty result satisfy this test; neither may publish types.
		if len(typeSet(got)) != 0 {
			t.Fatalf("value object published credential types: %v", typeSet(got))
		}
	}
}

func TestExpandTypesDoesNotPromoteGraphNode(t *testing.T) {
	raw := []byte(`{"@graph":{"@type":"urn:Other"}}`)
	got, err := dataintegrity.ExpandTypes(raw, dataintegrity.Contexts())
	if err != nil || len(typeSet(got)) != 0 {
		t.Fatalf("credential root types = %v, %v", typeSet(got), err)
	}
	full, err := dataintegrity.Expand(raw, dataintegrity.Contexts())
	if err != nil || !reflect.DeepEqual(typeSet(full), []string{"urn:Other"}) {
		t.Fatalf("full graph expansion = %v, %v", typeSet(full), err)
	}
}
