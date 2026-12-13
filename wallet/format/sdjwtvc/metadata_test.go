package sdjwtvc_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

func integrityText(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

func TestTypeMetadataIntegrity(t *testing.T) {
	s := newSample(t)
	parentURI := "https://type.example/base"
	childURI := "https://type.example/id"
	parent := marshal(t, map[string]any{"vct": parentURI, "display": []any{map[string]any{"locale": "en", "name": "Base"}}})
	child := marshal(t, map[string]any{"vct": childURI, "extends": parentURI, "extends#integrity": integrityText(parent), "claims": []any{map[string]any{"path": []any{"given_name"}, "mandatory": true, "sd": "always", "display": []any{map[string]any{"locale": "en", "label": "Given name"}}}}})
	s.source.documents = map[string][]byte{childURI: child, parentURI: parent}
	name := disclosureText(t, "s", "given_name", "Alice")
	raw := signToken(t, map[string]any{"vct": childURI, "vct#integrity": integrityText(child), "_sd": []string{hashText(name)}}, name)
	v, err := s.format.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now})
	if err != nil || !reflect.DeepEqual(v.Meta["vct_values"], [][]string{{childURI, parentURI}}) || len(v.Display) != 1 || v.Display[0].Name != "Base" || len(v.ClaimDisplay) != 1 || v.ClaimDisplay[0].Label != "Given name" {
		t.Fatalf("VerifyProof = %+v, %v", v, err)
	}
	for _, target := range []string{childURI, parentURI} {
		t.Run(target, func(t *testing.T) {
			original := s.source.documents[target]
			s.source.documents[target] = append(append([]byte{}, original...), '\n')
			defer func() { s.source.documents[target] = original }()
			if _, err := s.format.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("changed metadata = %v, want ErrRefused", err)
			}
		})
	}
	strong := sha512.Sum512(child)
	for _, tt := range []struct {
		name, integrity string
		refused         bool
	}{
		{"strongest wins", integrityText(child) + " sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64)), true},
		{"strong match", "sha256-" + base64.StdEncoding.EncodeToString(make([]byte, 32)) + " sha512-" + base64.StdEncoding.EncodeToString(strong[:]), false},
		{"malformed weaker first", "sha256-!!! sha512-" + base64.StdEncoding.EncodeToString(strong[:]), false},
		{"malformed weaker last", "sha512-" + base64.StdEncoding.EncodeToString(strong[:]) + " sha256-!!!", false},
		{"unsupported", "md5-dGVzdA==", true},
		{"case insensitive algorithm", strings.Replace(integrityText(child), "sha256", "SHA256", 1), false},
		{"unknown option", integrityText(child) + "?future-option", false},
		{"malformed", "sha256-!", true},
		{"one of strongest", "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + " sha512-" + base64.StdEncoding.EncodeToString(strong[:]), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := signToken(t, map[string]any{"vct": childURI, "vct#integrity": tt.integrity, "_sd": []string{hashText(name)}}, name)
			_, err := s.format.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now})
			if errors.Is(err, credential.ErrRefused) != tt.refused || err != nil && !tt.refused {
				t.Fatalf("VerifyProof = %v, refused=%t", err, tt.refused)
			}
		})
	}
}

func TestClaimMetadataFailureRejects(t *testing.T) {
	s := newSample(t)
	name := disclosureText(t, "s", "given_name", "Alice")
	array := disclosureText(t, "a", map[string]any{"name": "first"})
	raw := signToken(t, map[string]any{"vct": "https://type.example/id", "fixed": "plain", "rows": []any{map[string]any{"...": "undisclosed-digest"}, map[string]any{"...": hashText(array)}}, "_sd": []string{hashText(name)}}, name, array)
	tests := []struct {
		name   string
		claims any
	}{
		{"claims not array", "bad"},
		{"null claims", nil},
		{"claim not object", []any{false}},
		{"missing path", []any{map[string]any{}}},
		{"empty path", []any{map[string]any{"path": []any{}}}},
		{"invalid path component", []any{map[string]any{"path": []any{true}}}},
		{"negative index", []any{map[string]any{"path": []any{"rows", -1}}}},
		{"fractional index", []any{map[string]any{"path": []any{"rows", jsontext.Value("1.00000000000000001")}}}},
		{"mandatory not boolean", []any{map[string]any{"path": []any{"given_name"}, "mandatory": "true"}}},
		{"unknown sd", []any{map[string]any{"path": []any{"given_name"}, "sd": "sometimes"}}},
		{"missing mandatory", []any{map[string]any{"path": []any{"missing"}, "mandatory": true}}},
		{"missing mandatory intermediate", []any{map[string]any{"path": []any{"missing", "deep"}, "mandatory": true}}},
		{"sd always", []any{map[string]any{"path": []any{"fixed"}, "sd": "always"}}},
		{"sd never", []any{map[string]any{"path": []any{"given_name"}, "sd": "never"}}},
		{"string applied to scalar", []any{map[string]any{"path": []any{"fixed", "name"}}}},
		{"null applied to object", []any{map[string]any{"path": []any{nil}}}},
		{"decoded array position", []any{map[string]any{"path": []any{"rows", 0, "missing"}, "mandatory": true}}},
		{"selectivity not inherited", []any{map[string]any{"path": []any{"rows", 0, "name"}, "sd": "always"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.source.documents["https://type.example/id"] = marshal(t, map[string]any{"vct": "https://type.example/id", "claims": tt.claims})
			if _, err := s.format.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("VerifyProof = %v, want ErrRefused", err)
			}
		})
	}
	for _, claims := range []any{
		[]any{map[string]any{"path": []any{"rows", 0, "name"}, "mandatory": true, "sd": "never"}},
		[]any{map[string]any{"path": []any{"rows", 0}, "mandatory": true, "sd": "always"}},
		[]any{map[string]any{"path": []any{"rows", nil}, "mandatory": true, "sd": "always"}},
		[]any{map[string]any{"path": []any{"given_name"}, "display": "invalid display is ignored"}},
	} {
		s.source.documents["https://type.example/id"] = marshal(t, map[string]any{"vct": "https://type.example/id", "claims": claims})
		if _, err := s.format.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now}); err != nil {
			t.Fatalf("valid metadata %v = %v", claims, err)
		}
	}
}

func TestMetadataDecodedArrayPaths(t *testing.T) {
	s := newSample(t)
	uri := "https://type.example/id"
	element := disclosureText(t, "salt", "DE")
	raw := signToken(t, map[string]any{"vct": uri, "nat": []any{map[string]any{"...": hashText("decoy")}, "plain", map[string]any{"...": hashText(element)}}}, element)
	for _, tt := range []struct {
		name    string
		claim   map[string]any
		refused bool
	}{
		{"disclosed index", map[string]any{"path": []any{"nat", 1}, "mandatory": true, "sd": "always", "display": []any{map[string]any{"locale": "en", "label": "Nationality"}}}, false},
		{"disclosure forbidden", map[string]any{"path": []any{"nat", 1}, "sd": "never"}, true},
		{"missing index", map[string]any{"path": []any{"nat", 2}, "mandatory": true}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s.source.documents[uri] = marshal(t, map[string]any{"vct": uri, "claims": []any{tt.claim}})
			v, err := s.format.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now})
			if tt.refused {
				if !errors.Is(err, credential.ErrRefused) {
					t.Fatalf("VerifyProof = %v, want ErrRefused", err)
				}
				return
			}
			parsed, parseErr := s.format.Parse(t.Context(), raw)
			if err != nil || parseErr != nil || !reflect.DeepEqual(parsed.Claims["nat"], []any{"plain", "DE"}) || len(v.ClaimDisplay) != 1 || !v.ClaimDisplay[0].Path.Equal(credential.ClaimPath{"nat", 1}) || v.ClaimDisplay[0].Label != "Nationality" {
				t.Fatalf("decoded claims=%v, display=%v, errors=%v/%v", parsed.Claims, v.ClaimDisplay, err, parseErr)
			}
		})
	}
}

func TestTypeMetadataUnavailable(t *testing.T) {
	s := newSample(t)
	cause := errors.New("offline")
	s.source.err = errors.Join(wallet.ErrUnavailable, cause)
	for _, policy := range []sdjwtvc.MetadataPolicy{sdjwtvc.MetadataPolicyIfAvailable, sdjwtvc.MetadataPolicyRequired} {
		f := newFormat(t, s.source, policy)
		before := s.source.calls.Load()
		if _, err := f.Parse(t.Context(), s.raw); err != nil || s.source.calls.Load() != before {
			t.Fatalf("Parse called metadata: %v", err)
		}
		_, err := f.VerifyProof(t.Context(), s.raw, s.keys, credential.VerificationTime{Now: fixture.Now})
		if policy == sdjwtvc.MetadataPolicyIfAvailable && err != nil || policy == sdjwtvc.MetadataPolicyRequired && (!errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, cause)) {
			t.Fatalf("policy %d = %v", policy, err)
		}
	}
	s.source.err = wallet.ErrConfig
	if _, err := s.format.VerifyProof(t.Context(), s.raw, s.keys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("metadata configuration fault = %v", err)
	}
}

func TestRequiredTypeMetadataScheme(t *testing.T) {
	s := newSample(t)
	for _, tt := range []struct {
		name, uri, parent string
	}{
		{"vct urn", "urn:example:identity", ""},
		{"vct http", "http://type.example/id", ""},
		{"extends urn", "https://type.example/id", "urn:example:base"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			document := map[string]any{"vct": tt.uri}
			optionalCalls, requiredCalls := int64(1), int64(0)
			if tt.parent != "" {
				document["extends"] = tt.parent
				s.source.documents[tt.parent] = marshal(t, map[string]any{"vct": tt.parent})
				optionalCalls, requiredCalls = 2, 1
			}
			s.source.documents[tt.uri] = marshal(t, document)
			raw := signToken(t, map[string]any{"vct": tt.uri})
			for _, policy := range []sdjwtvc.MetadataPolicy{sdjwtvc.MetadataPolicyIfAvailable, sdjwtvc.MetadataPolicyRequired} {
				f := newFormat(t, s.source, policy)
				before := s.source.calls.Load()
				_, err := f.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now})
				if policy == sdjwtvc.MetadataPolicyIfAvailable {
					if err != nil || s.source.calls.Load() != before+optionalCalls {
						t.Fatalf("optional offline metadata = %v", err)
					}
				} else if !errors.Is(err, credential.ErrRefused) || errors.Is(err, wallet.ErrUnavailable) || s.source.calls.Load() != before+requiredCalls {
					t.Fatalf("required non-HTTPS metadata = %v, calls=%d", err, s.source.calls.Load()-before)
				}
			}
		})
	}
}

func TestTypeMetadataExtensionRules(t *testing.T) {
	s := newSample(t)
	child, parent := "https://type.example/id", "https://type.example/base"
	for _, tt := range []struct {
		name               string
		parentClaim, claim map[string]any
		refused            bool
	}{
		{"cannot weaken mandatory", map[string]any{"mandatory": true}, map[string]any{"mandatory": false}, true},
		{"cannot change always", map[string]any{"sd": "always"}, map[string]any{"sd": "never"}, true},
		{"can tighten allowed", map[string]any{"sd": "allowed"}, map[string]any{"sd": "always"}, false},
		{"can inherit mandatory", map[string]any{"mandatory": true, "sd": "always"}, map[string]any{"display": []any{map[string]any{"locale": "en", "label": "Child label"}}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.parentClaim["path"], tt.claim["path"] = []string{"given_name"}, []string{"given_name"}
			s.source.documents[parent] = marshal(t, map[string]any{"vct": parent, "claims": []any{tt.parentClaim}})
			s.source.documents[child] = marshal(t, map[string]any{"vct": child, "extends": parent, "claims": []any{tt.claim}})
			v, err := s.format.VerifyProof(t.Context(), s.raw, s.keys, credential.VerificationTime{Now: fixture.Now})
			if errors.Is(err, credential.ErrRefused) != tt.refused || err != nil && !tt.refused {
				t.Fatalf("VerifyProof = %+v, %v; refused=%t", v, err, tt.refused)
			}
		})
	}
	for _, document := range []map[string]any{
		{"vct": "https://other.example"},
		{"vct": child, "extends": child},
		{"vct": child, "extends": false},
	} {
		s.source.documents[child] = marshal(t, document)
		if _, err := s.format.VerifyProof(t.Context(), s.raw, s.keys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, credential.ErrRefused) {
			t.Fatalf("invalid metadata = %v", err)
		}
	}
}

func TestTypeMetadataExtensionBound(t *testing.T) {
	s := newSample(t)
	f := newFormat(t, s.source, sdjwtvc.MetadataPolicyRequired)
	for _, count := range []int{32, 33} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			for i := range count {
				uri := fmt.Sprintf("https://type.example/%d", i)
				document := map[string]any{"vct": uri}
				if i+1 < count {
					document["extends"] = fmt.Sprintf("https://type.example/%d", i+1)
				}
				s.source.documents[uri] = marshal(t, document)
			}
			raw := signToken(t, map[string]any{"vct": "https://type.example/0"})
			before := s.source.calls.Load()
			v, err := f.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now})
			if count == 32 {
				if err != nil || len(v.Meta["vct_values"][0]) != count {
					t.Fatalf("32-document extension = %+v, %v", v.Meta, err)
				}
			} else if !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("33-document extension = %v", err)
			}
			if s.source.calls.Load() != before+32 {
				t.Fatalf("metadata calls=%d, want 32", s.source.calls.Load()-before)
			}
		})
	}
}

func TestUnavailableParentDropsWholeMetadataAndWarns(t *testing.T) {
	s := newSample(t)
	uri := "https://type.example/id"
	s.source.documents[uri] = marshal(t, map[string]any{"vct": uri, "extends": "https://type.example/missing", "display": []any{map[string]any{"locale": "en", "name": "Must not be applied"}}})
	var logs bytes.Buffer
	f, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: s.source, Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	v, err := f.VerifyProof(t.Context(), s.raw, s.keys, credential.VerificationTime{Now: fixture.Now})
	if err != nil || v.Meta != nil || len(v.Display) != 0 || len(v.ClaimDisplay) != 0 || s.source.calls.Load() != 2 {
		t.Fatalf("partial metadata applied: %+v, %v; calls=%d", v, err, s.source.calls.Load())
	}
	var record struct {
		Level string `json:"level"`
		VCT   string `json:"vct"`
		Cause string `json:"cause"`
	}
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record.Level != "WARN" || record.VCT != "" || record.Cause != "unavailable" {
		t.Fatalf("want one Warn with safe cause and no vct: %s, %v", logs.Bytes(), err)
	}
	f = newFormat(t, s.source, sdjwtvc.MetadataPolicyRequired)
	if _, err := f.VerifyProof(t.Context(), s.raw, s.keys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("required parent = %v", err)
	}
}

func TestUnavailableParentDoesNotMaskMalformedClaims(t *testing.T) {
	s := newSample(t)
	uri := "https://type.example/id"
	s.source.documents[uri] = marshal(t, map[string]any{"vct": uri, "extends": "https://type.example/missing", "claims": "not an array"})
	if _, err := s.format.VerifyProof(t.Context(), s.raw, s.keys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, credential.ErrRefused) {
		t.Fatalf("malformed fetched claims with unavailable parent = %v", err)
	}
}

func TestMetadataObservationSecrets(t *testing.T) {
	s := newSample(t)
	const marker = "metadata-private-marker"
	cause := fmt.Errorf("%w: transport %s", wallet.ErrUnavailable, marker)
	s.source.err = cause
	raw := signToken(t, map[string]any{"vct": "https://type.example/id?secret=" + marker})
	var logs bytes.Buffer
	f, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: s.source, Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	v, err := f.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now})
	if err != nil || v.Meta != nil || len(v.Display) != 0 {
		t.Fatalf("optional metadata outcome = %+v, %v", v, err)
	}
	if strings.Contains(logs.String(), marker) {
		t.Error("automatic metadata log contains protected marker")
	}
	var record map[string]any
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil || record["level"] != "WARN" || record["msg"] != "sdjwtvc: type metadata unavailable" || record["count"] != float64(1) || record["cause"] != "unavailable" {
		t.Fatalf("metadata diagnostic missing: %s %v", logs.Bytes(), err)
	}
	f = newFormat(t, s.source, sdjwtvc.MetadataPolicyRequired)
	if _, err := f.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, cause) || !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("required metadata lost cause: %v", err)
	}
}
