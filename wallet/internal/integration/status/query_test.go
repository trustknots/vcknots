package status_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

func TestBSLStatusMessagesReachResolver(t *testing.T) {
	ldp := ldpvc.Format{}
	for _, format := range []wallet.Format{jwtvc.Format{}, ldp} {
		for _, adapter := range []string{"mem", "bolt"} {
			for _, port := range []string{"read-only", "mutates input", "returns changed mapping"} {
				t.Run(format.ID()+"/"+adapter+"/"+port, func(t *testing.T) {
					o, _, _ := scenario.Options(t)
					o.Formats = []wallet.Format{format}
					o.CredentialPolicy.Formats = []string{format.ID()}
					o.CredentialPolicy.SigningAlgorithms = append(o.CredentialPolicy.SigningAlgorithms, dataintegrity.CryptosuiteEdDSARDFC2022)
					if adapter == "mem" {
						o.Repository = mem.New()
					} else {
						repo, err := bolt.Open(filepath.Join(t.TempDir(), "wallet.db"))
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if err := repo.Close(); err != nil {
								t.Error(err)
							}
						})
						o.Repository = repo
					}
					want := [][]credential.StatusMessage{
						{{Value: 0, Message: "zero"}, {Value: 1, Message: "one"}, {Value: 2, Message: "two"}, {Value: 3, Message: "three"}},
						{{Value: 0, Message: "other zero"}, {Value: 1, Message: "other one"}, {Value: 2, Message: "other two"}, {Value: 3, Message: "other three"}},
					}
					entries := make([]any, len(want))
					for i, mapping := range want {
						messages := make([]any, len(mapping))
						for j, message := range mapping {
							messages[len(mapping)-1-j] = map[string]any{"status": []string{"0x0", "0x1", "0x2", "0x3"}[message.Value], "message": message.Message}
						}
						entries[i] = map[string]any{"type": "BitstringStatusListEntry", "statusPurpose": "message", "statusListIndex": "5", "statusListCredential": "https://issuer.example/status", "statusSize": 2, "statusMessage": messages}
					}
					raw := scenario.VCWithStatus(t, format.ID(), entries)
					calls := 0
					o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: credential.StatusMechanismBitstringStatusList, ResolveBatch: func(_ context.Context, uri string, _ credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
						calls++
						if uri != "https://issuer.example/status" || len(queries) != len(want) {
							t.Fatalf("batch = %s, %+v", uri, queries)
						}
						outcomes := make([]wallet.StatusOutcome, len(queries))
						for i, query := range queries {
							if !reflect.DeepEqual(query.Reference.Messages, want[i]) {
								t.Fatalf("resolver messages = %+v; want %+v", query.Reference.Messages, want[i])
							}
							reference := query.Reference.Clone()
							if port != "read-only" {
								query.Reference.Messages[0].Message = "resolver mutation"
							}
							if port == "returns changed mapping" {
								reference = query.Reference
							}
							outcomes[i].Check = credential.StatusCheck{Reference: reference, Value: i, Meaning: credential.MeaningMessage, CheckedAt: fixture.Now}
						}
						return outcomes, nil
					}}}
					w, err := wallet.New(o)
					if err != nil {
						t.Fatal(err)
					}
					event, err := w.Credentials().Import(t.Context(), raw, format.ID())
					if port == "returns changed mapping" {
						if !errors.Is(err, wallet.ErrConfig) {
							t.Fatalf("changed reference error = %v; want ErrConfig", err)
						}
						records, err := o.Repository.List(t.Context())
						if err != nil || len(records) != 0 {
							t.Fatalf("refused import stored records: %+v, %v", records, err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					stored, err := o.Repository.Get(t.Context(), event.ID)
					if err != nil {
						t.Fatal(err)
					}
					if len(stored.StatusChecks) != len(want) {
						t.Fatalf("stored statuses = %+v; references differing only in Messages must stay distinct", stored.StatusChecks)
					}
					for i, status := range stored.StatusChecks {
						if !reflect.DeepEqual(status.Reference.Messages, want[i]) || status.Value != i {
							t.Fatalf("stored status %d = %+v", i, status)
						}
					}
					listed, err := w.Credentials().List(t.Context())
					if err != nil || len(listed) != 1 {
						t.Fatalf("List after import = %+v, %v", listed, err)
					}
					for i, reference := range listed[0].ParsedCredential().StatusReferences {
						if !reflect.DeepEqual(reference.Messages, want[i]) {
							t.Fatalf("listed mapping %d = %+v", i, reference.Messages)
						}
					}
					if _, _, err := w.Credentials().RefreshStatus(t.Context()); err != nil {
						t.Fatal(err)
					}
					if calls != 2 {
						t.Fatalf("resolver calls = %d; want import and stored refresh", calls)
					}
				})
			}
		}
	}
}

func TestBSLEntryFormatRules(t *testing.T) {
	ldp := ldpvc.Format{}
	entry := func(fields map[string]any) map[string]any {
		value := map[string]any{"type": "BitstringStatusListEntry", "statusPurpose": "message", "statusListIndex": "7", "statusListCredential": "https://issuer.example/status", "statusSize": 1, "statusMessage": []any{map[string]any{"status": "0x0", "message": "unset"}, map[string]any{"status": "0x1", "message": "set"}}}
		maps.Copy(value, fields)
		return value
	}
	messages := make([]any, 512)
	for i := range messages {
		messages[i] = map[string]any{"status": fmt.Sprintf("0x%x", i), "message": "status"}
	}
	type expectation struct {
		refused          bool
		references, size int
	}
	accepted := expectation{references: 1, size: 1}
	refused := expectation{refused: true}
	for _, row := range []struct {
		name     string
		input    any
		jwt, ldp expectation
	}{
		{"null status", nil, refused, expectation{}},
		{"leading zeros", entry(map[string]any{"statusListIndex": "007"}), accepted, accepted},
		{"empty index", entry(map[string]any{"statusListIndex": ""}), refused, refused},
		{"nondecimal index", entry(map[string]any{"statusListIndex": "+7"}), refused, refused},
		{"relative list", entry(map[string]any{"statusListCredential": "relative"}), refused, refused},
		{"relative id", entry(map[string]any{"id": "relative"}), refused, refused},
		{"id equals list", entry(map[string]any{"id": "https://issuer.example/status"}), refused, refused},
		{"non URI reference", entry(map[string]any{"statusReference": []any{"relative"}}), refused, refused},
		{"array type", entry(map[string]any{"type": []any{"BitstringStatusListEntry"}}), accepted, accepted},
		{"nine bit messages", entry(map[string]any{"statusSize": 9, "statusMessage": messages}), expectation{references: 1, size: 9}, expectation{references: 1, size: 9}},
		{"decimal status size", entry(map[string]any{"statusSize": json.Number("1.0")}), accepted, accepted},
		{"exponent status size", entry(map[string]any{"statusSize": json.Number("1e0")}), accepted, accepted},
	} {
		for _, format := range []struct {
			wallet.Format
			want expectation
		}{{jwtvc.Format{}, row.jwt}, {ldp, row.ldp}} {
			t.Run(format.ID()+"/"+row.name, func(t *testing.T) {
				var raw []byte
				if format.ID() == "jwt_vc_json" {
					raw = scenario.VCWithStatus(t, format.ID(), row.input)
				} else {
					raw = scenario.VCWithStatus(t, format.ID(), entry(nil))
					var doc map[string]any
					if err := json.Unmarshal(raw, &doc); err != nil {
						t.Fatal(err)
					}
					doc["credentialStatus"] = row.input
					var err error
					raw, err = json.Marshal(doc)
					if err != nil {
						t.Fatal(err)
					}
				}
				parsed, err := format.Parse(t.Context(), raw)
				if format.want.refused {
					if !errors.Is(err, credential.ErrRefused) {
						t.Fatalf("Parse error = %v; want refusal", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if len(parsed.StatusReferences) != format.want.references {
					t.Fatalf("references = %+v; want %d", parsed.StatusReferences, format.want.references)
				}
				if format.want.references > 0 {
					reference := parsed.StatusReferences[0]
					if reference.Index != 7 || reference.Size != format.want.size || len(reference.Messages) != 1<<format.want.size {
						t.Fatalf("reference = %+v; want index 7, size %d and complete messages", reference, format.want.size)
					}
				}
			})
		}
	}
}
