//go:build vcknots_admission_candidate

package architecture_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/reference"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

const architectureTags = "vcknots_admission_candidate"

func candidateConstructionCases() []constructionCase {
	return []constructionCase{
		{kind: "service", newValue: func(t *testing.T) any {
			t.Helper()
			table := reference.NewTable(nil)
			raw, err := table.Call(t.Context(), 0, "reference.open", []byte(`{"input":{"repository_version":"1.0.0","store":{"kind":"memory"},"writer_generation":0,"clock":{"kind":"host"}}}`))
			var reply abi.Response
			if err != nil {
				t.Fatal(err)
			}
			if err := abi.Unmarshal(raw, &reply); err != nil || reply.Error != nil {
				t.Fatalf("reference.open: %s, %v", raw, err)
			}
			var handle struct {
				Reference uint64 `json:"reference"`
			}
			if err := abi.Unmarshal(reply.Output, &handle); err != nil || handle.Reference == 0 {
				t.Fatalf("reference handle: %s, %v", reply.Output, err)
			}
			t.Cleanup(func() {
				raw, err := table.Call(context.Background(), handle.Reference, "reference.release", []byte(`{"input":{}}`))
				if err != nil {
					t.Error(err)
					return
				}
				var reply abi.Response
				if err := abi.Unmarshal(raw, &reply); err != nil || reply.Error != nil {
					t.Errorf("reference.release: %s, %v", raw, err)
				}
			})
			return table
		}},
		{kind: "service", newValue: func(t *testing.T) any {
			t.Helper()
			path := filepath.Join(t.TempDir(), "candidate.db")
			created, err := bolt.CreateCandidate(t.Context(), path, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			if err := created.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := bolt.OpenCandidate(t.Context(), path, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := reopened.Close(); err != nil {
					t.Error(err)
				}
			})
			if namespace, err := reopened.AdmissionNamespace(t.Context()); err != nil || namespace == "" {
				t.Fatalf("AdmissionNamespace: %q, %v", namespace, err)
			}
			return reopened
		}},
	}
}
