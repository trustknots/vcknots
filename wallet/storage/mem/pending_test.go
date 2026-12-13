package mem

import (
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

func TestPendingIssuanceEnds(t *testing.T) { repotest.TestPendingIssuanceEnds(t, New()) }

// endOnlyRow is a terminal row as earlier releases stored it: its holder
// work is recorded only on the end, never in the shared key queue.
const endOnlyRow = `{"id":"ended","mode":"fail","state":"failed","dataset":"historical","credential_ids":[],"by_user":false,"failure":"observed_failure","holder_keys":["holder"],"grant_keys":["retired"]}`

func TestPendingIssuanceEndsStoredRows(t *testing.T) {
	t.Run("an earlier end-only row is listed without a backfill", func(t *testing.T) {
		r := New()
		r.ends = map[issuance.ID][]byte{"ended": []byte(endOnlyRow)}
		before := memInventory(t, r)
		ids, err := r.ListPendingIssuanceEnds(t.Context())
		if err != nil || !slices.Equal(ids, []issuance.ID{"ended"}) {
			t.Fatalf("ListPendingIssuanceEnds = %q, %v; want the end-only row", ids, err)
		}
		if after := memInventory(t, r); string(before) != string(after) {
			t.Fatal("listing changed stored facts")
		}
	})
	for name, raw := range map[string]string{
		"undecodable row":     `{`,
		"row naming another":  `{"id":"other","mode":"fail","state":"failed","dataset":"historical","credential_ids":[],"by_user":false,"failure":"observed_failure","holder_keys":["holder"],"grant_keys":[]}`,
		"row without holders": `{"id":"ended","mode":"fail","state":"failed","dataset":"historical","credential_ids":[],"by_user":false,"failure":"observed_failure","grant_keys":[]}`,
	} {
		t.Run(name+" supplies no IDs", func(t *testing.T) {
			r := New()
			r.ends = map[issuance.ID][]byte{"ended": []byte(raw), "pending": []byte(`{"id":"pending","mode":"fail","state":"failed","dataset":"d","credential_ids":[],"by_user":false,"failure":"observed_failure","holder_keys":["k"],"grant_keys":[]}`)}
			ids, err := r.ListPendingIssuanceEnds(t.Context())
			if ids != nil || !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("ListPendingIssuanceEnds = %q, %v; want no IDs and ErrSchema", ids, err)
			}
		})
	}
}
