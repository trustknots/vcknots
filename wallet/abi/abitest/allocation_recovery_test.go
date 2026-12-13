package abitest

import (
	"context"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/key/keytest"
)

// The recovery kit's journal stands in for a host's durable key store in
// bindings that cannot reach the conformance example's store, so it must
// meet the same contracts that store meets.
func journalStore(t *testing.T) key.AllocatingStore {
	t.Helper()
	h := recoveryHost{keys: keyjournal.New(filepath.Join(t.TempDir(), "keys.json"))}
	return abi.NewKeyStore(func(ctx context.Context, method string, data []byte) ([]byte, error) {
		return h.journalCall(ctx, method, data)
	})
}

func TestJournalStore(t *testing.T) { keytest.TestStore(t, journalStore(t)) }

func TestJournalAllocator(t *testing.T) { keytest.TestAllocator(t, journalStore(t)) }

func TestJournalAllocationsProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) { keytest.TraceAllocations(rt, journalStore(t)) })
}
