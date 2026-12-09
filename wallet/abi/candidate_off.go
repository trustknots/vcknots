//go:build !vcknots_admission_candidate

package abi

import (
	"fmt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
)

// fixtureCandidate is zero: an ordinary build opens only RepositoryWireVersion
// and has no candidate operation.
const fixtureCandidate = 0

// candidateOpEntries is empty: an ordinary build compiles no candidate
// operation.
var candidateOpEntries = map[string]opEntry{}

func candidateRepository(HostFunc, int) (wallet.Repository, error) {
	return nil, fmt.Errorf("%w: repository_version %d required", credential.ErrSchema, RepositoryWireVersion)
}

func (*OpTable) candidateEntry(string) (opEntry, bool) { return opEntry{}, false }

func (*OpTable) decodeOpen(data []byte) (opOpenInput, error) {
	var in opOpenInput
	err := Unmarshal(data, &in)
	return in, err
}
