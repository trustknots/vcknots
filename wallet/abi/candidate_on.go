//go:build vcknots_admission_candidate

package abi

import (
	"context"
	"fmt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
)

// fixtureCandidate is the Repository revision used by tagged admission fixtures.
const fixtureCandidate = admissionCandidateWireVersion

// CandidateRevision is the candidate revision a fixture build opens.
const CandidateRevision = fixtureCandidate

// CandidateRepositoryHost serves repo at the candidate revision for fixtures
// that cross a real binding. ordinary answers the ordinary Repository calls
// for the repository it is given, which is repo, so one store owns every
// repository.* transaction. repo must also report the replay outcomes.
func CandidateRepositoryHost(repo storage.AdmissionRepository, ordinary func(storage.Repository) func(ctx context.Context, method string, input []byte) (any, error)) (HostFunc, error) {
	host, ok := repo.(hostRepository)
	if !ok {
		return nil, fmt.Errorf("%w: the repository reports no replay outcomes", wallet.ErrConfig)
	}
	return candidateHost(fixtureCandidate, host, func(r storage.Repository) ordinaryOutput { return ordinary(r) })
}

// NewCandidateRepository is the Repository proxy at the candidate revision,
// for fixtures that run the shared admission contract against a host.
func NewCandidateRepository(host HostFunc) (storage.AdmissionRepository, error) {
	return newAdmissionRepository(host, fixtureCandidate)
}

// ReferenceHost serves repo as a host's whole Repository at version: the
// ordinary revision, or the candidate revision when repo decides admissions
// and reports their replay outcomes. Every repository.* call reaches repo,
// so one store owns each transaction.
func ReferenceHost(repo storage.Repository, version string) (HostFunc, error) {
	switch version {
	case RepositoryWireVersion:
		return ordinaryHost(repo), nil
	case fixtureCandidate:
		host, ok := repo.(hostRepository)
		if !ok {
			return nil, fmt.Errorf("%w: the store decides no admission", credential.ErrSchema)
		}
		return candidateHost(version, host, ordinaryAnswer)
	default:
		return nil, fmt.Errorf("%w: repository_version %s is not served", credential.ErrSchema, version)
	}
}
