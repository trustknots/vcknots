package mem

import (
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

func TestGrantMembers(t *testing.T) {
	repo := New()
	repotest.TestGrantMembers(t, repo, repo.LookupGrantMembers)
}

func TestGrantMembersProperty(t *testing.T) {
	rapid.Check(t, repotest.GrantMembersOracle(func(*rapid.T) (storage.Repository, repotest.GrantMembersRead) {
		repo := New()
		return repo, repo.LookupGrantMembers
	}))
}
