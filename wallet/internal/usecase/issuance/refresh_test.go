package issuance_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	issuanceusecase "github.com/trustknots/vcknots/wallet/internal/usecase/issuance"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"pgregory.net/rapid"
)

func TestIssuanceRepositoryDoesNotDiscoverKeyCleanup(t *testing.T) {
	port := reflect.TypeFor[issuanceusecase.Repository]()
	for _, method := range []string{"ListPendingKeyDeletions", "ListKeyReleases", "ListPendingIssuanceEnds", "AcknowledgeKeyDeletion", "RetireUnallocatedKey"} {
		if _, ok := port.MethodByName(method); ok {
			t.Errorf("issuance Repository requires %s", method)
		}
	}
}

type unchangedGrantRepository struct {
	issuanceusecase.Repository
}

func (unchangedGrantRepository) PutGrant(_ context.Context, update storage.GrantUpdate) (uint64, error) {
	return update.Expect, nil
}

func TestPutRefreshGrantRejectsUnchangedAcknowledgement(t *testing.T) {
	is, err := issuance.Begin("issuance", "https://issuer.example", []string{"type"}, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	rec := is.Record()
	rec.Refresh = &issuance.RefreshContext{Dataset: "dataset", GrantID: "grant", Version: 7}
	is, err = issuance.Restore(rec)
	if err != nil {
		t.Fatal(err)
	}
	service := issuanceusecase.Service{Repository: unchangedGrantRepository{}}
	version, err := service.PutRefreshGrant(t.Context(), is, storage.GrantUpdate{
		ID: "grant", Expect: 7, ExpectDatasets: []credential.DatasetID{"dataset"}, Value: []byte("candidate"),
	})
	if version != 7 || !errors.Is(err, issuance.ErrMalformed) {
		t.Errorf("PutRefreshGrant = (%d, %v), want (7, ErrMalformed)", version, err)
	}
	if !reflect.DeepEqual(rec, is.Record()) {
		t.Error("invalid acknowledgement changed the Issuance")
	}
}

var (
	errReplyLost = errors.New("write reply lost")
	errReadFails = errors.New("read fails")
)

type reconcileRepository struct {
	issuanceusecase.Repository
	put     error
	puts    int
	grants  map[credential.DatasetID]storage.Grant
	readErr error
}

func (r *reconcileRepository) PutGrant(context.Context, storage.GrantUpdate) (uint64, error) {
	r.puts++
	return 0, r.put
}

func (r *reconcileRepository) LookupGrant(_ context.Context, dataset credential.DatasetID) (storage.Grant, bool, error) {
	if r.readErr != nil {
		return storage.Grant{}, false, r.readErr
	}
	grant, ok := r.grants[dataset]
	return grant, ok, nil
}

func isForeign(state string) bool { return state != "original" && state != "committed" }

func refreshIssuance(t interface{ Fatal(...any) }, grant storage.Grant) *issuance.Issuance {
	is, err := issuance.Begin("issuance", "https://issuer.example", []string{"type"}, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	rec := is.Record()
	rec.Refresh = &issuance.RefreshContext{Dataset: grant.Datasets[0], GrantID: grant.ID, Version: grant.Version}
	is, err = issuance.Restore(rec)
	if err != nil {
		t.Fatal(err)
	}
	return is
}

// Every original member decides a lost write: all original keeps the cause, one committed
// candidate version is adopted, and anything else is a conflict that also keeps the cause.
func TestPutRefreshGrantWithReconciliationProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		size := rapid.IntRange(1, 4).Draw(t, "members")
		datasets := make([]credential.DatasetID, size)
		for n := range datasets {
			datasets[n] = credential.DatasetID(fmt.Sprintf("dataset-%d", n))
		}
		original := storage.Grant{ID: "grant", KeyID: "dpop", ClientInstanceKeyID: "instance", Datasets: datasets, Value: []byte("original"), Version: 7}
		candidate := storage.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: slices.Clone(datasets), Value: []byte("candidate")}
		cause := rapid.SampledFrom([]error{errReplyLost, context.Canceled, storage.ErrConflict}).Draw(t, "cause")
		repo := &reconcileRepository{put: cause, grants: map[credential.DatasetID]storage.Grant{}}
		var originals, committed, foreign int
		versions := map[uint64]bool{}
		// Foreign runs put one foreign member among committed ones, so each check stands alone.
		var states []string
		if rapid.Bool().Draw(t, "foreign") {
			kind := rapid.SampledFrom([]string{"absent", "owner", "key", "instance", "value", "members", "stale"}).Draw(t, "foreign kind")
			states = slices.Repeat([]string{"committed"}, size)
			states[rapid.IntRange(0, size-1).Draw(t, "foreign member")] = kind
		} else {
			for range size {
				states = append(states, rapid.SampledFrom([]string{"original", "committed"}).Draw(t, "state"))
			}
		}
		for n, member := range datasets {
			current := original
			current.Datasets = slices.Clone(datasets)
			slices.Reverse(current.Datasets)
			switch state := states[n]; state {
			case "original":
				originals++
			case "committed":
				committed++
				current.Value, current.Version = candidate.Value, 8
				if !slices.ContainsFunc(states, isForeign) {
					current.Version = rapid.Uint64Range(8, 9).Draw(t, "version")
				}
				versions[current.Version] = true
			case "absent":
				foreign++
				continue
			default:
				foreign++
				current.Value, current.Version = candidate.Value, 8
				switch state {
				case "owner":
					current.ID = "another"
				case "key":
					current.KeyID = "another"
				case "instance":
					current.ClientInstanceKeyID = ""
				case "value":
					current.Value = []byte("later")
				case "members":
					current.Datasets = current.Datasets[1:]
				case "stale":
					current.Version = 7
				}
			}
			repo.grants[member] = current
		}
		if rapid.Bool().Draw(t, "read fails") {
			repo.readErr = errReadFails
		}
		is := refreshIssuance(t, original)
		before := is.Record()
		version, err := issuanceusecase.Service{Repository: repo}.PutRefreshGrantWithReconciliation(context.Background(), is, original, candidate)
		if !errors.Is(err, cause) && err != nil {
			t.Fatalf("lost cause %v: %v", cause, err)
		}
		switch {
		case repo.readErr != nil:
			if !errors.Is(err, errReadFails) {
				t.Fatalf("read failure = %v", err)
			}
		case foreign == 0 && committed == 0:
			if err == nil || errors.Is(err, storage.ErrConflict) != errors.Is(cause, storage.ErrConflict) {
				t.Fatalf("all original = %v", err)
			}
		case foreign == 0 && originals == 0 && len(versions) == 1:
			if err != nil || !versions[version] || is.Record().Refresh.Version != version {
				t.Fatalf("committed = (%d, %v), refresh %+v", version, err, is.Record().Refresh)
			}
			return
		default:
			if !errors.Is(err, storage.ErrConflict) {
				t.Fatalf("mixed or foreign = %v", err)
			}
		}
		if version != 0 || !reflect.DeepEqual(before, is.Record()) {
			t.Fatalf("failed commit returned %d or changed the Issuance", version)
		}
	})
}

func TestPutRefreshGrantWithReconciliationRefusesForeignIdentity(t *testing.T) {
	original := storage.Grant{ID: "grant", KeyID: "dpop", Datasets: []credential.DatasetID{"a", "b"}, Value: []byte("original"), Version: 7}
	for name, change := range map[string]func(*storage.Grant, *storage.GrantUpdate){
		"original ID":       func(g *storage.Grant, _ *storage.GrantUpdate) { g.ID = "another" },
		"original version":  func(g *storage.Grant, _ *storage.GrantUpdate) { g.Version = 6 },
		"original members":  func(g *storage.Grant, _ *storage.GrantUpdate) { g.Datasets = []credential.DatasetID{"a"} },
		"candidate ID":      func(_ *storage.Grant, u *storage.GrantUpdate) { u.ID = "another" },
		"candidate version": func(_ *storage.Grant, u *storage.GrantUpdate) { u.Expect = 6 },
		"candidate members": func(_ *storage.Grant, u *storage.GrantUpdate) { u.ExpectDatasets = []credential.DatasetID{"a"} },
	} {
		t.Run(name, func(t *testing.T) {
			is := refreshIssuance(t, original)
			before := is.Record()
			g, u := original, storage.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: original.Datasets, Value: []byte("candidate")}
			change(&g, &u)
			repo := &reconcileRepository{put: errReplyLost}
			version, err := issuanceusecase.Service{Repository: repo}.PutRefreshGrantWithReconciliation(t.Context(), is, g, u)
			if version != 0 || !errors.Is(err, issuance.ErrMalformed) || repo.puts != 0 || !reflect.DeepEqual(before, is.Record()) {
				t.Fatalf("PutRefreshGrantWithReconciliation = (%d, %v) after %d writes", version, err, repo.puts)
			}
		})
	}
}
