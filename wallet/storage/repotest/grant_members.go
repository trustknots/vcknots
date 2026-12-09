package repotest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage"
)

// GrantMembersRead is a Repository's one-state read of a Dataset's grant and
// the records of every Dataset the grant names, in credential ID order.
type GrantMembersRead func(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)

// grantMembers is one answer of a GrantMembersRead.
type grantMembers struct {
	Grant   storage.Grant
	Records []credential.Record
	OK      bool
}

// String names the grant version and each record's ID and version.
func (g grantMembers) String() string {
	if !g.OK {
		return "no grant"
	}
	out := fmt.Sprintf("grant %s@%d %q:", g.Grant.ID, g.Grant.Version, g.Grant.Value)
	for _, record := range g.Records {
		out += fmt.Sprintf(" %s@%d", id(record), record.Version)
	}
	return out
}

// splitGrantMembers answers from LookupGrant and List. It is the reference
// only while no write runs.
func splitGrantMembers(ctx context.Context, repo storage.Repository, dataset credential.DatasetID) (grantMembers, error) {
	grant, ok, err := repo.LookupGrant(ctx, dataset)
	if err != nil || !ok {
		return grantMembers{}, err
	}
	all, err := repo.List(ctx)
	if err != nil {
		return grantMembers{}, err
	}
	records := []credential.Record{}
	for _, record := range all {
		if slices.Contains(grant.Datasets, record.Dataset) {
			records = append(records, record)
		}
	}
	return grantMembers{grant, records, true}, nil
}

// TestGrantMembers checks read's arguments, errors, ownership and order
// against repo's LookupGrant and List.
func TestGrantMembers(t *testing.T, repo storage.Repository, read GrantMembersRead) {
	ctx := t.Context()
	a, b, sibling, other := fixture(t, "a"), fixture(t, "b"), fixture(t, "sibling"), fixture(t, "other")
	b.Dataset += "-b"
	sibling.Dataset = b.Dataset
	other.Dataset += "-other"
	if _, _, ok, err := read(ctx, a.Dataset); ok || err != nil {
		t.Fatalf("absent grant: %t, %v", ok, err)
	}
	write := storage.GrantWrite{ID: t.Name() + "-grant", Value: []byte("token")}
	write.JoinVersion = add(t, repo, []credential.Record{a}, write)
	add(t, repo, []credential.Record{b, sibling}, write)
	add(t, repo, []credential.Record{other}, storage.GrantWrite{ID: t.Name() + "-other", Value: []byte("other")})

	for _, dataset := range []credential.DatasetID{a.Dataset, b.Dataset} {
		want, err := splitGrantMembers(ctx, repo, dataset)
		if err != nil {
			t.Fatal(err)
		}
		grant, records, ok, err := read(ctx, dataset)
		if got := (grantMembers{grant, records, ok}); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("read(%s) = %v, %v; want %v", dataset, got, err, want)
		}
		if len(records) != 3 || !slices.IsSortedFunc(records, func(x, y credential.Record) int { return cmp.Compare(id(x), id(y)) }) {
			t.Fatalf("read(%s) returned %d records out of credential ID order", dataset, len(records))
		}
	}

	grant, records, _, err := read(ctx, a.Dataset)
	if err != nil {
		t.Fatal(err)
	}
	// Copies taken before the mutation stay independent of any alias.
	value, datasets := string(grant.Value), slices.Clone(grant.Datasets)
	raw, name := string(records[0].Raw), records[0].Issuance.Display[0].Name
	grant.Value[0], grant.Datasets[0] = 'X', "caller-mutation"
	records[0].Raw[0], records[0].Issuance.Display[0].Name = 'X', "caller-mutation"
	fresh, freshRecords, _, err := read(ctx, a.Dataset)
	if err != nil || string(fresh.Value) != value || !slices.Equal(fresh.Datasets, datasets) ||
		string(freshRecords[0].Raw) != raw || freshRecords[0].Issuance.Display[0].Name != name {
		t.Fatal("returned values alias the Repository", err)
	}

	// A write between the two reads of LookupGrant and List pairs the
	// earlier grant with later members: the check must refuse that pair and
	// accept the one-state read after the same write.
	before, err := splitGrantMembers(ctx, repo, a.Dataset)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: before.Grant.ID, Expect: before.Grant.Version, ExpectDatasets: before.Grant.Datasets, Value: []byte("rotated")}); err != nil {
		t.Fatal(err)
	}
	member := record(t, repo, sibling)
	member.Issuance.Display = []credential.Display{{Name: "Revised"}}
	if _, err := repo.Put(ctx, member, member.Version); err != nil {
		t.Fatal(err)
	}
	after, err := splitGrantMembers(ctx, repo, a.Dataset)
	if err != nil {
		t.Fatal(err)
	}
	states := []grantMembers{before, after}
	if n, ok := committedInOrder([]grantMembersObservation{{grantMembers{before.Grant, after.Records, true}, 0, 1}}, states); ok || n != 0 {
		t.Fatal("the committed-state check accepted an earlier grant with later members")
	}
	grant, records, ok, err := read(ctx, a.Dataset)
	if err != nil || !reflect.DeepEqual(grantMembers{grant, records, ok}, after) {
		t.Fatalf("read after the write = %v, %v; want %v", grantMembers{grant, records, ok}, err, after)
	}

	// Cancellation at any of a read's context polls, the last included,
	// returns no answer.
	baseline := &pollCancelContext{Context: ctx}
	if _, _, _, err := read(baseline, a.Dataset); err != nil {
		t.Fatal(err)
	}
	for limit := int32(1); limit <= baseline.polls.Load(); limit++ {
		stopped, cancel := context.WithCancel(ctx)
		poll := &pollCancelContext{Context: stopped, limit: limit, cancel: cancel}
		if grant, records, ok, err := read(poll, a.Dataset); ok || records != nil || grant.ID != "" || !errors.Is(err, porterr.ErrUnavailable) {
			t.Errorf("read cancelled at poll %d = %t, %v; want ErrUnavailable and no answer", limit, ok, err)
		}
		cancel()
	}

	for _, invalid := range []string{"", string([]byte{0xff})} {
		if _, _, ok, err := read(ctx, credential.DatasetID(invalid)); ok || !errors.Is(err, credential.ErrMalformed) {
			t.Errorf("read(%q) = %t, %v; want ErrMalformed", invalid, ok, err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, ok, err := read(cancelled, a.Dataset); ok || !errors.Is(err, porterr.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled read = %t, %v; want ErrUnavailable", ok, err)
	}
}

// GrantMembersOracle returns a Rapid property: under a generated schedule of
// record writes, grant rotations, additions and deletions, every answer of
// read, sequential or concurrent with the writes, equals the grant and
// members of one committed state within its read interval, and concurrent
// answers never go back to an earlier state. open returns the Repository
// and its read for one run. Each run uses its own names in a shared Repository.
func GrantMembersOracle(open func(*rapid.T) (storage.Repository, GrantMembersRead)) func(*rapid.T) {
	var runs atomic.Uint64
	return func(rt *rapid.T) {
		ctx := rt.Context()
		repo, read := open(rt)
		prefix := fmt.Sprintf("grant-members-oracle/%d", runs.Add(1))
		datasets := []credential.DatasetID{credential.DatasetID(prefix + "/d0"), credential.DatasetID(prefix + "/d1"), credential.DatasetID(prefix + "/unrelated")}
		newRecord := func(dataset credential.DatasetID, suffix string) credential.Record {
			record, err := namedFixture(string(dataset), suffix)
			if err != nil {
				rt.Fatal(err)
			}
			return record
		}
		mustAdd := func(records []credential.Record, write storage.GrantWrite) uint64 {
			version, err := repo.Add(ctx, records, write, "")
			if err != nil {
				rt.Fatal(err)
			}
			return version
		}
		write := storage.GrantWrite{ID: prefix + "/grant", Value: []byte("v0")}
		write.JoinVersion = mustAdd([]credential.Record{newRecord(datasets[0], "/0")}, write)
		mustAdd([]credential.Record{newRecord(datasets[1], "/0")}, write)
		mustAdd([]credential.Record{newRecord(datasets[2], "/0")}, storage.GrantWrite{})
		live := map[credential.ID]credential.DatasetID{}
		for _, dataset := range datasets {
			live[id(newRecord(dataset, "/0"))] = dataset
		}

		var started, completed atomic.Uint64
		var states []grantMembers
		capture := func() {
			state, err := splitGrantMembers(ctx, repo, datasets[0])
			if err != nil {
				rt.Fatal(err)
			}
			states = append(states, state)
			grant, records, ok, err := read(ctx, datasets[0])
			if got := (grantMembers{grant, records, ok}); err != nil || !reflect.DeepEqual(got, state) {
				rt.Fatalf("read after write %d = %v, %v; want %v", len(states)-1, got, err, state)
			}
		}
		capture()

		done := make(chan struct{})
		var seen []grantMembersObservation
		var reader sync.WaitGroup
		var readErr error
		observe := func() bool {
			low := int(completed.Load())
			grant, records, ok, err := read(ctx, datasets[0])
			high := int(started.Load())
			if err != nil {
				readErr = err
				return false
			}
			seen = append(seen, grantMembersObservation{grantMembers{grant, records, ok}, low, high})
			return true
		}
		first := make(chan struct{})
		reader.Go(func() {
			ok := observe()
			close(first)
			if !ok {
				return
			}
		reading:
			for range concurrentReads {
				select {
				case <-done:
					break reading
				default:
				}
				if !observe() {
					return
				}
			}
			<-done
			observe()
		})
		stop := sync.OnceFunc(func() {
			close(done)
			reader.Wait()
		})
		defer stop()
		<-first

		steps := rapid.IntRange(1, 12).Draw(rt, "steps")
		// The first rotation guarantees a changed projection between the two rendezvous reads.
		for step := range steps + 1 {
			op := "rotate"
			if step > 0 {
				op = rapid.SampledFrom([]string{"put", "rotate", "add", "delete"}).Draw(rt, "op")
			}
			ids := slices.Sorted(func(yield func(credential.ID) bool) {
				for id := range live {
					if !yield(id) {
						return
					}
				}
			})
			switch op {
			case "put":
				target := rapid.SampledFrom(ids).Draw(rt, "put")
				record, err := repo.Get(ctx, target)
				if err != nil {
					rt.Fatal(err)
				}
				record.Issuance.Display = []credential.Display{{Name: fmt.Sprintf("title %d", step)}}
				started.Add(1)
				if _, err := repo.Put(ctx, record, record.Version); err != nil {
					rt.Fatal(err)
				}
			case "rotate":
				grant, ok, err := repo.LookupGrant(ctx, datasets[0])
				if err != nil {
					rt.Fatal(err)
				}
				if !ok {
					continue
				}
				started.Add(1)
				if _, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: grant.ID, Expect: grant.Version, ExpectDatasets: grant.Datasets, Value: fmt.Appendf(nil, "v%d", step+1)}); err != nil {
					rt.Fatal(err)
				}
			case "add":
				dataset := rapid.SampledFrom(datasets).Draw(rt, "add")
				record := newRecord(dataset, fmt.Sprintf("/%d", step+1))
				reference := storage.GrantWrite{}
				if grant, ok, err := repo.LookupGrant(ctx, dataset); err != nil {
					rt.Fatal(err)
				} else if ok {
					reference = storage.GrantWrite{ID: grant.ID, Expect: grant.Version, ReferenceOnly: true}
				}
				started.Add(1)
				mustAdd([]credential.Record{record}, reference)
				live[id(record)] = dataset
			case "delete":
				target := rapid.SampledFrom(ids).Draw(rt, "delete")
				record, err := repo.Get(ctx, target)
				if err != nil {
					rt.Fatal(err)
				}
				started.Add(1)
				if err := repo.Delete(ctx, target, record.AddedVersion); err != nil {
					rt.Fatal(err)
				}
				delete(live, target)
			}
			completed.Add(1)
			capture()
			if len(live) == 0 {
				break
			}
		}
		stop()
		if readErr != nil {
			rt.Fatal(readErr)
		}
		if reflect.DeepEqual(states[0], states[len(states)-1]) {
			rt.Fatal("the first and last reads did not bracket a changed projection")
		}
		if n, ok := committedInOrder(seen, states); !ok {
			got := seen[n]
			rt.Fatalf("concurrent read %d = %v matches no committed state in [%d, %d] at or after the previous one", n, got.answer, got.low, got.high)
		}
	}
}

// concurrentReads caps the reads between the first and last observations.
const concurrentReads = 16

// The fences bracket the call conservatively around writes, including writes
// that start before the upper sample but have yet to commit.
type grantMembersObservation struct {
	answer    grantMembers
	low, high int
}

func committedInOrder(seen []grantMembersObservation, states []grantMembers) (int, bool) {
	at := 0
	for n, got := range seen {
		at = max(at, got.low)
		for at <= got.high && !reflect.DeepEqual(got.answer, states[at]) {
			at++
		}
		if at > got.high {
			return n, false
		}
	}
	return 0, true
}
