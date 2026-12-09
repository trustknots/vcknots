package keytest

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
)

// allocations numbers AllocationIDs so that runs sharing a Store never meet.
var allocations atomic.Int64

func newAllocationID() key.AllocationID {
	return key.AllocationID(fmt.Sprintf("keytest-allocation-%d", allocations.Add(1)))
}

// AllocatingStore is a key.Store that is also a key.Allocator.
type AllocatingStore = key.AllocatingStore

// TestAllocator tests s against the key.Allocator contract. Keys that s.Generate
// creates stand for every key that no allocation owns.
func TestAllocator(t *testing.T, s AllocatingStore) {
	t.Helper()
	algs, err := s.Algorithms(t.Context())
	if err != nil || len(algs) == 0 {
		t.Fatalf("Algorithms = %v, %v; want at least one", algs, err)
	}
	spec := key.Spec{Algorithm: algs[0], Count: 2, Use: key.UseCredentialBinding}

	t.Run("invalid input", func(t *testing.T) {
		id := newAllocationID()
		for name, sp := range map[string]key.Spec{
			"Count 0": {Algorithm: algs[0], Use: key.UseCredentialBinding},
			"Use 0":   {Algorithm: algs[0], Count: 1},
		} {
			refs, err := s.Allocate(t.Context(), id, sp)
			checkRefused(t, name, refs, err, callerFault)
		}
		refs, err := s.Allocate(t.Context(), "", spec)
		checkRefused(t, "empty AllocationID", refs, err, callerFault)
		if err := s.Release(t.Context(), ""); !callerFault(err) {
			t.Errorf("Release of an empty AllocationID: %v; want the caller's fault", err)
		}
		for _, pair := range [][2]string{{"", "key"}, {string(id), ""}} {
			if err := s.Retire(t.Context(), key.AllocationID(pair[0]), pair[1]); !callerFault(err) {
				t.Errorf("Retire %q of %q: %v; want the caller's fault", pair[1], pair[0], err)
			}
		}
		// A refused call holds nothing, so a later Spec does not conflict.
		checkBatch(t, s, spec, allocate(t, s, id, spec))
	})

	t.Run("retry returns the batch", func(t *testing.T) {
		id := newAllocationID()
		first := allocate(t, s, id, spec)
		checkBatch(t, s, spec, first)
		want := slices.Clone(first)
		for range 2 {
			first[0] = key.Ref{}
			if first = allocate(t, s, id, spec); !sameRefs(first, want) {
				t.Fatalf("retried Allocate = %v, want %v; a caller's edit of its copy must not change the batch", refIDs(first), refIDs(want))
			}
		}
	})

	t.Run("conflicting Spec", func(t *testing.T) {
		id := newAllocationID()
		batch := allocate(t, s, id, spec)
		for name, changed := range changes(spec, algs) {
			refs, err := s.Allocate(t.Context(), id, changed)
			checkRefused(t, "Allocate with another "+name, refs, err, callerFault)
		}
		if again := allocate(t, s, id, spec); !sameRefs(again, batch) {
			t.Errorf("Allocate after a conflict = %v, want %v", refIDs(again), refIDs(batch))
		}
		checkSigns(t, s, batch)
	})

	t.Run("Delete refuses allocated keys", func(t *testing.T) {
		id := newAllocationID()
		batch := allocate(t, s, id, spec)
		unowned := generate(t, s, spec)
		for _, ids := range [][]string{{batch[0].ID}, {unowned[0].ID, batch[1].ID}} {
			if err := s.Delete(t.Context(), ids...); err == nil {
				t.Errorf("Delete %v succeeded; want it refused because an allocation owns a key", ids)
			}
		}
		checkSigns(t, s, unowned)
		if again := allocate(t, s, id, spec); !sameRefs(again, batch) {
			t.Fatalf("Allocate after a refused Delete = %v, want %v", refIDs(again), refIDs(batch))
		}
		checkSigns(t, s, batch)
	})

	t.Run("Release after delivery", func(t *testing.T) {
		id, kept := newAllocationID(), newAllocationID()
		batch, other := allocate(t, s, id, spec), allocate(t, s, kept, spec)
		unowned := generate(t, s, spec)
		for range 2 {
			if err := s.Release(t.Context(), id); err != nil {
				t.Fatalf("Release: %v", err)
			}
		}
		checkInvalidated(t, s, batch)
		checkSigns(t, s, other)
		checkSigns(t, s, unowned)
		refs, err := s.Allocate(t.Context(), id, spec)
		checkRefused(t, "Allocate after Release", refs, err, released)
	})

	t.Run("Release before any Allocate", func(t *testing.T) {
		id := newAllocationID()
		if err := s.Release(t.Context(), id); err != nil {
			t.Fatalf("Release: %v", err)
		}
		for name, sp := range changes(spec, algs) {
			refs, err := s.Allocate(t.Context(), id, sp)
			checkRefused(t, "Allocate after Release, another "+name, refs, err, released)
		}
	})

	t.Run("Retire one member", func(t *testing.T) {
		id, other := newAllocationID(), newAllocationID()
		batch, kept := allocate(t, s, id, spec), allocate(t, s, other, spec)
		unowned := generate(t, s, spec)
		for name, pair := range map[string]struct {
			id  key.AllocationID
			key string
		}{
			"another allocation's key": {id, kept[0].ID},
			"a key no allocation owns": {id, unowned[0].ID},
			"an unknown allocation":    {newAllocationID(), batch[0].ID},
		} {
			if err := s.Retire(t.Context(), pair.id, pair.key); !callerFault(err) {
				t.Errorf("Retire of %s: %v; want the caller's fault", name, err)
			}
		}
		checkSigns(t, s, slices.Concat(batch, kept, unowned))
		for range 2 {
			if err := s.Retire(t.Context(), id, batch[0].ID); err != nil {
				t.Fatalf("Retire: %v", err)
			}
		}
		checkInvalidated(t, s, batch[:1])
		checkSigns(t, s, slices.Concat(batch[1:], kept, unowned))
		if err := s.Release(t.Context(), id); !callerFault(err) {
			t.Errorf("late Release after Retire: %v; want the caller's fault", err)
		}
		checkSigns(t, s, slices.Concat(batch[1:], kept, unowned))
		refs, err := s.Allocate(t.Context(), id, spec)
		checkRefused(t, "Allocate after Retire", refs, err, released)
		if err := s.Retire(t.Context(), id, batch[1].ID); err != nil {
			t.Fatalf("Retire of the last member: %v", err)
		}
		checkInvalidated(t, s, batch)
		checkSigns(t, s, slices.Concat(kept, unowned))
	})

	t.Run("parallel retry", func(t *testing.T) {
		id := newAllocationID()
		batches := parallel(8, func() ([]key.Ref, error) { return s.Allocate(t.Context(), id, spec) })
		for _, b := range batches {
			if b.err != nil || !sameRefs(b.refs, batches[0].refs) {
				t.Fatalf("parallel Allocate = %v, %v; want one batch for every caller", refIDs(b.refs), b.err)
			}
		}
		checkBatch(t, s, spec, batches[0].refs)
	})

	t.Run("parallel retry and Release", func(t *testing.T) {
		for range 4 {
			id := newAllocationID()
			results := parallel(8, func() ([]key.Ref, error) { return s.Allocate(t.Context(), id, spec) },
				func() ([]key.Ref, error) { return nil, s.Release(t.Context(), id) })
			if err := results[len(results)-1].err; err != nil {
				t.Fatalf("Release: %v", err)
			}
			var delivered []key.Ref
			for _, r := range results[:len(results)-1] {
				if r.err != nil {
					checkRefused(t, "Allocate racing Release", r.refs, r.err, released)
					continue
				}
				if delivered != nil && !sameRefs(delivered, r.refs) {
					t.Fatalf("Allocate returned %v and %v for one id", refIDs(delivered), refIDs(r.refs))
				}
				delivered = r.refs
				checkInvalidated(t, s, r.refs)
			}
		}
	})
}

// changes returns spec with one field changed, for each field a Spec has.
func changes(spec key.Spec, algs []key.Algorithm) map[string]key.Spec {
	out := map[string]key.Spec{}
	for _, alg := range algs {
		if alg != spec.Algorithm {
			changed := spec
			changed.Algorithm = alg
			out["Algorithm"] = changed
			break
		}
	}
	count, use, storage, auth := spec, spec, spec, spec
	count.Count++
	use.Use = key.UseDPoP
	if spec.Use == key.UseDPoP {
		use.Use = key.UseCredentialBinding
	}
	storage.Storage = append(slices.Clone(spec.Storage), "iso_18045_high")
	auth.UserAuthentication = append(slices.Clone(spec.UserAuthentication), "iso_18045_high")
	out["Count"], out["Use"], out["key_storage"], out["user_authentication"] = count, use, storage, auth
	return out
}

// modelAllocation is the reference state of one AllocationID.
type modelAllocation struct {
	spec     key.Spec
	refs     []key.Ref
	released bool
	retired  map[string]bool
}

// TraceAllocations runs random Allocate, Release, Retire and Delete calls on a few
// ids and checks every reply and every key against a reference model after
// each call. Run it under rapid.Check next to TestAllocator.
func TraceAllocations(rt *rapid.T, s AllocatingStore) {
	ctx := rt.Context()
	algs, err := s.Algorithms(ctx)
	if err != nil || len(algs) == 0 {
		rt.Fatalf("Algorithms = %v, %v; want at least one", algs, err)
	}
	base := key.Spec{Algorithm: algs[0], Count: 1, Use: key.UseCredentialBinding}
	specs := []key.Spec{base}
	for _, changed := range changes(base, algs) {
		specs = append(specs, changed)
	}
	// Map order varies, so sort: a drawn index must name the same Spec in every run.
	slices.SortFunc(specs, func(a, b key.Spec) int {
		return bytes.Compare(fmt.Appendf(nil, "%+v", a), fmt.Appendf(nil, "%+v", b))
	})
	ids := []key.AllocationID{newAllocationID(), newAllocationID(), newAllocationID()}
	model := map[key.AllocationID]*modelAllocation{}
	unowned, err := s.Generate(ctx, base)
	if err != nil {
		rt.Fatalf("Generate: %v", err)
	}
	unownedLive := true
	steps := rapid.IntRange(1, 16).Draw(rt, "steps")
	for range steps {
		id := ids[rapid.IntRange(0, len(ids)-1).Draw(rt, "id")]
		m := model[id]
		switch rapid.SampledFrom([]string{"allocate", "release", "retire", "delete"}).Draw(rt, "call") {
		case "retire":
			if m == nil || len(m.refs) == 0 {
				if err := s.Retire(ctx, id, unowned[0].ID); !callerFault(err) {
					rt.Fatalf("Retire %s of a key %s did not create: %v; want the caller's fault", unowned[0].ID, id, err)
				}
				break
			}
			target := m.refs[rapid.IntRange(0, len(m.refs)-1).Draw(rt, "ref")]
			if err := s.Retire(ctx, id, target.ID); err != nil {
				rt.Fatalf("Retire %s of %s: %v", target.ID, id, err)
			}
			if m.retired == nil {
				m.retired = map[string]bool{}
			}
			m.retired[target.ID] = true
		case "release":
			if m != nil && len(m.retired) > 0 {
				if err := s.Release(ctx, id); !callerFault(err) {
					rt.Fatalf("Release %s after Retire: %v; want the caller's fault", id, err)
				}
				break
			}
			if err := s.Release(ctx, id); err != nil {
				rt.Fatalf("Release %s: %v", id, err)
			}
			if m == nil {
				m = &modelAllocation{}
				model[id] = m
			}
			m.released = true
		case "delete":
			if m == nil || len(m.refs) == 0 {
				if err := s.Delete(ctx, unowned[0].ID); err != nil {
					rt.Fatalf("Delete of a key no allocation owns: %v", err)
				}
				unownedLive = false
				break
			}
			target := m.refs[rapid.IntRange(0, len(m.refs)-1).Draw(rt, "ref")]
			err := s.Delete(ctx, target.ID)
			gone := m.released || m.retired[target.ID]
			if !gone && err == nil {
				rt.Fatalf("Delete %s of live allocation %s succeeded; want it refused", target.ID, id)
			} else if gone && err != nil {
				rt.Fatalf("Delete %s, absent after Release: %v", target.ID, err)
			}
		default:
			spec := specs[rapid.IntRange(0, len(specs)-1).Draw(rt, "spec")]
			refs, err := s.Allocate(ctx, id, spec)
			if err != nil && refs != nil {
				rt.Fatalf("Allocate %s = %d keys with error %v; want no Ref", id, len(refs), err)
			}
			switch {
			case m != nil && (m.released || len(m.retired) > 0):
				if !released(err) {
					rt.Fatalf("Allocate %s after Release = %d keys, %v; want ErrInvalidated", id, len(refs), err)
				}
			case m != nil && !sameSpec(m.spec, spec):
				if !callerFault(err) {
					rt.Fatalf("Allocate %s with another Spec = %d keys, %v; want the caller's fault", id, len(refs), err)
				}
			case m != nil:
				if err != nil || !sameRefs(refs, m.refs) {
					rt.Fatalf("retried Allocate %s = %v, %v; want %v", id, refIDs(refs), err, refIDs(m.refs))
				}
			case errors.Is(err, key.ErrUnsupported) && len(spec.Storage)+len(spec.UserAuthentication) > 0:
				// A Store may lack the protection; nothing is held for id.
			case err != nil:
				rt.Fatalf("Allocate %s: %v", id, err)
			default:
				if len(refs) != spec.Count {
					rt.Fatalf("Allocate %s = %d keys, want %d", id, len(refs), spec.Count)
				}
				model[id] = &modelAllocation{spec: spec, refs: slices.Clone(refs)}
			}
		}
		for _, m := range model {
			for _, r := range m.refs {
				_, err := s.Sign(ctx, r.ID, r.Algorithm, message)
				gone := m.released || m.retired[r.ID]
				if gone && !errors.Is(err, key.ErrInvalidated) {
					rt.Fatalf("Sign %s of a released allocation or retired key: %v, want ErrInvalidated", r.ID, err)
				} else if !gone && err != nil {
					rt.Fatalf("Sign %s of a live allocation: %v", r.ID, err)
				}
			}
		}
		_, err := s.Sign(ctx, unowned[0].ID, unowned[0].Algorithm, message)
		if unownedLive && err != nil {
			rt.Fatalf("Sign %s, which no allocation owns: %v", unowned[0].ID, err)
		} else if !unownedLive && !errors.Is(err, key.ErrInvalidated) {
			rt.Fatalf("Sign %s after Delete: %v, want ErrInvalidated", unowned[0].ID, err)
		}
	}
	if err := s.Delete(ctx, unowned[0].ID); err != nil {
		rt.Fatalf("Delete: %v", err)
	}
	for _, id := range ids {
		if m := model[id]; m != nil && len(m.retired) > 0 {
			for _, r := range m.refs {
				if err := s.Retire(ctx, id, r.ID); err != nil {
					rt.Fatalf("Retire %s: %v", r.ID, err)
				}
			}
			continue
		}
		if err := s.Release(ctx, id); err != nil {
			rt.Fatalf("Release %s: %v", id, err)
		}
	}
}

type result struct {
	refs []key.Ref
	err  error
}

// parallel runs n copies of call and then each of last at once, returning results in that order.
func parallel(n int, call func() ([]key.Ref, error), last ...func() ([]key.Ref, error)) []result {
	calls := slices.Concat(slices.Repeat([]func() ([]key.Ref, error){call}, n), last)
	results := make([]result, len(calls))
	var start, done sync.WaitGroup
	start.Add(1)
	for i, c := range calls {
		done.Go(func() {
			start.Wait()
			refs, err := c()
			results[i] = result{refs, err}
		})
	}
	start.Done()
	done.Wait()
	return results
}

func allocate(t *testing.T, s key.Allocator, id key.AllocationID, spec key.Spec) []key.Ref {
	t.Helper()
	refs, err := s.Allocate(t.Context(), id, spec)
	if err != nil {
		t.Fatalf("Allocate %s: %v", id, err)
	}
	return refs
}

func generate(t *testing.T, s key.Store, spec key.Spec) []key.Ref {
	t.Helper()
	refs, err := s.Generate(t.Context(), spec)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	return refs
}

// checkRefused checks that a refused Allocate returned no Ref and an error of the wanted kind.
func checkRefused(t *testing.T, what string, refs []key.Ref, err error, want func(error) bool) {
	t.Helper()
	if refs != nil || !want(err) {
		t.Errorf("%s = %d keys, %v; want no Ref and the expected refusal", what, len(refs), err)
	}
}

// checkBatch checks that refs are spec.Count distinct keys of spec.Algorithm that sign.
func checkBatch(t *testing.T, s key.Store, spec key.Spec, refs []key.Ref) {
	t.Helper()
	if len(refs) != spec.Count {
		t.Fatalf("Allocate = %d keys, want %d", len(refs), spec.Count)
	}
	ids := map[string]bool{}
	for _, r := range refs {
		if r.ID == "" || ids[r.ID] || r.Algorithm != spec.Algorithm {
			t.Fatalf("Allocate returned key %q of %s; want distinct nonempty %s keys", r.ID, r.Algorithm, spec.Algorithm)
		}
		ids[r.ID] = true
	}
	checkSigns(t, s, refs)
}

func checkSigns(t *testing.T, s key.Store, refs []key.Ref) {
	t.Helper()
	for _, r := range refs {
		sig, err := s.Sign(t.Context(), r.ID, r.Algorithm, message)
		if err != nil {
			t.Fatalf("Sign %s: %v", r.ID, err)
		}
		if err := verify(r.Algorithm, r.Public, sig); err != nil {
			t.Fatalf("Ref %s signature does not verify: %v", r.ID, err)
		}
	}
}

func checkInvalidated(t *testing.T, s key.Store, refs []key.Ref) {
	t.Helper()
	for _, r := range refs {
		if _, err := s.Sign(t.Context(), r.ID, r.Algorithm, message); !errors.Is(err, key.ErrInvalidated) {
			t.Fatalf("Sign %s after Release: %v, want ErrInvalidated", r.ID, err)
		}
	}
}

func released(err error) bool { return errors.Is(err, key.ErrInvalidated) }

// callerFault reports an error that is none of the key and configuration sentinels.
func callerFault(err error) bool {
	if err == nil {
		return false
	}
	for _, sentinel := range []error{errconfig.ErrConfig, key.ErrUnsupported, key.ErrCancelled, key.ErrInvalidated, key.ErrKeyType} {
		if errors.Is(err, sentinel) {
			return false
		}
	}
	return true
}

// sameSpec is the model's own Spec comparison, so that a broken key.Spec.Equal cannot hide in it.
func sameSpec(a, b key.Spec) bool {
	return a.Algorithm == b.Algorithm && a.Count == b.Count && a.Use == b.Use &&
		slices.Equal(a.Storage, b.Storage) && slices.Equal(a.UserAuthentication, b.UserAuthentication)
}

// sameRefs reports whether a and b name the same keys with the same public JWKs, in order.
func sameRefs(a, b []key.Ref) bool {
	return slices.EqualFunc(a, b, func(x, y key.Ref) bool {
		return x.ID == y.ID && x.Algorithm == y.Algorithm && bytes.Equal(x.Public.JWK(), y.Public.JWK())
	})
}

func refIDs(refs []key.Ref) []string {
	ids := make([]string, len(refs))
	for i, r := range refs {
		ids[i] = r.ID
	}
	return ids
}
