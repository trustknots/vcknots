package repotest

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// slotModel is the expected state of one allocation.
type slotModel struct {
	exists, recorded, referenced bool
	state                        storage.KeyAllocationState
}

// allocationSlot is one allocation the machine drives, with its fixed
// identity and single key.
type allocationSlot struct {
	id    key.AllocationID
	owner string
	use   key.Use
	key   string
}

// AllocationOracle returns a Rapid state machine that drives repo's key
// allocation contract and compares every answer with a model: two
// issuances' holder allocations and one flow's DPoP allocation, prepared,
// recorded, aborted by their owner or by the issuance's terminal decision,
// adopted by the write that names their owner and use, refused to imports
// and to other owners, and released once. open returns the Repository for
// one run: a fresh one, or a shared one, since each run uses its own names.
func AllocationOracle(open func(*rapid.T) storage.Repository) func(*rapid.T) {
	var runs atomic.Uint64
	return func(rt *rapid.T) {
		ctx := rt.Context()
		repo := open(rt)
		prefix := fmt.Sprintf("allocation-oracle/%d", runs.Add(1))
		var issuances [2]issuance.Record
		for n := range issuances {
			rec, _, err := namedIssuance(prefix, fmt.Sprintf("/i%d", n))
			if err != nil {
				rt.Fatal(err)
			}
			issuances[n] = rec
		}
		flow := prefix + "/flow"
		slots := []allocationSlot{
			{key.AllocationID(prefix + "/h0"), storage.IssuanceKeyOwner(issuances[0].ID), key.UseCredentialBinding, prefix + "/h0/k"},
			{key.AllocationID(prefix + "/h1"), storage.IssuanceKeyOwner(issuances[1].ID), key.UseCredentialBinding, prefix + "/h1/k"},
			{key.AllocationID(prefix + "/dpop"), storage.FlowKeyOwner(flow), key.UseDPoP, prefix + "/dpop/k"},
		}
		model := make([]slotModel, len(slots))
		var ended [2]bool
		writes := 0
		spec := func(s allocationSlot) key.Spec {
			return key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: s.use}
		}
		expect := func(op string, err, want error) {
			if want == nil && err != nil || want != nil && !errors.Is(err, want) {
				rt.Fatalf("%s = %v; want %v", op, err, want)
			}
		}
		// bound stores a record whose holder key is k, naming id as its issuance.
		bound := func(k string, grant storage.GrantWrite, id issuance.ID) error {
			writes++
			record, err := namedFixture(fmt.Sprintf("%s/w%d", prefix, writes), "")
			if err != nil {
				rt.Fatal(err)
			}
			if k != "" {
				record.BoundKey = k
			}
			_, err = repo.Add(ctx, []credential.Record{record}, grant, id)
			return err
		}
		holder := func(rt *rapid.T) int { return rapid.IntRange(0, 1).Draw(rt, "holder") }
		anySlot := func(rt *rapid.T) int { return rapid.IntRange(0, len(slots)-1).Draw(rt, "slot") }

		rt.Repeat(map[string]func(*rapid.T){
			"prepare": func(rt *rapid.T) {
				n := anySlot(rt)
				s, m := slots[n], &model[n]
				got, err := repo.BeginKeyAllocation(ctx, storage.KeyAllocation{ID: s.id, Owner: s.owner, Spec: spec(s)})
				expect("BeginKeyAllocation", err, nil)
				if !m.exists {
					m.exists, m.state = true, storage.KeyAllocationPending
				}
				if got.State != m.state {
					rt.Fatalf("BeginKeyAllocation state = %v; want %v", got.State, m.state)
				}
			},
			"prepare for another owner": func(rt *rapid.T) {
				n := anySlot(rt)
				if !model[n].exists {
					rt.Skip("an absent allocation would be prepared for that owner")
				}
				s := slots[n]
				_, err := repo.BeginKeyAllocation(ctx, storage.KeyAllocation{ID: s.id, Owner: s.owner + "/other", Spec: spec(s)})
				expect("BeginKeyAllocation for another owner", err, storage.ErrConflict)
			},
			"record": func(rt *rapid.T) {
				n := anySlot(rt)
				s, m := slots[n], &model[n]
				_, err := repo.RecordAllocatedKeys(ctx, s.id, []string{s.key})
				switch {
				case !m.exists:
					expect("RecordAllocatedKeys", err, storage.ErrNotFound)
				case m.state != storage.KeyAllocationPending:
					expect("RecordAllocatedKeys", err, issuance.ErrTransition)
				case !m.recorded && m.referenced:
					expect("RecordAllocatedKeys of a referenced key", err, storage.ErrConflict)
				default:
					expect("RecordAllocatedKeys", err, nil)
					m.recorded = true
				}
			},
			"abort": func(rt *rapid.T) {
				n := anySlot(rt)
				s, m := slots[n], &model[n]
				other := rapid.Bool().Draw(rt, "another owner")
				owner := s.owner
				if other {
					owner += "/other"
				}
				_, err := repo.AbortKeyAllocation(ctx, s.id, owner)
				switch {
				case !m.exists:
					expect("AbortKeyAllocation", err, storage.ErrNotFound)
				case other:
					expect("AbortKeyAllocation by another owner", err, storage.ErrConflict)
				case m.state == storage.KeyAllocationAdopted:
					expect("AbortKeyAllocation", err, issuance.ErrTransition)
				default:
					expect("AbortKeyAllocation", err, nil)
					if m.state == storage.KeyAllocationPending {
						m.state = storage.KeyAllocationAborted
					}
				}
			},
			"acknowledge release": func(rt *rapid.T) {
				n := anySlot(rt)
				s, m := slots[n], &model[n]
				_, err := repo.AcknowledgeKeyRelease(ctx, s.id)
				switch {
				case !m.exists:
					expect("AcknowledgeKeyRelease", err, storage.ErrNotFound)
				case m.state == storage.KeyAllocationPending || m.state == storage.KeyAllocationAdopted:
					expect("AcknowledgeKeyRelease", err, issuance.ErrTransition)
				default:
					expect("AcknowledgeKeyRelease", err, nil)
					m.state = storage.KeyAllocationReleased
				}
			},
			"import": func(rt *rapid.T) {
				n := anySlot(rt)
				s, m := slots[n], &model[n]
				if m.referenced {
					rt.Skip("the key is already bound")
				}
				err := bound(s.key, storage.GrantWrite{}, "")
				if m.recorded {
					expect("import of an allocated key", err, storage.ErrConflict)
					return
				}
				expect("import of an unallocated key", err, nil)
				m.referenced = true
			},
			"add for an issuance": func(rt *rapid.T) {
				n, j := holder(rt), holder(rt)
				s, m := slots[n], &model[n]
				if m.referenced {
					rt.Skip("the key is already bound")
				}
				err := bound(s.key, storage.GrantWrite{}, issuances[j].ID)
				switch {
				case ended[j]:
					expect("Add for an ended issuance", err, issuance.ErrTransition)
				case !m.recorded:
					expect("Add of an unallocated key", err, nil)
					m.referenced = true
				case m.state == storage.KeyAllocationPending && n == j:
					expect("Add for the owning issuance", err, nil)
					m.state, m.referenced = storage.KeyAllocationAdopted, true
				default:
					expect("Add for another issuance or an abandoned allocation", err, storage.ErrConflict)
				}
			},
			"add a grant": func(rt *rapid.T) {
				s, m := slots[2], &model[2]
				if m.referenced {
					rt.Skip("a grant already holds the key")
				}
				named := rapid.SampledFrom([]string{"owner", "another flow", "none"}).Draw(rt, "flow")
				write := storage.GrantWrite{ID: fmt.Sprintf("%s/grant%d", prefix, writes), KeyID: s.key, Value: []byte("grant")}
				switch named {
				case "owner":
					write.KeyFlow = flow
				case "another flow":
					write.KeyFlow = flow + "/other"
				}
				err := bound("", write, "")
				switch {
				case !m.recorded:
					expect("grant Add of an unallocated key", err, nil)
					m.referenced = true
				case m.state == storage.KeyAllocationPending && named == "owner":
					expect("grant Add for the owning flow", err, nil)
					m.state, m.referenced = storage.KeyAllocationAdopted, true
				default:
					expect("grant Add for another flow or an abandoned allocation", err, storage.ErrConflict)
				}
			},
			"add one write with a holder and a grant reference": func(rt *rapid.T) {
				n, j := holder(rt), holder(rt)
				same := rapid.Bool().Draw(rt, "grant names the holder allocation")
				g := 2
				if same {
					g = n
				}
				if model[n].referenced || model[g].referenced || same && !model[n].recorded {
					rt.Skip("outside the modelled writes")
				}
				named := rapid.SampledFrom([]string{"owner", "another flow"}).Draw(rt, "flow")
				write := storage.GrantWrite{ID: fmt.Sprintf("%s/grant%d", prefix, writes), KeyID: slots[g].key, KeyFlow: flow, Value: []byte("grant")}
				if named != "owner" {
					write.KeyFlow = flow + "/other"
				}
				// Each reference is judged against the state before the write.
				holds := func(slot int, owner string, use key.Use) bool {
					m, s := model[slot], slots[slot]
					return !m.recorded || m.state == storage.KeyAllocationPending && s.owner == owner && s.use == use
				}
				all := holds(n, storage.IssuanceKeyOwner(issuances[j].ID), key.UseCredentialBinding) &&
					holds(g, storage.FlowKeyOwner(write.KeyFlow), key.UseDPoP)
				err := bound(slots[n].key, write, issuances[j].ID)
				switch {
				case ended[j]:
					expect("Add for an ended issuance", err, issuance.ErrTransition)
				case !all:
					expect("Add with a reference that does not hold", err, storage.ErrConflict)
				default:
					expect("Add whose references all hold", err, nil)
					for _, slot := range []int{n, g} {
						m := &model[slot]
						if m.recorded {
							m.state = storage.KeyAllocationAdopted
						}
						m.referenced = true
					}
				}
			},
			"end an issuance with a grant candidate": func(rt *rapid.T) {
				j := holder(rt)
				if ended[j] {
					rt.Skip("already ended")
				}
				s, m := slots[2], &model[2]
				if !m.exists && !m.referenced && rapid.Bool().Draw(rt, "allocate the candidate first") {
					if _, err := repo.BeginKeyAllocation(ctx, storage.KeyAllocation{ID: s.id, Owner: s.owner, Spec: spec(s)}); err != nil {
						rt.Fatal(err)
					}
					if _, err := repo.RecordAllocatedKeys(ctx, s.id, []string{s.key}); err != nil {
						rt.Fatal(err)
					}
					m.exists, m.recorded, m.state = true, true, storage.KeyAllocationPending
				}
				named := rapid.SampledFrom([]string{"owner", "another flow", "none"}).Draw(rt, "flow")
				request := storage.IssuanceEndRequest{Record: issuances[j], Mode: issuance.EndModeReconcile, HasCause: true, CandidateGrantKeys: []string{s.key}}
				switch named {
				case "owner":
					request.CandidateKeyFlow = flow
				case "another flow":
					request.CandidateKeyFlow = flow + "/other"
				}
				end, err := repo.PutIssuanceEnd(ctx, request)
				expect("PutIssuanceEnd with a candidate", err, nil)
				// Only the named flow's allocation, or a key no allocation records, is the decision's.
				authorized := !m.recorded || named == "owner"
				if !m.referenced {
					if queued := slices.Contains(end.GrantKeys, s.key); queued != authorized {
						rt.Fatalf("PutIssuanceEnd queued the candidate = %t; want %t", queued, authorized)
					}
					if authorized {
						m.referenced = true
					}
				}
				if authorized && m.recorded && m.state == storage.KeyAllocationPending {
					m.state = storage.KeyAllocationAborted
				}
				ended[j] = true
				if h := &model[j]; h.exists && h.state == storage.KeyAllocationPending {
					h.state = storage.KeyAllocationAborted
				}
			},
			"end an issuance": func(rt *rapid.T) {
				j := holder(rt)
				if ended[j] {
					rt.Skip("already ended")
				}
				end, err := repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: issuances[j], Mode: issuance.EndModeFail, HasCause: true})
				expect("PutIssuanceEnd", err, nil)
				if end.State != issuance.StateFailed {
					rt.Fatalf("PutIssuanceEnd state = %v", end.State)
				}
				ended[j] = true
				if m := &model[j]; m.exists && m.state == storage.KeyAllocationPending {
					m.state = storage.KeyAllocationAborted
				}
			},
			"": func(rt *rapid.T) {
				var aborted []key.AllocationID
				for n, s := range slots {
					m := model[n]
					got, ok, err := repo.LookupKeyAllocation(ctx, s.id)
					if err != nil || ok != m.exists {
						rt.Fatalf("LookupKeyAllocation %s = %t, %v; want %t", s.id, ok, err, m.exists)
					}
					if !ok {
						continue
					}
					if got.State != m.state || got.Owner != s.owner || (len(got.Keys) == 1) != m.recorded {
						rt.Fatalf("LookupKeyAllocation %s = %+v; want %+v", s.id, got, m)
					}
					if m.state == storage.KeyAllocationAborted {
						aborted = append(aborted, s.id)
					}
					if referenced, err := repo.KeyReferenced(ctx, s.key); err != nil || referenced != m.referenced {
						rt.Fatalf("KeyReferenced %s = %t, %v; want %t", s.key, referenced, err, m.referenced)
					}
					if m.recorded {
						held, ok, err := repo.KeyAllocationOf(ctx, s.key)
						if err != nil || !ok || held.ID != s.id {
							rt.Fatalf("KeyAllocationOf %s = %+v, %t, %v", s.key, held, ok, err)
						}
					}
				}
				listed, err := repo.ListKeyReleases(ctx)
				if err != nil {
					rt.Fatal(err)
				}
				listed = slices.DeleteFunc(listed, func(id key.AllocationID) bool { return !strings.HasPrefix(string(id), prefix+"/") })
				slices.Sort(aborted)
				if !slices.Equal(listed, aborted) {
					rt.Fatalf("ListKeyReleases = %v; want %v", listed, aborted)
				}
			},
		})
	}
}

// memberModel is the expected state of one key of a modelled allocation:
// how many live records reference it, and whether its retirement is queued
// or acknowledged.
type memberModel struct {
	references           int
	queued, acknowledged bool
}

// liveRecord is a stored record the member oracle may retire. A standalone
// record is an import in its own Dataset, outside the grant's Dataset.
type liveRecord struct {
	id         credential.ID
	added      uint64
	member     int
	standalone bool
}

// AllocationMembersOracle returns a Rapid state machine that drives repo's
// key allocation contract for a batch of several member keys and compares
// every answer with a model. One issuance owns a three-key holder
// allocation; one flow, named like that issuance, owns a DPoP allocation and
// a client instance allocation. The steps are:
//   - an issuance write attaching members, by the owning or another
//     issuance, optionally attaching a grant for the DPoP key, with or
//     without the client instance key, or naming the grant reference-only;
//     it is refused when a member is referenced, queued for retirement, or
//     held by an allocation of another owner or use;
//   - a standalone import bound to one member, so that several records may
//     reference one member;
//   - a write naming a key for another use: a holder key as the grant's DPoP
//     or client instance key, or a grant key as a credential's bound key;
//   - retiring a credential, which queues its member once no record
//     references it, and the grant's keys once its Dataset has no record;
//   - aborts by the owner, by another owner or by the other owner kind with
//     the same ID; terminal decisions; acknowledgements; and reopening.
//
// After each step it compares ownership, use, key reachability, records,
// the grant, and the queued retirements and releases.
//
// A retired member, queued or acknowledged, refuses every new reference,
// while its live siblings keep theirs.
//
// open returns the Repository for one run and a reopen function, which
// returns the Repository the next process would open over the same state.
func AllocationMembersOracle(open func(*rapid.T) (storage.Repository, func() storage.Repository)) func(*rapid.T) {
	var runs atomic.Uint64
	return func(rt *rapid.T) {
		ctx := rt.Context()
		repo, reopen := open(rt)
		prefix := fmt.Sprintf("allocation-members-oracle/%d", runs.Add(1))
		var issuances [2]issuance.Record
		for n := range issuances {
			rec, _, err := namedIssuance(prefix, fmt.Sprintf("/i%d", n))
			if err != nil {
				rt.Fatal(err)
			}
			issuances[n] = rec
		}
		// The flow shares the owning issuance's ID, so only the owner kind tells them apart.
		flow := string(issuances[0].ID)
		holder := storage.KeyAllocation{
			ID: key.AllocationID(prefix + "/holder"), Owner: storage.IssuanceKeyOwner(issuances[0].ID),
			Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 3, Use: key.UseCredentialBinding},
		}
		dpop := storage.KeyAllocation{
			ID: key.AllocationID(prefix + "/dpop"), Owner: storage.FlowKeyOwner(flow),
			Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseDPoP},
		}
		instance := storage.KeyAllocation{
			ID: key.AllocationID(prefix + "/instance"), Owner: storage.FlowKeyOwner(flow),
			Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance},
		}
		keys := []string{prefix + "/holder/k0", prefix + "/holder/k1", prefix + "/holder/k2", prefix + "/dpop/k", prefix + "/instance/k"}
		const dpopKey, instanceKey = 3, 4
		for _, a := range []struct {
			allocation storage.KeyAllocation
			keys       []string
		}{{holder, keys[:dpopKey]}, {dpop, keys[dpopKey:instanceKey]}, {instance, keys[instanceKey:]}} {
			if _, err := repo.BeginKeyAllocation(ctx, a.allocation); err != nil {
				rt.Fatal(err)
			}
			if _, err := repo.RecordAllocatedKeys(ctx, a.allocation.ID, a.keys); err != nil {
				rt.Fatal(err)
			}
		}
		allocations := []storage.KeyAllocation{holder, dpop, instance}
		states := []storage.KeyAllocationState{storage.KeyAllocationPending, storage.KeyAllocationPending, storage.KeyAllocationPending}
		allocationOf := func(member int) int {
			switch member {
			case dpopKey:
				return 1
			case instanceKey:
				return 2
			}
			return 0
		}
		members := make([]memberModel, len(keys))
		holderPublic, err := key.ParsePublicKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
		if err != nil {
			rt.Fatal(err)
		}
		var records []liveRecord
		var grant struct {
			live, ever, instance bool
			version              uint64
		}
		dataset := credential.DatasetID(prefix + "/dataset")
		grantID := prefix + "/grant"
		var ended [2]bool
		writes := 0
		expect := func(op string, err, want error) {
			if want == nil && err != nil || want != nil && !errors.Is(err, want) {
				rt.Fatalf("%s = %v; want %v", op, err, want)
			}
		}
		// refused checks that err is one of the refusals the write earned, or
		// that it succeeded when it earned none.
		refused := func(op string, err error, refusals []error) bool {
			if len(refusals) == 0 {
				expect(op, err, nil)
				return false
			}
			if !slices.ContainsFunc(refusals, func(want error) bool { return errors.Is(err, want) }) {
				rt.Fatalf("%s = %v; want one of %v", op, err, refusals)
			}
			return true
		}
		// release drops one reference of member and queues it once none is left.
		release := func(member int) {
			if m := &members[member]; m.references > 0 {
				m.references--
				m.queued = m.references == 0
			}
		}
		// detachGrant retires the grant's keys when its Dataset loses its last record.
		detachGrant := func() {
			if !grant.live || slices.ContainsFunc(records, func(r liveRecord) bool { return !r.standalone }) {
				return
			}
			grant.live = false
			release(dpopKey)
			if grant.instance {
				release(instanceKey)
			}
		}

		rt.Repeat(map[string]func(*rapid.T){
			"attach members": func(rt *rapid.T) {
				chosen := rapid.SliceOfNDistinct(rapid.IntRange(0, dpopKey-1), 1, dpopKey, rapid.ID[int]).Draw(rt, "members")
				j := rapid.IntRange(0, 1).Draw(rt, "issuance")
				mode := rapid.SampledFrom([]string{"none", "attach a grant", "reference-only"}).Draw(rt, "grant")
				if mode == "attach a grant" && grant.ever || mode == "reference-only" && !grant.ever {
					rt.Skip("the grant mode does not apply")
				}
				var write storage.GrantWrite
				holds := true
				switch mode {
				case "attach a grant":
					write = storage.GrantWrite{ID: grantID, KeyID: keys[dpopKey], KeyFlow: flow, Value: []byte("grant")}
					if rapid.Bool().Draw(rt, "another flow") {
						write.KeyFlow = flow + "/other"
					}
					// A grant key of an adopted allocation takes any flow; a Pending one only its own.
					holdsFor := func(n int) bool {
						return states[n] == storage.KeyAllocationAdopted || states[n] == storage.KeyAllocationPending && write.KeyFlow == flow
					}
					holds = holdsFor(1)
					if rapid.Bool().Draw(rt, "client instance key") {
						write.ClientInstanceKeyID = keys[instanceKey]
						holds = holds && holdsFor(2)
					}
				case "reference-only":
					write = storage.GrantWrite{ID: grantID, KeyID: keys[dpopKey], Expect: grant.version, ReferenceOnly: true}
					if rapid.Bool().Draw(rt, "stale version") {
						write.Expect++
					}
					if rapid.Bool().Draw(rt, "name a holder key") {
						write.KeyID = keys[chosen[0]]
					}
					holds = grant.live && write.Expect == grant.version && write.KeyID == keys[dpopKey]
				}
				// The owning issuance adopts a Pending batch; an adopted one takes any holder reference.
				holds = holds && (states[0] == storage.KeyAllocationAdopted || states[0] == storage.KeyAllocationPending && j == 0)
				var refusals []error
				if ended[j] {
					refusals = append(refusals, issuance.ErrTransition)
				}
				if !holds || slices.ContainsFunc(chosen, func(n int) bool { return members[n].queued || members[n].acknowledged }) {
					refusals = append(refusals, storage.ErrConflict)
				}
				if slices.ContainsFunc(chosen, func(n int) bool { return members[n].references > 0 }) {
					refusals = append(refusals, issuance.ErrBoundKey)
				}
				writes++
				batch := make([]credential.Record, len(chosen))
				for n, member := range chosen {
					record, err := namedFixture(fmt.Sprintf("%s/w%d", prefix, writes), fmt.Sprintf("/m%d", member))
					if err != nil {
						rt.Fatal(err)
					}
					record.Dataset, record.BoundKey = dataset, keys[member]
					batch[n] = record
				}
				version, err := repo.Add(ctx, batch, write, issuances[j].ID)
				if refused("Add of issued members", err, refusals) {
					return
				}
				states[0] = storage.KeyAllocationAdopted
				for _, record := range batch {
					stored, err := repo.Get(ctx, id(record))
					if err != nil {
						rt.Fatal(err)
					}
					member := slices.Index(keys, record.BoundKey)
					members[member].references++
					records = append(records, liveRecord{id(record), stored.AddedVersion, member, false})
				}
				switch mode {
				case "attach a grant":
					grant.live, grant.ever, grant.version = true, true, version
					states[1] = storage.KeyAllocationAdopted
					members[dpopKey].references++
					if write.ClientInstanceKeyID != "" {
						grant.instance = true
						states[2] = storage.KeyAllocationAdopted
						members[instanceKey].references++
					}
				case "reference-only":
					if version != grant.version {
						rt.Fatalf("reference-only Add version = %d; want %d", version, grant.version)
					}
				}
			},
			"import a standalone reference": func(rt *rapid.T) {
				member := rapid.IntRange(0, dpopKey-1).Draw(rt, "member")
				m := members[member]
				writes++
				record, err := namedFixture(fmt.Sprintf("%s/w%d", prefix, writes), "/standalone")
				if err != nil {
					rt.Fatal(err)
				}
				// A standalone import is its own Dataset with no issuer. Imports
				// that name the same historical DID authentication key may share
				// a holder key.
				record.Dataset, record.Issuance, record.BoundKey = credential.DatasetID(id(record)), credential.IssuanceSnapshot{}, keys[member]
				record.HolderPublic = &holderPublic
				var refusals []error
				// An import names no owner: only an adopted batch takes its reference.
				if m.queued || m.acknowledged || states[0] != storage.KeyAllocationAdopted {
					refusals = append(refusals, storage.ErrConflict)
				}
				if slices.ContainsFunc(records, func(r liveRecord) bool { return r.member == member && !r.standalone }) {
					refusals = append(refusals, issuance.ErrBoundKey)
				}
				_, err = repo.Add(ctx, []credential.Record{record}, storage.GrantWrite{}, "")
				if refused("standalone Add", err, refusals) {
					return
				}
				stored, err := repo.Get(ctx, id(record))
				if err != nil {
					rt.Fatal(err)
				}
				members[member].references++
				records = append(records, liveRecord{id(record), stored.AddedVersion, member, true})
			},
			"name a key for another use": func(rt *rapid.T) {
				j := rapid.IntRange(0, 1).Draw(rt, "issuance")
				writes++
				record, err := namedFixture(fmt.Sprintf("%s/w%d", prefix, writes), "/misuse")
				if err != nil {
					rt.Fatal(err)
				}
				record.BoundKey = ""
				var write storage.GrantWrite
				holderKey := keys[rapid.IntRange(0, dpopKey-1).Draw(rt, "holder member")]
				switch rapid.SampledFrom([]string{"holder key as DPoP key", "holder key as client instance key", "DPoP key as client instance key", "DPoP key as bound key", "client instance key as bound key"}).Draw(rt, "misuse") {
				case "holder key as DPoP key":
					write = storage.GrantWrite{ID: prefix + "/misused", KeyID: holderKey, KeyFlow: flow, Value: []byte("grant")}
				case "holder key as client instance key":
					write = storage.GrantWrite{ID: prefix + "/misused", ClientInstanceKeyID: holderKey, KeyFlow: flow, Value: []byte("grant")}
				case "DPoP key as client instance key":
					write = storage.GrantWrite{ID: prefix + "/misused", ClientInstanceKeyID: keys[dpopKey], KeyFlow: flow, Value: []byte("grant")}
				case "DPoP key as bound key":
					record.BoundKey = keys[dpopKey]
				case "client instance key as bound key":
					record.BoundKey = keys[instanceKey]
				}
				refusals := []error{storage.ErrConflict}
				if ended[j] {
					refusals = append(refusals, issuance.ErrTransition)
				}
				_, err = repo.Add(ctx, []credential.Record{record}, write, issuances[j].ID)
				if !refused("Add naming a key for another use", err, refusals) {
					rt.Fatal("a write naming a key for another use succeeded")
				}
			},
			"retire a credential": func(rt *rapid.T) {
				if len(records) == 0 {
					rt.Skip("no credential is stored")
				}
				n := rapid.IntRange(0, len(records)-1).Draw(rt, "record")
				r := records[n]
				if rapid.Bool().Draw(rt, "stale version") {
					expect("RetireCredential at a stale version", repo.RetireCredential(ctx, r.id, r.added+1), storage.ErrConflict)
					return
				}
				expect("RetireCredential", repo.RetireCredential(ctx, r.id, r.added), nil)
				records = slices.Delete(records, n, n+1)
				release(r.member)
				// The Dataset's last record detaches the grant, which retires its keys.
				detachGrant()
			},
			"acknowledge a retired key": func(rt *rapid.T) {
				n := rapid.IntRange(0, len(keys)-1).Draw(rt, "key")
				if !members[n].queued {
					rt.Skip("the key awaits no removal")
				}
				expect("AcknowledgeKeyDeletion", repo.AcknowledgeKeyDeletion(ctx, keys[n]), nil)
				members[n].queued, members[n].acknowledged = false, true
			},
			"abort": func(rt *rapid.T) {
				n := rapid.IntRange(0, len(allocations)-1).Draw(rt, "allocation")
				a := allocations[n]
				owners := map[string]string{"owner": a.Owner}
				if n == 0 {
					owners["another owner"] = storage.IssuanceKeyOwner(issuances[1].ID)
					owners["the other owner kind"] = storage.FlowKeyOwner(string(issuances[0].ID))
				} else {
					owners["another owner"] = storage.FlowKeyOwner(flow + "/other")
					owners["the other owner kind"] = storage.IssuanceKeyOwner(issuance.ID(flow))
				}
				who := rapid.SampledFrom([]string{"owner", "another owner", "the other owner kind"}).Draw(rt, "by")
				_, err := repo.AbortKeyAllocation(ctx, a.ID, owners[who])
				switch {
				case who != "owner":
					expect("AbortKeyAllocation by "+who, err, storage.ErrConflict)
				case states[n] == storage.KeyAllocationAdopted:
					expect("AbortKeyAllocation of an adopted allocation", err, issuance.ErrTransition)
				default:
					expect("AbortKeyAllocation", err, nil)
					if states[n] == storage.KeyAllocationPending {
						states[n] = storage.KeyAllocationAborted
					}
				}
			},
			"acknowledge release": func(rt *rapid.T) {
				n := rapid.IntRange(0, len(allocations)-1).Draw(rt, "allocation")
				_, err := repo.AcknowledgeKeyRelease(ctx, allocations[n].ID)
				switch states[n] {
				case storage.KeyAllocationPending, storage.KeyAllocationAdopted:
					expect("AcknowledgeKeyRelease", err, issuance.ErrTransition)
				default:
					expect("AcknowledgeKeyRelease", err, nil)
					states[n] = storage.KeyAllocationReleased
				}
			},
			"end an issuance": func(rt *rapid.T) {
				j := rapid.IntRange(0, 1).Draw(rt, "issuance")
				if ended[j] {
					rt.Skip("already ended")
				}
				_, err := repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: issuances[j], Mode: issuance.EndModeFail, HasCause: true})
				expect("PutIssuanceEnd", err, nil)
				ended[j] = true
				if j == 0 && states[0] == storage.KeyAllocationPending {
					states[0] = storage.KeyAllocationAborted
				}
			},
			"reopen": func(*rapid.T) {
				repo = reopen()
			},
			"": func(rt *rapid.T) {
				var aborted []key.AllocationID
				for n, a := range allocations {
					got, ok, err := repo.LookupKeyAllocation(ctx, a.ID)
					if err != nil || !ok || got.State != states[n] || got.Owner != a.Owner || got.Spec.Use != a.Spec.Use {
						rt.Fatalf("LookupKeyAllocation %s = %+v, %t, %v; want state %v", a.ID, got, ok, err, states[n])
					}
					if states[n] == storage.KeyAllocationAborted {
						aborted = append(aborted, a.ID)
					}
				}
				var queued []string
				for n, k := range keys {
					m := members[n]
					if m.queued {
						queued = append(queued, k)
					}
					if referenced, err := repo.KeyReferenced(ctx, k); err != nil || referenced != (m.references > 0 || m.queued) {
						rt.Fatalf("KeyReferenced %s = %t, %v; want %+v", k, referenced, err, m)
					}
					held, ok, err := repo.KeyAllocationOf(ctx, k)
					if want := allocations[allocationOf(n)]; err != nil || !ok || held.ID != want.ID || held.State != states[allocationOf(n)] {
						rt.Fatalf("KeyAllocationOf %s = %+v, %t, %v; want %s", k, held, ok, err, want.ID)
					}
				}
				for _, r := range records {
					stored, err := repo.Get(ctx, r.id)
					if err != nil || stored.BoundKey != keys[r.member] {
						rt.Fatalf("Get %s = %+v, %v; want bound to %s", r.id, stored.BoundKey, err, keys[r.member])
					}
				}
				stored, ok, err := repo.LookupGrant(ctx, dataset)
				wantInstance := ""
				if grant.instance {
					wantInstance = keys[instanceKey]
				}
				if err != nil || ok != grant.live || ok && (stored.KeyID != keys[dpopKey] || stored.ClientInstanceKeyID != wantInstance || stored.Version != grant.version) {
					rt.Fatalf("LookupGrant = %+v, %t, %v; want live %t at %d", stored, ok, err, grant.live, grant.version)
				}
				own := func(id string) bool { return !strings.HasPrefix(id, prefix+"/") }
				pending, err := repo.ListPendingKeyDeletions(ctx)
				if err != nil {
					rt.Fatal(err)
				}
				pending = slices.DeleteFunc(pending, own)
				slices.Sort(pending)
				slices.Sort(queued)
				if !slices.Equal(pending, queued) {
					rt.Fatalf("ListPendingKeyDeletions = %v; want %v", pending, queued)
				}
				listed, err := repo.ListKeyReleases(ctx)
				if err != nil {
					rt.Fatal(err)
				}
				listed = slices.DeleteFunc(listed, func(id key.AllocationID) bool { return own(string(id)) })
				slices.Sort(listed)
				slices.Sort(aborted)
				if !slices.Equal(listed, aborted) {
					rt.Fatalf("ListKeyReleases = %v; want %v", listed, aborted)
				}
			},
		})
	}
}
