package repository

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// memberModel is what the Repository holds about one member before a write.
type memberModel struct {
	live, shared, holder bool
	fact                 MemberPhase // zero when the member has no fact
}

func drawMember(t *rapid.T, name string) memberModel {
	return memberModel{
		live:   rapid.Bool().Draw(t, name+" live"),
		shared: rapid.Bool().Draw(t, name+" shared"),
		holder: rapid.Bool().Draw(t, name+" holder"),
		fact:   rapid.SampledFrom([]MemberPhase{0, MemberPending, MemberAcknowledged}).Draw(t, name+" fact"),
	}
}

// everyMember lists every memberModel.
func everyMember() []memberModel {
	var all []memberModel
	for _, live := range []bool{false, true} {
		for _, shared := range []bool{false, true} {
			for _, holder := range []bool{false, true} {
				for _, fact := range []MemberPhase{0, MemberPending, MemberAcknowledged} {
					all = append(all, memberModel{live, shared, holder, fact})
				}
			}
		}
	}
	return all
}

var everyAllocationState = []storage.KeyAllocationState{storage.KeyAllocationPending, storage.KeyAllocationAdopted, storage.KeyAllocationAborted, storage.KeyAllocationReleased}

// mayAttach is the accepted attachment rule for an Adopted member.
func mayAttach(m memberModel, complete, matchesUse bool) bool {
	return matchesUse && m.fact == 0 && !m.shared && !m.holder && (complete || m.live)
}

// memberFixture builds a state holding allocation id in state with one
// member per model, keyed id/<n>, and their facts.
type memberFixture struct {
	state   State
	members Members
}

func newMemberFixture() memberFixture {
	f := memberFixture{
		state: State{
			Records: map[credential.ID]credential.Record{}, Grants: map[string]storage.Grant{}, GrantKeys: map[string]bool{},
			Ends: map[issuance.ID]storage.IssuanceEnd{}, Allocations: map[key.AllocationID]storage.KeyAllocation{},
		},
		members: Members{Retirements: map[string]MemberRetirement{}, Histories: map[key.AllocationID]bool{}},
	}
	f.state.Members = f.members
	return f
}

func (f memberFixture) allocate(id key.AllocationID, state storage.KeyAllocationState, complete bool, models []memberModel) []string {
	keys := make([]string, len(models))
	for n := range models {
		keys[n] = string(id) + "/" + string(rune('a'+n))
	}
	f.state.Allocations[id] = storage.KeyAllocation{
		ID: id, Owner: "issuance/" + string(id), State: state, Keys: keys,
		Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: len(keys), Use: key.UseCredentialBinding},
	}
	if complete {
		f.members.Histories[id] = true
	}
	for n, m := range models {
		k := keys[n]
		if m.live {
			raw := []byte("record " + k)
			f.state.Records[ID(raw)] = credential.Record{Raw: raw, Dataset: credential.DatasetID(k), BoundKey: k}
		}
		if m.shared {
			f.state.GrantKeys[k] = true
		}
		if m.holder {
			end := f.state.Ends["end/"+issuance.ID(id)]
			end.ID, end.HolderKeys = "end/"+issuance.ID(id), append(end.HolderKeys, k)
			f.state.Ends[end.ID] = end
		}
		if m.fact != 0 {
			f.members.Retirements[k] = MemberRetirement{Allocation: id, Phase: m.fact}
		}
	}
	return keys
}

// TestAdoptedMemberEligibilityModel compares the decision with the accepted
// rule for every pair of member and sibling of an Adopted allocation, so a
// retired member is also seen to leave its sibling's answer alone.
func TestAdoptedMemberEligibilityModel(t *testing.T) {
	for _, complete := range []bool{false, true} {
		for _, member := range everyMember() {
			for _, sibling := range everyMember() {
				f := newMemberFixture()
				models := []memberModel{member, sibling}
				keys := f.allocate("a", storage.KeyAllocationAdopted, complete, models)
				for n, m := range models {
					for _, use := range []key.Use{key.UseCredentialBinding, key.UseDPoP} {
						matchesUse := use == key.UseCredentialBinding
						err := adoptedMemberEligible(f.state, f.state.Allocations["a"], keys[n], use)
						if want := mayAttach(m, complete, matchesUse); want != (err == nil) || err != nil && !errors.Is(err, storage.ErrConflict) {
							t.Fatalf("members %+v, complete %v, member %d, use %v: err = %v; want eligible %v", models, complete, n, use, err, want)
						}
					}
				}
			}
		}
	}
}

// membersValid is the accepted validity of one allocation's member facts.
func membersValid(state storage.KeyAllocationState, complete bool, models []memberModel) bool {
	for _, m := range models {
		pending := m.shared || m.holder
		if m.fact != 0 && (state != storage.KeyAllocationAdopted || m.live || m.fact == MemberPending && !pending) {
			return false
		}
		if state == storage.KeyAllocationAdopted && complete && pending && m.fact == 0 {
			return false
		}
	}
	return true
}

// TestValidateMembersModel compares validation with the accepted
// relationships for every member and sibling of one allocation in every
// state, with and without complete history.
func TestValidateMembersModel(t *testing.T) {
	for _, state := range everyAllocationState {
		for _, complete := range []bool{false, true} {
			for _, member := range everyMember() {
				for _, sibling := range everyMember() {
					f := newMemberFixture()
					models := []memberModel{member, sibling}
					f.allocate("a", state, complete, models)
					err := validateMembers(f.state)
					if want := membersValid(state, complete, models); want != (err == nil) || err != nil && !errors.Is(err, credential.ErrSchema) {
						t.Fatalf("state %v, complete %v, members %+v: validateMembers = %v; want valid %v", state, complete, models, err, want)
					}
				}
			}
		}
	}
}

// TestValidateMembersProperty repeats the model over two allocations, whose
// facts and pending work must not answer for each other.
func TestValidateMembersProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		f := newMemberFixture()
		valid := true
		for _, id := range []key.AllocationID{"a", "b"} {
			state := rapid.SampledFrom(everyAllocationState).Draw(t, "state")
			complete := rapid.Bool().Draw(t, "complete history")
			models := []memberModel{drawMember(t, "member"), drawMember(t, "sibling")}
			f.allocate(id, state, complete, models)
			valid = valid && membersValid(state, complete, models)
		}
		if err := validateMembers(f.state); valid != (err == nil) {
			t.Fatalf("validateMembers = %v; want valid %v", err, valid)
		} else if err != nil && !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("validateMembers = %v; want ErrSchema", err)
		}
	})
}

func TestValidateMembersRefusesDanglingFacts(t *testing.T) {
	cases := map[string]func(memberFixture){
		"history of no allocation": func(f memberFixture) { f.members.Histories["missing"] = true },
		"fact of another allocation": func(f memberFixture) {
			f.members.Retirements["a/a"] = MemberRetirement{Allocation: "b", Phase: MemberAcknowledged}
		},
		"fact of no allocated key": func(f memberFixture) {
			f.members.Retirements["loose"] = MemberRetirement{Allocation: "a", Phase: MemberAcknowledged}
		},
		"unknown phase": func(f memberFixture) {
			f.members.Retirements["a/a"] = MemberRetirement{Allocation: "a", Phase: MemberAcknowledged + 1}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newMemberFixture()
			f.allocate("a", storage.KeyAllocationAdopted, true, []memberModel{{}})
			f.allocate("b", storage.KeyAllocationAdopted, true, []memberModel{{}})
			if err := validateMembers(f.state); err != nil {
				t.Fatalf("base fixture: %v", err)
			}
			mutate(f)
			if err := validateMembers(f.state); !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("validateMembers = %v; want ErrSchema", err)
			}
		})
	}
}

// work is the accepted model of a member's effective pending work.
type work struct {
	shared bool
	ends   []issuance.ID
}

// acknowledge is the accepted model of what each acknowledgment removes, or
// false when it is refused.
func acknowledge(before work, sharedAck bool, end issuance.ID, holder, grant, grantInEnd bool) (work, bool) {
	if sharedAck {
		if before.shared {
			return work{}, true
		}
		return before, true
	}
	if grant && !grantInEnd {
		return work{}, false
	}
	after := work{shared: before.shared && !grant, ends: before.ends}
	if holder {
		after.ends = slices.DeleteFunc(slices.Clone(before.ends), func(id issuance.ID) bool { return id == end })
	}
	return after, true
}

// ackCase is one acknowledgment of member k, a, against the end rows e1 and e2.
type ackCase struct {
	allocation   storage.KeyAllocationState
	member       memberModel // holder work lives in ends
	holderIn     [2]bool     // e1, e2 list a as a holder key
	grantIn      [2]bool     // e1, e2 list a as a grant key
	sharedAck    bool
	end          int
	holder, grnt bool
}

var ackEnds = [2]issuance.ID{"e1", "e2"}

// TestAcknowledgedMembersModel runs both acknowledgments over every
// combination of a member's work, references, allocation state and request,
// and checks which facts become acknowledged against the accepted rule: only
// an unreferenced Adopted member whose effective work the committing change
// actually removed. Siblings are never acknowledged.
func TestAcknowledgedMembersModel(t *testing.T) {
	bools := []bool{false, true}
	for _, allocation := range everyAllocationState {
		for _, member := range everyMember() {
			if member.holder {
				continue
			}
			for _, sibling := range everyMember() {
				for _, h1 := range bools {
					for _, h2 := range bools {
						for _, g1 := range bools {
							for _, g2 := range bools {
								checkAck(t, sibling, ackCase{allocation, member, [2]bool{h1, h2}, [2]bool{g1, g2}, true, 0, false, false})
								for end := range ackEnds {
									for _, holder := range bools {
										for _, grant := range bools {
											checkAck(t, sibling, ackCase{allocation, member, [2]bool{h1, h2}, [2]bool{g1, g2}, false, end, holder, grant})
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
}

func checkAck(t *testing.T, sibling memberModel, c ackCase) {
	t.Helper()
	f := newMemberFixture()
	keys := f.allocate("a", c.allocation, false, []memberModel{c.member, sibling})
	k := keys[0]
	before := work{shared: c.member.shared}
	for n, id := range ackEnds {
		end := storage.IssuanceEnd{ID: id}
		if c.holderIn[n] {
			end.HolderKeys = []string{k}
			before.ends = append(before.ends, id)
		}
		if c.grantIn[n] {
			end.GrantKeys = []string{k}
		}
		f.state.Ends[id] = end
	}
	var change Change
	var err error
	if c.sharedAck {
		change, err = AcknowledgeKeyDeletion(f.state, k)
	} else {
		request := storage.IssuanceKeyDeletions{ID: ackEnds[c.end]}
		if c.holder {
			request.HolderKeys = []string{k}
		}
		if c.grnt {
			request.GrantKeys = []string{k}
		}
		change, err = AcknowledgeIssuanceKeyDeletions(f.state, request)
	}
	after, accepted := acknowledge(before, c.sharedAck, ackEnds[c.end], c.holder, c.grnt, c.grantIn[c.end])
	if c.sharedAck && c.member.live && c.member.shared {
		accepted = false // AcknowledgeKeyDeletion refuses a referenced key.
	}
	if accepted != (err == nil) {
		t.Fatalf("%+v: acknowledgment err = %v; want accepted %v", c, err, accepted)
	}
	if err != nil {
		return
	}
	got := acknowledgedMembers(f.state, change)
	changed := before.shared != after.shared || !slices.Equal(before.ends, after.ends)
	want := c.allocation == storage.KeyAllocationAdopted && !c.member.live && changed && c.member.fact != MemberAcknowledged
	if fact, ok := got[k]; ok != want || ok && fact != (MemberRetirement{Allocation: "a", Phase: MemberAcknowledged}) {
		t.Fatalf("%+v, sibling %+v: facts = %v; want acknowledged %v", c, sibling, got, want)
	}
	if _, ok := got[keys[1]]; ok {
		t.Fatalf("%+v, sibling %+v: sibling acknowledged by %v", c, sibling, got)
	}
}

// applyStore commits change to s the way mem and bbolt commit a store change,
// with the member facts that change adds or advances.
func applyStore(s State, change Change) State {
	_, next := apply(AdmissionState{}, s, AdmittedChange{Store: &change})
	next.Members = Members{Retirements: maps.Clone(s.Members.Retirements), Histories: maps.Clone(s.Members.Histories)}
	for k, fact := range change.Members.Retirements {
		next.Members.setRetirement(k, fact)
	}
	for id := range change.Members.Histories {
		if next.Members.Histories == nil {
			next.Members.Histories = map[key.AllocationID]bool{}
		}
		next.Members.Histories[id] = true
	}
	return next
}

// memberStore drives real Repository decisions from an empty store and
// checks the complete state after each commit.
type memberStore struct {
	t *testing.T
	s State
}

func (m *memberStore) commit(change Change, err error) Change {
	m.t.Helper()
	if err != nil {
		m.t.Fatal(err)
	}
	m.s = applyStore(m.s, change)
	if err := ValidateState(m.s); err != nil {
		m.t.Fatalf("state after %+v: %v", change, err)
	}
	return change
}

func (m *memberStore) allocate(id key.AllocationID, owner string, use key.Use, keys ...string) {
	m.t.Helper()
	a := storage.KeyAllocation{ID: id, Owner: owner, Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: len(keys), Use: use}}
	change, _, err := BeginKeyAllocation(m.s, a)
	m.commit(change, err)
	if !change.Members.Histories[id] {
		m.t.Fatalf("new Prepare recorded %+v; want complete history", change.Members)
	}
	replay, _, err := BeginKeyAllocation(m.s, a)
	if err != nil || replay.Members.Histories != nil || replay.Allocations != nil {
		m.t.Fatalf("Prepare replay = %+v, %v; want no change", replay, err)
	}
	change, _, err = RecordAllocatedKeys(m.s, id, keys)
	m.commit(change, err)
}

func (m *memberStore) fact(keyID string) MemberPhase {
	return m.s.Members.Retirements[keyID].Phase
}

func holderRef(t *testing.T, id, jwk string) key.Ref {
	t.Helper()
	public, err := key.ParsePublicKey([]byte(jwk))
	if err != nil {
		t.Fatal(err)
	}
	return key.Ref{ID: id, Public: public, Algorithm: key.AlgorithmES256}
}

// TestMemberRetirementGate drives holder and grant keys through each decision
// that queues work and each acknowledgment, and checks that every Adopted
// member's work carries its fact, the phase only advances, siblings keep
// theirs, and a retired member is never queued again.
func TestMemberRetirementGate(t *testing.T) {
	m := &memberStore{t: t, s: emptyStore()}
	m.allocate("h", storage.IssuanceKeyOwner("i"), key.UseCredentialBinding, "h0", "h1")
	m.allocate("d", storage.FlowKeyOwner("f"), key.UseDPoP, "d0", "d1")

	record, records := issuedRecord(t, "i", "one", "two")
	records[0].BoundKey, records[1].BoundKey = "h0", "h1"
	record.Issued[0].BoundKey, record.Issued[1].BoundKey = "h0", "h1"
	record.BoundKeys = []key.Ref{
		holderRef(t, "h0", `{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}`),
		holderRef(t, "h1", `{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`),
	}
	batch, err := AcceptAdd(records, storage.GrantWrite{}, "i")
	if err != nil {
		t.Fatal(err)
	}
	m.commit(Add(m.s, *batch))
	standalone := rec("standalone", credential.DatasetID(ID([]byte("standalone"))), "")
	batch, err = AcceptAdd([]credential.Record{standalone}, storage.GrantWrite{ID: "g", KeyID: "d0", Value: []byte("token"), KeyFlow: "f"}, "")
	if err != nil {
		t.Fatal(err)
	}
	m.commit(Add(m.s, *batch))
	if a := m.s.Allocations; a["h"].State != storage.KeyAllocationAdopted || a["d"].State != storage.KeyAllocationAdopted {
		t.Fatalf("allocations = %+v; want both adopted", a)
	}

	// A failed issuance queues both holder keys in its terminal row.
	change, _, err := PutIssuanceEnd(m.s, storage.IssuanceEndRequest{Record: record, Mode: issuance.EndModeFail, HasCause: true})
	m.commit(change, err)
	if m.fact("h0") != MemberPending || m.fact("h1") != MemberPending || !slices.Equal(m.s.Ends["i"].HolderKeys, []string{"h0", "h1"}) {
		t.Fatalf("End = %+v, facts %+v; want both holder keys pending", m.s.Ends["i"], m.s.Members.Retirements)
	}
	// Acknowledging one holder key leaves its sibling pending; a repeat changes nothing.
	m.commit(AcknowledgeIssuanceKeyDeletions(m.s, storage.IssuanceKeyDeletions{ID: "i", HolderKeys: []string{"h0"}}))
	if m.fact("h0") != MemberAcknowledged || m.fact("h1") != MemberPending {
		t.Fatalf("facts = %+v; want h0 acknowledged and h1 pending", m.s.Members.Retirements)
	}
	if repeat := m.commit(AcknowledgeIssuanceKeyDeletions(m.s, storage.IssuanceKeyDeletions{ID: "i", HolderKeys: []string{"h0"}})); repeat.Members.Retirements != nil {
		t.Fatalf("repeated acknowledgment wrote %+v", repeat.Members)
	}

	// Removing the grant queues its DPoP key in the shared queue.
	grant, _ := LookupGrant(m.s, standalone.Dataset)
	m.commit(DeleteGrant(m.s, standalone.Dataset, grant.Version))
	if !m.s.GrantKeys["d0"] || m.fact("d0") != MemberPending || m.fact("d1") != 0 {
		t.Fatalf("queue %v, facts %+v; want d0 pending and d1 untouched", m.s.GrantKeys, m.s.Members.Retirements)
	}
	m.commit(AcknowledgeKeyDeletion(m.s, "d0"))
	if m.s.GrantKeys["d0"] || m.fact("d0") != MemberAcknowledged {
		t.Fatalf("queue %v, facts %+v; want d0 acknowledged", m.s.GrantKeys, m.s.Members.Retirements)
	}

	// A later failure names both DPoP members as candidates: the retired one
	// is not queued again, its sibling is.
	failed, _ := issuedRecord(t, "j")
	change, end, err := PutIssuanceEnd(m.s, storage.IssuanceEndRequest{Record: failed, Mode: issuance.EndModeReconcile, HasCause: true, CandidateGrantKeys: []string{"d0", "d1"}, CandidateKeyFlow: "f"})
	m.commit(change, err)
	if !slices.Equal(end.GrantKeys, []string{"d1"}) || m.s.GrantKeys["d0"] || m.fact("d0") != MemberAcknowledged || m.fact("d1") != MemberPending {
		t.Fatalf("End grant keys %v, queue %v, facts %+v; want only d1 queued", end.GrantKeys, m.s.GrantKeys, m.s.Members.Retirements)
	}
	m.commit(AcknowledgeIssuanceKeyDeletions(m.s, storage.IssuanceKeyDeletions{ID: "j", GrantKeys: []string{"d1"}}))
	if m.fact("d1") != MemberAcknowledged {
		t.Fatalf("facts = %+v; want d1 acknowledged", m.s.Members.Retirements)
	}
}

// TestValidateStateRefusesGateBypass checks the machine check every adapter
// runs: queued work of a tracked Adopted member without its fact fails, and
// the same work in an allocation without complete history passes.
func TestValidateStateRefusesGateBypass(t *testing.T) {
	m := &memberStore{t: t, s: emptyStore()}
	m.allocate("h", storage.IssuanceKeyOwner("i"), key.UseCredentialBinding, "h0")
	_, records := issuedRecord(t, "i", "one")
	records[0].BoundKey = "h0"
	batch, err := AcceptAdd(records, storage.GrantWrite{}, "i")
	if err != nil {
		t.Fatal(err)
	}
	m.commit(Add(m.s, *batch))
	delete(m.s.Records, ID(records[0].Raw))
	m.s.GrantKeys["h0"] = true
	if err := ValidateState(m.s); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("bypass = %v; want ErrSchema", err)
	}
	m.s.Members.Histories = nil
	if err := ValidateState(m.s); err != nil {
		t.Fatalf("legacy pending work = %v; want valid", err)
	}
}

// commitAdmitted applies an admitted change, member facts included.
func commitAdmitted(t *testing.T, a AdmissionState, s State, change AdmittedChange, err error) (AdmissionState, State) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	next, store := apply(a, s, AdmittedChange{Admission: change.Admission})
	if change.Store != nil {
		store = applyStore(s, *change.Store)
	}
	if err := ValidateState(store); err != nil {
		t.Fatal(err)
	}
	return next, store
}

// TestAddMemberEligibilityPaths checks that a direct Add, an admitted Add and
// a join of the shared grant reach the same member decision over the same
// stored facts, that a refusal leaves no change and no receipt, and that an
// exact earlier receipt stays an observation after its member retired.
func TestAddMemberEligibilityPaths(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	m := &memberStore{t: t, s: s}
	m.allocate("h", storage.IssuanceKeyOwner("child-1"), key.UseCredentialBinding, "h0", "h1", "h2")
	m.allocate("d", storage.FlowKeyOwner("f"), key.UseDPoP, "d0", "d1")
	s = m.s

	firstGrant := storage.GrantWrite{ID: admission.GrantID, KeyID: "d0", Value: []byte("token"), KeyFlow: "f"}
	firstRecords := []credential.Record{rec("one", "d1", "h0"), rec("two", "d1", "h1")}
	_, firstChange, err := AddAdmitted(a, s, ref, firstRecords, firstGrant, "child-1", at(epoch))
	a, s = commitAdmitted(t, a, s, firstChange, err)
	// Retire h1 through the shared queue and acknowledge it; h0 and the grant stay live.
	m.s = s
	two := s.Records[ID([]byte("two"))]
	m.commit(RetireCredential(m.s, ID(two.Raw), two.AddedVersion))
	m.commit(AcknowledgeKeyDeletion(m.s, "h1"))
	s = m.s
	if s.Members.Retirements["h1"].Phase != MemberAcknowledged || s.Allocations["h"].State != storage.KeyAllocationAdopted {
		t.Fatalf("facts %+v, allocation %+v; want h1 acknowledged in Adopted h", s.Members.Retirements, s.Allocations["h"])
	}
	join := storage.GrantWrite{ID: admission.GrantID, KeyID: "d0", Value: []byte("token"), JoinVersion: s.Grants[admission.GrantID].Version}

	legacy := s
	legacy.Members.Histories = nil
	for _, c := range []struct {
		name   string
		s      State
		holder string
		ok     bool
	}{
		{"retired member", s, "h1", false},
		{"retired member of an untracked row", legacy, "h1", false},
		{"never-attached sibling", s, "h2", true},
		{"never-attached member of an untracked row", legacy, "h2", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			batch, err := AcceptAdd([]credential.Record{rec("import", "imported", c.holder)}, storage.GrantWrite{}, "")
			if err != nil {
				t.Fatal(err)
			}
			direct, directErr := Add(c.s, *batch)
			_, admitted, admittedErr := AddAdmitted(a, c.s, ref, []credential.Record{rec("child", "d2", c.holder)}, join, "child-2", at(epoch))
			for path, err := range map[string]error{"direct": directErr, "admitted": admittedErr} {
				if c.ok != (err == nil) || err != nil && !errors.Is(err, storage.ErrConflict) {
					t.Errorf("%s Add of %s = %v; want accepted %v", path, c.holder, err, c.ok)
				}
			}
			if !c.ok && (direct.Records != nil || direct.Allocations != nil || direct.Members.Retirements != nil || admitted.Store != nil || admitted.Admission.Admissions != nil) {
				t.Errorf("refusal changed %+v / %+v", direct, admitted)
			}
			if c.ok {
				commitAdmitted(t, a, c.s, admitted, admittedErr)
			}
		})
	}

	// The shared grant's DPoP key is live by reference, with or without complete history.
	for name, state := range map[string]State{"tracked": s, "untracked": legacy} {
		if _, _, err := AddAdmitted(a, state, ref, []credential.Record{rec("child", "d2", "")}, join, "child-2", at(epoch)); err != nil {
			t.Errorf("%s join of the live shared grant = %v", name, err)
		}
	}

	// The first write's exact receipt is observed again without a new reference or receipt.
	result, replay, err := AddAdmitted(a, s, ref, firstRecords, firstGrant, "child-1", at(epoch))
	if err != nil || result.Outcome != AddReplayed || replay.Store != nil || replay.Admission.Admissions != nil {
		t.Fatalf("receipt replay = %+v, %+v, %v; want an observation", result, replay, err)
	}
}

// TestMemberInterleavingProperty drives generated interleavings of
// standalone imports, credential retirement, plain deletion and the shared
// acknowledgment over one Adopted holder allocation, tracked or legacy, and
// compares every answer and the stored facts with a model of the accepted
// rules. Every committed state must validate.
func TestMemberInterleavingProperty(t *testing.T) {
	keys := []string{"k0", "k1", "k2"}
	rapid.Check(t, func(rt *rapid.T) {
		tracked := rapid.Bool().Draw(rt, "complete history")
		s := emptyStore()
		s.Allocations["h"] = storage.KeyAllocation{
			ID: "h", Owner: storage.IssuanceKeyOwner("i"), State: storage.KeyAllocationAdopted, Keys: keys,
			Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: len(keys), Use: key.UseCredentialBinding},
		}
		if tracked {
			s.Members.Histories = map[key.AllocationID]bool{"h": true}
		}
		refs := map[string][]credential.ID{}
		shared := map[string]bool{}
		facts := map[string]MemberPhase{}
		if !tracked && rapid.Bool().Draw(rt, "legacy pending k2") {
			s.GrantKeys["k2"], shared["k2"] = true, true
		}
		writes := 0
		op := ""
		commit := func(change Change, err error) {
			if err != nil {
				rt.Fatalf("%s = %v", op, err)
			}
			s = applyStore(s, change)
			if err := ValidateState(s); err != nil {
				rt.Fatalf("state after %s: %v", op, err)
			}
		}
		for range rapid.IntRange(1, 30).Draw(rt, "steps") {
			k := rapid.SampledFrom(keys).Draw(rt, "key")
			switch rapid.SampledFrom([]string{"import", "retire", "delete", "acknowledge"}).Draw(rt, "op") {
			case "import":
				writes++
				raw := fmt.Sprintf("import %d", writes)
				record := rec(raw, credential.DatasetID(ID([]byte(raw))), k)
				batch, err := AcceptAdd([]credential.Record{record}, storage.GrantWrite{}, "")
				if err != nil {
					rt.Fatal(err)
				}
				change, err := Add(s, *batch)
				want := facts[k] == 0 && !shared[k] && (len(refs[k]) > 0 || tracked)
				if want != (err == nil) || err != nil && (!errors.Is(err, storage.ErrConflict) || change.Records != nil) {
					rt.Fatalf("import of %s = %+v, %v; want accepted %v (refs %v, queued %v, fact %v)", k, change, err, want, refs[k], shared[k], facts[k])
				}
				if err == nil {
					op = "import"
					commit(change, nil)
					refs[k] = append(refs[k], ID(record.Raw))
				}
			case "retire", "delete":
				if len(refs[k]) == 0 {
					continue
				}
				n := rapid.IntRange(0, len(refs[k])-1).Draw(rt, "record")
				id := refs[k][n]
				refs[k] = slices.Delete(refs[k], n, n+1)
				if rapid.Bool().Draw(rt, "retire") {
					op = "retire"
					commit(RetireCredential(s, id, s.Records[id].AddedVersion))
					if len(refs[k]) == 0 {
						shared[k], facts[k] = true, MemberPending
					}
				} else {
					op = "delete"
					commit(Delete(s, id, s.Records[id].AddedVersion))
				}
			case "acknowledge":
				op = "acknowledge"
				commit(AcknowledgeKeyDeletion(s, k))
				if shared[k] {
					shared[k], facts[k] = false, MemberAcknowledged
				}
			}
			for _, k := range keys {
				if s.GrantKeys[k] != shared[k] || s.Members.Retirements[k].Phase != facts[k] {
					rt.Fatalf("%s: queued %v fact %v; want %v and %v", k, s.GrantKeys[k], s.Members.Retirements[k].Phase, shared[k], facts[k])
				}
			}
		}
	})
}
