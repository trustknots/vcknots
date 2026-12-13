package repotest

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// MemberHost is what one host process holds: its Repository and the Key
// Store whose allocations the Repository records.
type MemberHost struct {
	Repo storage.AdmissionRepository
	Keys key.AllocatingStore
}

// memberRole is how a write names a member of one allocation use.
type memberRole struct {
	name string
	use  key.Use
	// grant reports whether the member is a grant key, retired with the
	// grant and named by an End as a candidate, rather than a holder key.
	grant bool
	// bind puts keyID into the write, as its bound key or a grant key.
	bind func(record *credential.Record, grant *storage.GrantWrite, keyID string)
}

var memberRoles = []memberRole{
	{"holder", key.UseCredentialBinding, false, func(record *credential.Record, _ *storage.GrantWrite, keyID string) {
		record.BoundKey = keyID
	}},
	{"dpop", key.UseDPoP, true, func(_ *credential.Record, grant *storage.GrantWrite, keyID string) {
		grant.KeyID = keyID
	}},
	{"client instance", key.UseClientInstance, true, func(_ *credential.Record, grant *storage.GrantWrite, keyID string) {
		grant.ClientInstanceKeyID = keyID
	}},
}

// TestMemberRetirement runs the retirement contract for members of an
// Adopted allocation, for each use: a holder key, a grant's DPoP key and a
// grant's client instance key. A member retired through the shared queue or
// through an issuance End is refused by a direct issuance Add, an import and
// an admitted Add, before and after its acknowledgment, while its live
// siblings are accepted on each route and still sign.
//
// open returns the first host over fresh stores and a reopen function, which
// returns the host the next process would open over the same stores; the
// test reopens between every step it commits. The repository reads clock.
func TestMemberRetirement(t *testing.T, open func(t *testing.T, clock func() time.Time) (MemberHost, func() MemberHost)) {
	for _, role := range memberRoles {
		t.Run(role.name, func(t *testing.T) {
			t.Run("retired through the shared queue", func(t *testing.T) {
				m := newAdmittedMemberRun(t, open, role)
				refs := m.allocate()
				m.attach(refs[0].ID)
				retired := m.attach(refs[1].ID)
				m.reopen()
				stored, err := m.repo.Get(t.Context(), retired)
				if err != nil {
					t.Fatal(err)
				}
				// Retiring the member's only record frees a holder key, and
				// detaches the grant, which frees its keys.
				if err := m.repo.RetireCredential(t.Context(), retired, stored.AddedVersion); err != nil {
					t.Fatal(err)
				}
				m.reopen()
				m.queued(refs[1].ID, true)
				m.refusedOnEveryRoute(refs[1].ID)

				// The Wallet retires the key in the Key Store, then acknowledges
				// it; a reply lost after the commit makes it acknowledge again.
				if err := m.keys.Retire(t.Context(), m.allocation, refs[1].ID); err != nil {
					t.Fatal(err)
				}
				for range 2 {
					if err := m.repo.AcknowledgeKeyDeletion(t.Context(), refs[1].ID); err != nil {
						t.Fatal(err)
					}
					m.reopen()
				}
				m.queued(refs[1].ID, false)
				m.refusedOnEveryRoute(refs[1].ID)
				m.siblingsAccepted(refs[3].ID, refs[4].ID)
				m.signs(refs, refs[1].ID)
			})

			t.Run("retired through an issuance End", func(t *testing.T) {
				m := newAdmittedMemberRun(t, open, role)
				rec, records, err := namedIssuance(m.prefix, "/end")
				if err != nil {
					t.Fatal(err)
				}
				// The ending issuance owns a holder allocation.
				m.owner = rec.ID
				refs := m.allocate()
				request := storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true}
				if role.grant {
					// A live grant adopts the allocation; the End reconciling the
					// initial batch names two unreferenced members as candidates.
					m.attach(refs[2].ID)
					request.Mode = issuance.EndModeReconcile
					request.CandidateGrantKeys, request.CandidateKeyFlow = slices.Sorted(slices.Values([]string{refs[0].ID, refs[1].ID})), m.flow
				} else {
					for n := range records {
						records[n].BoundKey, rec.Issued[n].BoundKey = refs[n].ID, refs[n].ID
					}
					rec.BoundKeys = refs[:len(records)]
					request.Record = rec
				}
				if _, err := issuance.Restore(rec); err != nil {
					t.Fatal(err)
				}
				admission := m.admit()
				m.adopted = true
				// A holder End fails with its stored records; a grant End
				// reconciles an initial batch that stored none, so it fails too.
				if !role.grant {
					if _, err := m.admission.AddAdmitted(t.Context(), admission, records, storage.GrantWrite{}, rec.ID); err != nil {
						t.Fatal(err)
					}
				}
				m.reopen()
				end, err := m.admission.PutIssuanceEndAdmitted(t.Context(), admission, request)
				queued := end.HolderKeys
				if role.grant {
					queued = end.GrantKeys
				}
				if err != nil || !slices.Equal(slices.Sorted(slices.Values(queued)), slices.Sorted(slices.Values([]string{refs[0].ID, refs[1].ID}))) {
					t.Fatalf("End = %+v, %v; want both members queued", end, err)
				}
				m.reopen()
				m.refusedOnEveryRoute(refs[0].ID)

				if err := m.keys.Retire(t.Context(), m.allocation, refs[0].ID); err != nil {
					t.Fatal(err)
				}
				acknowledged := storage.IssuanceKeyDeletions{ID: rec.ID, HolderKeys: []string{refs[0].ID}}
				if role.grant {
					acknowledged = storage.IssuanceKeyDeletions{ID: rec.ID, GrantKeys: []string{refs[0].ID}}
				}
				for range 2 {
					if err := m.repo.AcknowledgeIssuanceKeyDeletions(t.Context(), acknowledged); err != nil {
						t.Fatal(err)
					}
					m.reopen()
				}
				// The acknowledged member and its still pending sibling are both refused.
				m.refusedOnEveryRoute(refs[0].ID)
				m.refusedOnEveryRoute(refs[1].ID)
				if referenced, err := m.repo.KeyReferenced(t.Context(), refs[0].ID); err != nil || referenced {
					t.Fatalf("KeyReferenced of the acknowledged member = %t, %v", referenced, err)
				}
				m.siblingsAccepted(refs[3].ID, refs[4].ID)
				m.signs(refs, refs[0].ID)
			})
		})
	}
}

// memberRun is one host's stores and a five-member allocation of one role
// that the run adopts.
type memberRun struct {
	t *testing.T
	// repo is the host's Repository; admission is the same Repository when
	// the host decides admissions, and nil for an ordinary host.
	repo      storage.Repository
	admission storage.AdmissionRepository
	keys      key.AllocatingStore
	// reopen replaces the host with the one the next process opens.
	reopen func()
	role   memberRole
	// routes are the writes the host takes; adopt is the one that attaches
	// the first member and sibling the one that attaches each live sibling.
	routes         []memberWrite
	adopt, sibling memberWrite
	prefix         string
	// flow and owner are the flow and issuance that may adopt the allocation.
	flow       string
	owner      issuance.ID
	namespace  string
	adopted    bool
	admissions byte
	allocation key.AllocationID
	writes     int
}

func newAdmittedMemberRun(t *testing.T, open func(t *testing.T, clock func() time.Time) (MemberHost, func() MemberHost), role memberRole) *memberRun {
	t.Helper()
	host, reopen := open(t, func() time.Time { return AdmissionEpoch })
	namespace, err := host.Repo.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	m := newMemberRun(t, role, memberWrites, memberWrites[2], memberWrites[2])
	m.namespace = namespace
	set := func(host MemberHost) { m.repo, m.admission, m.keys = host.Repo, host.Repo, host.Keys }
	set(host)
	m.reopen = func() { set(reopen()) }
	return m
}

func newMemberRun(t *testing.T, role memberRole, routes []memberWrite, adopt, sibling memberWrite) *memberRun {
	prefix := t.Name()
	return &memberRun{t: t, role: role, routes: routes, adopt: adopt, sibling: sibling, prefix: prefix, flow: prefix + "/flow", owner: issuance.ID(prefix + "/owner")}
}

// admit allocates a new active admission, so each admitted write has its own grant.
func (m *memberRun) admit() issuance.AdmissionRef {
	m.t.Helper()
	m.admissions++
	request := storage.CreationRequest{Namespace: m.namespace, RetryID: RetryID(m.admissions), NotAfter: AdmissionEpoch.Add(time.Hour), Kind: storage.AdmissionInitial}
	result, err := m.admission.AllocateAdmission(m.t.Context(), request, storage.AdmissionPolicy{Lifetime: 2 * time.Hour})
	if err != nil || result.Status != storage.AdmissionActive {
		m.t.Fatalf("AllocateAdmission = %+v, %v", result, err)
	}
	return result.Admission.Ref
}

// allocate creates five keys of the role's use in the Key Store and records
// them, owned by the run's issuance for a holder key and its flow otherwise.
func (m *memberRun) allocate() []key.Ref {
	m.t.Helper()
	owner := storage.IssuanceKeyOwner(m.owner)
	if m.role.grant {
		owner = storage.FlowKeyOwner(m.flow)
	}
	a := storage.KeyAllocation{
		ID: key.AllocationID(m.prefix + "/keys"), Owner: owner,
		Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 5, Use: m.role.use},
	}
	if _, err := m.repo.BeginKeyAllocation(m.t.Context(), a); err != nil {
		m.t.Fatal(err)
	}
	refs, err := m.keys.Allocate(m.t.Context(), a.ID, a.Spec)
	if err != nil {
		m.t.Fatal(err)
	}
	ids := make([]string, len(refs))
	for n, ref := range refs {
		ids[n] = ref.ID
	}
	if _, err := m.repo.RecordAllocatedKeys(m.t.Context(), a.ID, ids); err != nil {
		m.t.Fatal(err)
	}
	m.allocation = a.ID
	return refs
}

// attach adds one record that alone names keyID, by an admitted Add; the
// first one names the owning issuance, and a grant names the owning flow.
func (m *memberRun) attach(keyID string) credential.ID {
	m.t.Helper()
	var owner issuance.ID
	if !m.adopted {
		owner, m.adopted = m.owner, true
	}
	record, err := m.adopt.add(m, keyID, owner)
	if err != nil {
		m.t.Fatalf("admitted Add of %s = %v", keyID, err)
	}
	return id(record)
}

// write builds a record in a Dataset of its own and the grant that names
// keyID in the role, with grantID as the grant's ID.
func (m *memberRun) write(keyID, grantID string) (credential.Record, storage.GrantWrite) {
	m.t.Helper()
	m.writes++
	record, err := namedFixture(fmt.Sprintf("%s/w%d", m.prefix, m.writes), "")
	if err != nil {
		m.t.Fatal(err)
	}
	record.BoundKey = ""
	var grant storage.GrantWrite
	if m.role.grant {
		grant = storage.GrantWrite{ID: grantID, KeyFlow: m.flow, Value: []byte("grant")}
	}
	m.role.bind(&record, &grant, keyID)
	return record, grant
}

// memberWrite is one route that adds a record naming keyID. An issuance Add
// takes the issuance the caller names, or uses its own; an import has none.
type memberWrite struct {
	name string
	add  func(m *memberRun, keyID string, owner issuance.ID) (credential.Record, error)
}

var memberWrites = []memberWrite{
	{"direct issuance Add", func(m *memberRun, keyID string, owner issuance.ID) (credential.Record, error) {
		record, grant := m.write(keyID, fmt.Sprintf("%s/grant-%d", m.prefix, m.writes+1))
		if owner == "" {
			owner = issuance.ID(fmt.Sprintf("%s/direct-%d", m.prefix, m.writes))
		}
		_, err := m.repo.Add(m.t.Context(), []credential.Record{record}, grant, owner)
		return record, err
	}},
	{"import", func(m *memberRun, keyID string, _ issuance.ID) (credential.Record, error) {
		record, grant := m.write(keyID, fmt.Sprintf("%s/grant-%d", m.prefix, m.writes+1))
		record.Dataset, record.Issuance = credential.DatasetID(id(record)), credential.IssuanceSnapshot{}
		if record.BoundKey != "" {
			public, err := key.ParsePublicKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
			if err != nil {
				m.t.Fatal(err)
			}
			record.HolderPublic = &public
		}
		_, err := m.repo.Add(m.t.Context(), []credential.Record{record}, grant, "")
		return record, err
	}},
	{"admitted Add", func(m *memberRun, keyID string, owner issuance.ID) (credential.Record, error) {
		ref := m.admit()
		result, err := m.admission.GetAdmission(m.t.Context(), ref)
		if err != nil {
			m.t.Fatal(err)
		}
		record, grant := m.write(keyID, result.Admission.GrantID)
		if owner == "" {
			owner = issuance.ID(fmt.Sprintf("%s/admitted-%d", m.prefix, m.writes))
		}
		_, err = m.admission.AddAdmitted(m.t.Context(), ref, []credential.Record{record}, grant, owner)
		if err == nil {
			return record, nil
		}
		if _, ok, lookupErr := m.admission.LookupAddReceipt(m.t.Context(), ref, owner); lookupErr != nil || ok {
			m.t.Fatalf("refused admitted Add left a receipt: %t, %v", ok, lookupErr)
		}
		return record, err
	}},
}

// refusedOnEveryRoute checks that each route refuses keyID with ErrConflict
// and stores no record, across a reopen.
func (m *memberRun) refusedOnEveryRoute(keyID string) {
	m.t.Helper()
	for _, w := range m.routes {
		record, err := w.add(m, keyID, "")
		if !errors.Is(err, storage.ErrConflict) {
			m.t.Fatalf("%s of retired %s member %s = %v; want ErrConflict", w.name, m.role.name, keyID, err)
		}
		m.reopen()
		if _, err := m.repo.Get(m.t.Context(), id(record)); !errors.Is(err, storage.ErrNotFound) {
			m.t.Fatalf("%s refused but Get = %v; want ErrNotFound", w.name, err)
		}
	}
}

// siblingsAccepted adds one record naming first by the run's sibling route
// and one naming direct by a direct Add, each a live sibling, and checks the
// allocation keeps every member in order.
func (m *memberRun) siblingsAccepted(first, direct string) {
	m.t.Helper()
	for _, c := range []struct {
		w     memberWrite
		keyID string
	}{{m.sibling, first}, {memberWrites[0], direct}} {
		record, err := c.w.add(m, c.keyID, "")
		if err != nil {
			m.t.Fatalf("%s of live %s sibling %s = %v", c.w.name, m.role.name, c.keyID, err)
		}
		m.reopen()
		if _, err := m.repo.Get(m.t.Context(), id(record)); err != nil {
			m.t.Fatalf("sibling record: %v", err)
		}
		if referenced, err := m.repo.KeyReferenced(m.t.Context(), c.keyID); err != nil || !referenced {
			m.t.Fatalf("KeyReferenced of sibling %s = %t, %v", c.keyID, referenced, err)
		}
	}
	got, ok, err := m.repo.LookupKeyAllocation(m.t.Context(), m.allocation)
	if err != nil || !ok || got.State != storage.KeyAllocationAdopted || len(got.Keys) != 5 || got.Keys[3] != first || got.Keys[4] != direct {
		m.t.Fatalf("LookupKeyAllocation = %+v, %t, %v; want the five members of an Adopted allocation", got, ok, err)
	}
}

// queued checks whether keyID waits in the shared retirement queue.
func (m *memberRun) queued(keyID string, want bool) {
	m.t.Helper()
	pending, err := m.repo.ListPendingKeyDeletions(m.t.Context())
	if err != nil || slices.Contains(pending, keyID) != want {
		m.t.Fatalf("ListPendingKeyDeletions = %v, %v; want %s queued %t", pending, err, keyID, want)
	}
	if referenced, err := m.repo.KeyReferenced(m.t.Context(), keyID); err != nil || referenced != want {
		m.t.Fatalf("KeyReferenced %s = %t, %v; want %t", keyID, referenced, err, want)
	}
}

// signs checks after a reopen that the retired key no longer signs and that
// every other member still does.
func (m *memberRun) signs(refs []key.Ref, retired string) {
	m.t.Helper()
	m.reopen()
	message := []byte("member retirement")
	for _, ref := range refs {
		signature, err := m.keys.Sign(m.t.Context(), ref.ID, key.AlgorithmES256, message)
		switch {
		case ref.ID == retired && !errors.Is(err, key.ErrInvalidated):
			m.t.Fatalf("Sign with retired %s = %v; want ErrInvalidated", ref.ID, err)
		case ref.ID != retired && (err != nil || len(signature) == 0):
			m.t.Fatalf("Sign with live %s = %d bytes, %v", ref.ID, len(signature), err)
		}
	}
}
