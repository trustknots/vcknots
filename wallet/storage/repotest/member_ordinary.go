package repotest

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// OrdinaryMemberHost is what one host process holds when its Repository
// takes only the ordinary calls: the Repository and the Key Store whose
// allocations it records.
type OrdinaryMemberHost struct {
	Repo storage.Repository
	Keys key.AllocatingStore
}

// TestOrdinaryMemberRetirement runs the retirement contract for members of an
// Adopted allocation through the ordinary Repository calls alone, for a
// holder key, a grant's DPoP key and a grant's client instance key. A member
// retired through the shared queue or through an issuance End is refused by
// a direct issuance Add and an import before its acknowledgment, after it and
// after its replay. A refused write leaves no record or grant and changes no
// pending work, terminal decision or allocation answer. Live siblings are
// accepted and still sign, and a holder key that a plain Delete detached
// stays usable.
//
// open returns the first host over fresh stores and a reopen function, which
// returns the host the next process would open over the same stores; the
// test reopens between every step it commits.
func TestOrdinaryMemberRetirement(t *testing.T, open func(t *testing.T) (OrdinaryMemberHost, func() OrdinaryMemberHost)) {
	for _, role := range memberRoles {
		t.Run(role.name, func(t *testing.T) {
			t.Run("retired through the shared queue", func(t *testing.T) {
				m := newOrdinaryMemberRun(t, open, role)
				refs := m.allocate()
				m.attach(refs[0].ID)
				retired := m.attach(refs[1].ID)
				answers := m.allocationAnswers(refs)
				if !role.grant {
					// A plain Delete detaches a holder key without retiring it.
					detached := m.attach(refs[2].ID)
					stored, err := m.repo.Get(t.Context(), detached)
					if err != nil {
						t.Fatal(err)
					}
					if err := m.repo.Delete(t.Context(), detached, stored.AddedVersion); err != nil {
						t.Fatal(err)
					}
					m.reopen()
					m.queued(refs[2].ID, false)
				}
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
				m.refusedUnchanged(refs, answers, refs[1].ID, "")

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
					m.queued(refs[1].ID, false)
					m.refusedUnchanged(refs, answers, refs[1].ID, "")
				}
				m.siblingsAccepted(refs[3].ID, refs[4].ID)
				if !role.grant {
					m.attach(refs[2].ID)
				}
				m.allocationUnchanged(refs, answers)
				m.signs(refs, refs[1].ID)
			})

			t.Run("retired through an issuance End", func(t *testing.T) {
				m := newOrdinaryMemberRun(t, open, role)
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
				// A holder End fails with its stored records, which adopt the
				// allocation; a grant End reconciles an initial batch that
				// stored none, so it fails too.
				if !role.grant {
					if _, err := m.repo.Add(t.Context(), records, storage.GrantWrite{}, rec.ID); err != nil {
						t.Fatal(err)
					}
					m.adopted = true
				}
				answers := m.allocationAnswers(refs)
				m.reopen()
				end, err := m.repo.PutIssuanceEnd(t.Context(), request)
				queued := end.HolderKeys
				if role.grant {
					queued = end.GrantKeys
				}
				if err != nil || !slices.Equal(slices.Sorted(slices.Values(queued)), slices.Sorted(slices.Values([]string{refs[0].ID, refs[1].ID}))) {
					t.Fatalf("End = %+v, %v; want both members queued", end, err)
				}
				m.reopen()
				m.refusedUnchanged(refs, answers, refs[0].ID, rec.ID)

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
					// Each acknowledgment leaves only the sibling's work pending.
					end, ok, err := m.repo.LookupIssuanceEnd(t.Context(), rec.ID)
					pending := end.HolderKeys
					if role.grant {
						pending = end.GrantKeys
					}
					if err != nil || !ok || !slices.Equal(pending, []string{refs[1].ID}) {
						t.Fatalf("LookupIssuanceEnd = %+v, %t, %v; want only %s pending", end, ok, err, refs[1].ID)
					}
					for _, c := range []struct {
						keyID string
						want  bool
					}{{refs[0].ID, false}, {refs[1].ID, true}} {
						if referenced, err := m.repo.KeyReferenced(t.Context(), c.keyID); err != nil || referenced != c.want {
							t.Fatalf("KeyReferenced %s = %t, %v; want %t", c.keyID, referenced, err, c.want)
						}
					}
					// The acknowledged member and its still pending sibling are both refused.
					m.refusedUnchanged(refs, answers, refs[0].ID, rec.ID)
					m.refusedUnchanged(refs, answers, refs[1].ID, rec.ID)
				}
				m.siblingsAccepted(refs[3].ID, refs[4].ID)
				m.allocationUnchanged(refs, answers)
				m.signs(refs, refs[0].ID)
			})
		})
	}
}

// newOrdinaryMemberRun drives a host by a direct issuance Add and an import;
// a direct Add attaches the first member, and an import a live sibling.
func newOrdinaryMemberRun(t *testing.T, open func(t *testing.T) (OrdinaryMemberHost, func() OrdinaryMemberHost), role memberRole) *memberRun {
	t.Helper()
	host, reopen := open(t)
	m := newMemberRun(t, role, memberWrites[:2], memberWrites[0], memberWrites[1])
	set := func(host OrdinaryMemberHost) { m.repo, m.keys = host.Repo, host.Keys }
	set(host)
	m.reopen = func() { set(reopen()) }
	return m
}

// allocationAnswers returns the allocation's own answer, then the answer
// KeyAllocationOf gives for each member.
func (m *memberRun) allocationAnswers(refs []key.Ref) []storage.KeyAllocation {
	m.t.Helper()
	got, ok, err := m.repo.LookupKeyAllocation(m.t.Context(), m.allocation)
	if err != nil || !ok || got.State != storage.KeyAllocationAdopted {
		m.t.Fatalf("LookupKeyAllocation = %+v, %t, %v; want an Adopted allocation", got, ok, err)
	}
	answers := []storage.KeyAllocation{got}
	for _, ref := range refs {
		of, ok, err := m.repo.KeyAllocationOf(m.t.Context(), ref.ID)
		if err != nil || !ok {
			m.t.Fatalf("KeyAllocationOf %s = %+v, %t, %v", ref.ID, of, ok, err)
		}
		answers = append(answers, of)
	}
	return answers
}

// allocationUnchanged checks that every allocation answer is still want.
func (m *memberRun) allocationUnchanged(refs []key.Ref, want []storage.KeyAllocation) {
	m.t.Helper()
	if got := m.allocationAnswers(refs); !reflect.DeepEqual(got, want) {
		m.t.Fatalf("allocation answers = %+v; want %+v", got, want)
	}
}

// memberObservation is what a refused write must leave as it found it.
type memberObservation struct {
	pending    []string
	referenced bool
	end        storage.IssuanceEnd
	ended      bool
}

func (m *memberRun) observe(keyID string, end issuance.ID) memberObservation {
	m.t.Helper()
	pending, err := m.repo.ListPendingKeyDeletions(m.t.Context())
	if err != nil {
		m.t.Fatal(err)
	}
	o := memberObservation{pending: slices.Sorted(slices.Values(pending))}
	if o.referenced, err = m.repo.KeyReferenced(m.t.Context(), keyID); err != nil {
		m.t.Fatal(err)
	}
	if end != "" {
		if o.end, o.ended, err = m.repo.LookupIssuanceEnd(m.t.Context(), end); err != nil || !o.ended {
			m.t.Fatalf("LookupIssuanceEnd = %+v, %t, %v", o.end, o.ended, err)
		}
	}
	return o
}

// refusedUnchanged checks that each route refuses keyID with ErrConflict,
// and that after a reopen the write left no record or grant, the same
// pending work and terminal decision end, and every allocation answer want.
func (m *memberRun) refusedUnchanged(refs []key.Ref, want []storage.KeyAllocation, keyID string, end issuance.ID) {
	m.t.Helper()
	for _, w := range m.routes {
		before := m.observe(keyID, end)
		record, err := w.add(m, keyID, "")
		if !errors.Is(err, storage.ErrConflict) {
			m.t.Fatalf("%s of retired %s member %s = %v; want ErrConflict", w.name, m.role.name, keyID, err)
		}
		m.reopen()
		if _, err := m.repo.Get(m.t.Context(), id(record)); !errors.Is(err, storage.ErrNotFound) {
			m.t.Fatalf("%s refused but Get = %v; want ErrNotFound", w.name, err)
		}
		if grant, ok, err := m.repo.LookupGrant(m.t.Context(), record.Dataset); err != nil || ok {
			m.t.Fatalf("%s refused but LookupGrant = %+v, %t, %v", w.name, grant, ok, err)
		}
		if after := m.observe(keyID, end); !reflect.DeepEqual(after, before) {
			m.t.Fatalf("%s refused but changed %+v to %+v", w.name, before, after)
		}
		m.allocationUnchanged(refs, want)
	}
}
