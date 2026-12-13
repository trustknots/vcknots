package status_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"pgregory.net/rapid"
)

type refreshReferenceCase struct {
	initial, stored credential.StatusCheck
	outcome         *wallet.StatusOutcome
	deadline        time.Time
}

func drawRefreshReferenceCase(r *rapid.T, ref credential.StatusReference, category, label string) refreshReferenceCase {
	now := fixture.Now
	deadline := now.Add(time.Duration(rapid.IntRange(1, 60).Draw(r, label+" wait")) * time.Minute)
	before := credential.StatusCheck{
		Reference: ref, Meaning: credential.MeaningValid,
		CheckedAt: now.Add(-time.Hour), RecheckAfter: now,
	}
	after := credential.StatusCheck{
		Reference: ref, Meaning: credential.MeaningValid, Value: ref.Index + 1,
		CheckedAt: now, RecheckAfter: deadline,
	}
	future, final := before, before
	future.RecheckAfter = deadline
	final.Meaning, final.Final = credential.MeaningRevoked, true
	overdue := before
	overdue.RecheckAfter = now.Add(-time.Minute)
	changed := after
	changed.Meaning = credential.MeaningRevoked
	failed := wallet.StatusOutcome{Err: wallet.ErrUnavailable}
	return map[string]refreshReferenceCase{
		"change":              {overdue, changed, &wallet.StatusOutcome{Check: changed}, deadline},
		"same":                {before, after, &wallet.StatusOutcome{Check: after}, deadline},
		"future":              {future, future, nil, deadline},
		"final":               {final, final, nil, time.Time{}},
		"missing unavailable": {outcome: &failed},
		"due unavailable":     {before, before, &failed, time.Time{}},
	}[category]
}

func TestRefreshStatusScheduleProperty(t *testing.T) {
	options, format, issuer := scenario.Options(t)
	rapid.Check(t, func(r *rapid.T) {
		type expectedQuery struct {
			reference credential.StatusReference
			outcome   wallet.StatusOutcome
		}
		type location struct {
			uri   string
			index int
		}
		o := options
		o.Repository = mem.New()

		batches := make(map[string]map[int]expectedQuery)
		stored := make(map[credential.ID]map[location]credential.StatusCheck)
		wantEvents := make(map[credential.StatusChangeEvent]int)
		var unavailable bool
		var wantNext time.Time
		categories := []string{"change", "same", "future", "final", "missing unavailable", "due unavailable"}
		noDeadline := rapid.Bool().Draw(r, "no eligible deadline")
		if noDeadline {
			categories = categories[3:]
		}
		count := rapid.IntRange(2, 4).Draw(r, "credentials")
		for owner := range count {
			var refs []credential.StatusReference
			var initial []credential.StatusCheck
			expected := make(map[location]credential.StatusCheck)
			var changes []credential.StatusChangeEvent
			refCount := rapid.IntRange(2, 4).Draw(r, fmt.Sprintf("credential %d references", owner))
			for slot := range refCount {
				ref := statusReference(2*owner + slot/2)
				if slot%2 != 0 {
					ref.URI += "/other"
				}
				refs = append(refs, ref)
				label := fmt.Sprintf("credential %d reference %d", owner, slot)
				choices := categories
				if owner == 0 && slot < 2 && !noDeadline {
					choices = []string{[2]string{"change", "same"}[slot]}
				}
				category := rapid.SampledFrom(choices).Draw(r, label+" category")
				model := drawRefreshReferenceCase(r, ref, category, label)

				if !model.initial.CheckedAt.IsZero() {
					initial = append(initial, model.initial)
				}
				if !model.stored.CheckedAt.IsZero() {
					expected[location{ref.URI, ref.Index}] = model.stored
				}
				if model.initial.Meaning != model.stored.Meaning {
					changes = append(changes, credential.StatusChangeEvent{From: model.initial.Meaning, To: model.stored.Meaning})
				}
				if model.outcome != nil {
					if batches[ref.URI] == nil {
						batches[ref.URI] = make(map[int]expectedQuery)
					}
					batches[ref.URI][ref.Index] = expectedQuery{ref, *model.outcome}
					unavailable = unavailable || model.outcome.Err != nil
				}
				if !model.deadline.IsZero() && (wantNext.IsZero() || model.deadline.Before(wantNext)) {
					wantNext = model.deadline
				}
			}
			refs = rapid.Permutation(refs).Draw(r, fmt.Sprintf("credential %d reference order", owner))
			id := storeStatusCredential(t, o, format, issuer, fmt.Sprintf("Holder %d", owner), refs, initial)
			stored[id] = expected
			for _, event := range changes {
				event.ID = id
				wantEvents[event]++
			}
		}

		o.Status = []wallet.StatusResolver{scenario.StatusResolver{
			ListMechanism: statusReference(0).Mechanism,
			ResolveBatch: func(_ context.Context, uri string, _ credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
				batch, ok := batches[uri]
				if !ok || len(queries) != len(batch) {
					r.Fatalf("unexpected batch for %q: got %+v, want %+v", uri, queries, batch)
				}
				delete(batches, uri)
				outcomes := make([]wallet.StatusOutcome, len(queries))
				for n, query := range queries {
					want, ok := batch[query.Reference.Index]
					if !ok || !reflect.DeepEqual(query.Reference, want.reference) {
						r.Fatalf("unexpected reference in %q: %+v, remaining outcomes %+v", uri, query.Reference, batch)
					}
					delete(batch, query.Reference.Index)
					outcomes[n] = want.outcome
				}
				return outcomes, nil
			},
		}}
		w, err := wallet.New(o)
		if err != nil {
			r.Fatal(err)
		}
		next, events, err := w.Credentials().RefreshStatus(r.Context())
		if unavailable && !errors.Is(err, wallet.ErrUnavailable) || !unavailable && err != nil {
			r.Fatalf("refresh error = %v, want unavailable = %v", err, unavailable)
		}
		if len(batches) != 0 || !next.Equal(wantNext) {
			r.Fatalf("missing batches = %+v, next = %v, want %v", batches, next, wantNext)
		}
		gotEvents := make(map[credential.StatusChangeEvent]int)
		for _, event := range events {
			gotEvents[event]++
		}
		if !maps.Equal(gotEvents, wantEvents) {
			r.Fatalf("events = %+v, want %+v", gotEvents, wantEvents)
		}
		for id, expected := range stored {
			record, err := o.Repository.Get(r.Context(), id)
			if err != nil {
				r.Fatal(err)
			}
			if len(record.StatusChecks) != len(expected) {
				r.Fatalf("%s: stored checks = %+v, want %+v", id, record.StatusChecks, expected)
			}
			for _, check := range record.StatusChecks {
				key := location{check.Reference.URI, check.Reference.Index}
				want, ok := expected[key]
				if !ok || !reflect.DeepEqual(check, want) {
					r.Fatalf("%s: unexpected stored check %+v, remaining checks %+v", id, check, expected)
				}
				delete(expected, key)
			}
		}
	})
}
