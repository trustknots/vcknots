package status_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/storage"
)

func statusReference(index int) credential.StatusReference {
	return credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://status.example/list", Index: index, Purpose: "revocation", Size: 1}
}

func storeStatusCredential(t *testing.T, o wallet.Options, f *scenario.SignedFormat, resolver *scenario.IssuerResolver, name string, refs []credential.StatusReference, checks []credential.StatusCheck) credential.ID {
	t.Helper()
	c := scenario.SeedCredential(t, o, f, resolver, scenario.Payload{Name: name, Status: refs})
	record, err := o.Repository.Get(t.Context(), c.ID())
	if err != nil {
		t.Fatal(err)
	}
	record.StatusChecks = checks
	if _, err := o.Repository.Put(t.Context(), record, record.Version); err != nil {
		t.Fatal(err)
	}
	return c.ID()
}

func TestRefreshStatusOncePerURI(t *testing.T) {
	o, f, resolver := scenario.Options(t)
	ids := make(map[int]credential.ID)
	for n, name := range []string{"Ada", "Grace"} {
		id := storeStatusCredential(t, o, f, resolver, name, []credential.StatusReference{statusReference(n)}, nil)
		ids[n] = id
		if n == 1 {
			record, err := o.Repository.Get(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			record.Verification.Issuer.Value = "CN=Other"
			if _, err := o.Repository.Put(t.Context(), record, record.Version); err != nil {
				t.Fatal(err)
			}
		}
	}
	resolver.ResolveFunc = func(request credential.ResolveRequest) (credential.ResolvedKeys, error) {
		resolved := resolver.Keys
		resolved.Identity.Value = request.ClaimedIssuer
		return resolved, nil
	}
	calls := 0
	o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: statusReference(0).Mechanism, ResolveBatch: func(ctx context.Context, uri string, _ credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
		calls++
		if uri != statusReference(0).URI || len(queries) != 2 {
			t.Fatalf("batch: uri=%s queries=%+v", uri, queries)
		}
		outcomes := make([]wallet.StatusOutcome, len(queries))
		for n, query := range queries {
			issuer := "CN=Issuer"
			if query.Reference.Index == 1 {
				issuer = "CN=Other"
			}
			if _, err := query.Trust.ResolveKey(ctx, credential.KeyLocator{}, issuer, credential.VerificationTime{Now: fixture.Now}); err != nil {
				t.Fatalf("query trust was shared across credentials: %v", err)
			}
			meaning := credential.MeaningRevoked
			if query.Reference.Index == 1 {
				meaning = credential.MeaningSuspended
			}
			outcomes[n].Check = credential.StatusCheck{Reference: query.Reference, Meaning: meaning, CheckedAt: fixture.Now, RecheckAfter: fixture.Now.Add(time.Hour)}
		}
		return outcomes, nil
	}}}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	next, events, err := w.Credentials().RefreshStatus(t.Context())
	if err != nil || calls != 1 || len(events) != 2 || !next.Equal(fixture.Now.Add(time.Hour)) {
		t.Fatalf("refresh: next=%v events=%+v calls=%d err=%v", next, events, calls, err)
	}
	for _, event := range events {
		want := credential.MeaningRevoked
		if event.ID == ids[1] {
			want = credential.MeaningSuspended
		}
		stored, err := w.Credentials().Get(t.Context(), event.ID)
		if err != nil || len(stored.StatusChecks()) != 1 || stored.StatusChecks()[0].Meaning != want || event.From != credential.MeaningUnknown || event.To != want {
			t.Fatalf("per-index result: %+v status=%+v err=%v", event, stored.StatusChecks(), err)
		}
	}
}

func TestRefreshStatusNextCheckAt(t *testing.T) {
	o, f, resolver := scenario.Options(t)
	now := fixture.Now
	o.Now = func() time.Time { return now }
	refs := []credential.StatusReference{statusReference(0), statusReference(1), statusReference(2)}
	checks := []credential.StatusCheck{
		{Reference: refs[0], Meaning: credential.MeaningValid, CheckedAt: now.Add(-time.Hour), RecheckAfter: now},
		{Reference: refs[1], Meaning: credential.MeaningValid, CheckedAt: now, RecheckAfter: now.Add(20 * time.Minute)},
		{Reference: refs[2], Meaning: credential.MeaningRevoked, Final: true, CheckedAt: now.Add(-time.Hour), RecheckAfter: now.Add(-time.Minute)},
	}
	id := storeStatusCredential(t, o, f, resolver, "Ada", refs, checks)
	calls := 0
	o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: refs[0].Mechanism, ResolveBatch: func(_ context.Context, _ string, _ credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
		calls++
		if len(queries) != 1 || !queries[0].Reference.Equal(refs[0]) {
			t.Fatalf("resolved future or final reference: %+v", queries)
		}
		return []wallet.StatusOutcome{{Check: credential.StatusCheck{Reference: refs[0], Meaning: credential.MeaningValid, Value: 9, Message: "new message", CheckedAt: now, RecheckAfter: now.Add(10 * time.Minute)}}}, nil
	}}}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range []time.Time{now.Add(10 * time.Minute), now.Add(10 * time.Minute), now.Add(20 * time.Minute)} {
		if n == 2 {
			now = now.Add(11 * time.Minute)
		}
		next, events, err := w.Credentials().RefreshStatus(t.Context())
		if err != nil || !next.Equal(want) || len(events) != 0 {
			t.Fatalf("cycle %d: next=%v want=%v events=%+v err=%v", n, next, want, events, err)
		}
	}
	stored, err := w.Credentials().Get(t.Context(), id)
	if err != nil || calls != 2 || !reflect.DeepEqual(stored.StatusChecks()[2], checks[2]) {
		t.Fatalf("final check changed: calls=%d checks=%+v err=%v", calls, stored.StatusChecks(), err)
	}
}

func TestRefreshStatusIdenticalObservation(t *testing.T) {
	o, f, issuer := scenario.Options(t)
	ref := statusReference(0)
	check := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now, RecheckAfter: fixture.Now}
	id := storeStatusCredential(t, o, f, issuer, "Ada", []credential.StatusReference{ref}, []credential.StatusCheck{check})
	o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: ref.Mechanism, ResolveFunc: func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error) {
		return check, nil
	}}}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	before, err := o.Repository.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	next, events, err := w.Credentials().RefreshStatus(t.Context())
	if err != nil || len(events) != 0 || !next.Equal(fixture.Now.Add(5*time.Minute)) {
		t.Fatalf("identical observation: next=%v events=%+v err=%v", next, events, err)
	}
	after, err := o.Repository.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if after.Version != before.Version {
		t.Fatalf("identical observation wrote a record: version %d, want %d", after.Version, before.Version)
	}
}

func TestRefreshStatusMeaningChanges(t *testing.T) {
	for _, test := range []struct {
		name      string
		meaning   credential.Meaning
		checkedAt time.Time
		beforeAt  time.Time
	}{
		{"unchanged meaning", credential.MeaningValid, fixture.Now, fixture.Now.Add(-time.Hour)},
		{"changed meaning", credential.MeaningSuspended, fixture.Now, fixture.Now.Add(-time.Hour)},
		{"changed at same time", credential.MeaningSuspended, fixture.Now, fixture.Now},
		{"older check", credential.MeaningSuspended, fixture.Now.Add(-2 * time.Hour), fixture.Now.Add(-time.Hour)},
	} {
		t.Run(test.name, func(t *testing.T) {
			o, f, resolver := scenario.Options(t)
			ref := statusReference(0)
			before := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: test.beforeAt, RecheckAfter: fixture.Now}
			id := storeStatusCredential(t, o, f, resolver, "Ada", []credential.StatusReference{ref}, []credential.StatusCheck{before})
			o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: ref.Mechanism, ResolveFunc: func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error) {
				return credential.StatusCheck{Reference: ref, Meaning: test.meaning, Value: 1, Message: "changed", CheckedAt: test.checkedAt, RecheckAfter: fixture.Now.Add(time.Hour)}, nil
			}}}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			_, events, err := w.Credentials().RefreshStatus(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			wantMeaning := test.meaning
			wantMessage := "changed"
			if test.checkedAt.Before(before.CheckedAt) {
				wantMeaning, wantMessage = before.Meaning, before.Message
			}
			if wantMeaning == credential.MeaningValid {
				if len(events) != 0 {
					t.Fatalf("unchanged Meaning emitted event: %+v", events)
				}
			} else if !reflect.DeepEqual(events, []credential.StatusChangeEvent{{ID: id, From: credential.MeaningValid, To: wantMeaning}}) {
				t.Fatalf("Meaning change event: %+v", events)
			}
			stored, err := w.Credentials().Get(t.Context(), id)
			if err != nil || stored.StatusChecks()[0].Meaning != wantMeaning || stored.StatusChecks()[0].Message != wantMessage {
				t.Fatalf("updated status: %+v, %v", stored.StatusChecks(), err)
			}
		})
	}
}

type statusWriteRepository struct {
	wallet.Repository
	race     bool
	putError error
}

func (r *statusWriteRepository) Put(ctx context.Context, record credential.Record, expect uint64) (uint64, error) {
	if r.putError != nil {
		return 0, r.putError
	}
	if r.race {
		r.race = false
		current, err := r.Repository.Get(ctx, credential.ID(record.Verification.RawDigest))
		if err != nil {
			return 0, err
		}
		current.StatusChecks[0].Meaning = credential.MeaningRevoked
		current.StatusChecks[0].Final = true
		current.LastPresentationPreparedAt = fixture.Now.Add(time.Minute)
		if _, err := r.Repository.Put(ctx, current, current.Version); err != nil {
			return 0, err
		}
	}
	return r.Repository.Put(ctx, record, expect)
}

func TestRefreshStatusConcurrentFinal(t *testing.T) {
	o, f, resolver := scenario.Options(t)
	ref := statusReference(0)
	before := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now.Add(-time.Hour), RecheckAfter: fixture.Now}
	id := storeStatusCredential(t, o, f, resolver, "Ada", []credential.StatusReference{ref}, []credential.StatusCheck{before})
	o.Repository = &statusWriteRepository{Repository: o.Repository, race: true}
	o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: ref.Mechanism, ResolveFunc: func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error) {
		return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningSuspended, CheckedAt: fixture.Now, RecheckAfter: fixture.Now.Add(time.Hour)}, nil
	}}}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	next, events, err := w.Credentials().RefreshStatus(t.Context())
	if err != nil || len(events) != 0 || !next.IsZero() {
		t.Fatalf("concurrent final: next=%v events=%+v err=%v", next, events, err)
	}
	stored, err := w.Credentials().Get(t.Context(), id)
	if err != nil || stored.StatusChecks()[0].Meaning != credential.MeaningRevoked || !stored.StatusChecks()[0].Final || !stored.LastPresentationPreparedAt().Equal(fixture.Now.Add(time.Minute)) {
		t.Fatalf("lost concurrent final or presentation: status=%+v last=%v err=%v", stored.StatusChecks(), stored.LastPresentationPreparedAt(), err)
	}
}

func TestRefreshStatusConcurrentObservations(t *testing.T) {
	for _, tc := range []struct {
		name           string
		first          credential.Meaning
		final          bool
		tick           time.Duration
		committedFinal bool
		want           credential.Meaning
		multi          bool
		discard        bool
		fail           bool
	}{
		{name: "competing at same time", first: credential.MeaningValid, want: credential.MeaningSuspended, discard: true},
		{name: "same time with another reference", first: credential.MeaningValid, want: credential.MeaningSuspended, multi: true, discard: true},
		{name: "identical", first: credential.MeaningSuspended, want: credential.MeaningSuspended, discard: true},
		{name: "older time", first: credential.MeaningValid, tick: -time.Second, want: credential.MeaningSuspended, discard: true},
		{name: "already final", first: credential.MeaningValid, tick: time.Second, committedFinal: true, want: credential.MeaningRevoked, discard: true},
		{name: "later time", first: credential.MeaningValid, tick: time.Second, want: credential.MeaningValid},
		{name: "final at same time", first: credential.MeaningRevoked, final: true, want: credential.MeaningRevoked},
		{name: "invalid check at same time", first: credential.Meaning(99), want: credential.MeaningSuspended, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, f, issuer := scenario.Options(t)
			ref := statusReference(0)
			ref.Purpose = "suspension"
			refs := []credential.StatusReference{ref}
			if tc.multi {
				refs = append([]credential.StatusReference{statusReference(1)}, refs...)
			}
			id := storeStatusCredential(t, o, f, issuer, "Ada", refs, nil)
			var calls atomic.Int32
			waiting, release := make(chan struct{}), make(chan struct{})
			o.Status = []wallet.StatusResolver{scenario.StatusResolver{
				ListMechanism: ref.Mechanism,
				ResolveFunc: func(ctx context.Context, ref credential.StatusReference, _ wallet.StatusListTrust) (credential.StatusCheck, error) {
					check := credential.StatusCheck{Reference: ref, CheckedAt: fixture.Now, Meaning: credential.MeaningSuspended}
					if ref.Index == 1 {
						check.Meaning = credential.MeaningValid
						return check, nil
					}
					if calls.Add(1) != 1 {
						if tc.committedFinal {
							check.Meaning, check.Final = credential.MeaningRevoked, true
						}
						return check, nil
					}
					close(waiting)
					select {
					case <-release:
						check.CheckedAt = check.CheckedAt.Add(tc.tick)
						check.Meaning, check.Final = tc.first, tc.final
						return check, nil
					case <-ctx.Done():
						return credential.StatusCheck{}, ctx.Err()
					}
				},
			}}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			type refreshResult struct {
				next   time.Time
				events []credential.StatusChangeEvent
				err    error
			}
			done := make(chan refreshResult, 1)
			go func() {
				next, events, err := w.Credentials().RefreshStatus(ctx)
				done <- refreshResult{next, events, err}
			}()
			select {
			case <-waiting:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if _, _, err := w.Credentials().RefreshStatus(ctx); err != nil {
				t.Fatal(err)
			}
			committed, err := o.Repository.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			close(release)
			var result refreshResult
			select {
			case result = <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if tc.fail {
				if result.err == nil || !strings.Contains(result.err.Error(), "unknown status meaning") {
					t.Fatalf("invalid observation error = %v", result.err)
				}
			} else if result.err != nil {
				t.Fatal(result.err)
			}
			if tc.discard {
				wantNext := fixture.Now.Add(5 * time.Minute)
				if tc.committedFinal {
					wantNext = time.Time{}
				}
				if len(result.events) != 0 || !result.next.Equal(wantNext) {
					t.Errorf("discarded observation yielded an event or lost scheduling: %+v", result)
				}
			}
			held, err := w.Credentials().Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if got := held.StatusChecks(); len(got) != len(refs) || !slices.ContainsFunc(got, func(check credential.StatusCheck) bool {
				return check.Reference.Equal(ref) && check.Meaning == tc.want
			}) {
				t.Fatalf("stored status = %+v, want meaning %v", got, tc.want)
			}
			wantVersion := committed.Version
			if !tc.discard && !tc.fail {
				wantVersion++
			}
			if got := held.Record().Version; got != wantVersion {
				t.Fatalf("record version = %d, want %d", got, wantVersion)
			}
		})
	}
}

func TestRefreshStatusDoesNotUpdateReadmittedCredential(t *testing.T) {
	o, f, resolver := scenario.Options(t)
	ref := statusReference(0)
	before := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now.Add(-time.Hour), RecheckAfter: fixture.Now}
	id := storeStatusCredential(t, o, f, resolver, "Ada", []credential.StatusReference{ref}, []credential.StatusCheck{before})
	o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: ref.Mechanism, ResolveFunc: func(ctx context.Context, _ credential.StatusReference, _ wallet.StatusListTrust) (credential.StatusCheck, error) {
		rec, err := o.Repository.Get(ctx, id)
		if err != nil {
			return credential.StatusCheck{}, err
		}
		if err := o.Repository.Delete(ctx, id, rec.AddedVersion); err != nil {
			return credential.StatusCheck{}, err
		}
		if _, err := o.Repository.Add(ctx, []credential.Record{rec}, storage.GrantWrite{}, ""); err != nil {
			return credential.StatusCheck{}, err
		}
		return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningSuspended, CheckedAt: fixture.Now}, nil
	}}}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	_, events, err := w.Credentials().RefreshStatus(t.Context())
	if err != nil || len(events) != 0 {
		t.Fatalf("refresh did not skip the replaced record: events=%+v err=%v", events, err)
	}
	got, err := w.Credentials().Get(t.Context(), id)
	if err != nil || !reflect.DeepEqual(got.StatusChecks(), []credential.StatusCheck{before}) {
		t.Fatalf("readmitted credential: status=%+v err=%v", got.StatusChecks(), err)
	}
}

func TestRefreshStatusErrors(t *testing.T) {
	for _, outcome := range []string{"unavailable", "query config", "list refused", "storage"} {
		t.Run(outcome, func(t *testing.T) {
			o, f, resolver := scenario.Options(t)
			ref := statusReference(0)
			before := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now.Add(-time.Hour), RecheckAfter: fixture.Now}
			id := storeStatusCredential(t, o, f, resolver, "Ada", []credential.StatusReference{ref}, []credential.StatusCheck{before})
			cause := errors.New("source failure")
			want := wallet.ErrUnavailable
			if outcome == "query config" {
				want = wallet.ErrConfig
			} else if outcome == "list refused" {
				want = credential.ErrListRefused
			}
			if outcome == "storage" {
				o.Repository = &statusWriteRepository{Repository: o.Repository, putError: fmt.Errorf("%w: %w", want, cause)}
			}
			o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: ref.Mechanism, ResolveFunc: func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error) {
				if outcome == "query config" {
					return credential.StatusCheck{}, fmt.Errorf("%w: %w: %w", wallet.ErrConfig, wallet.ErrUnavailable, cause)
				}
				if outcome == "unavailable" {
					return credential.StatusCheck{}, fmt.Errorf("%w: %w", want, cause)
				}
				meaning := credential.MeaningSuspended
				if outcome == "list refused" {
					meaning = credential.MeaningListRefused
				}
				return credential.StatusCheck{Reference: ref, Meaning: meaning, CheckedAt: fixture.Now}, nil
			}}}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			next, events, err := w.Credentials().RefreshStatus(t.Context())
			if outcome == "unavailable" {
				if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, cause) || !next.IsZero() || len(events) != 0 {
					t.Fatalf("unavailable reference no longer due: next=%v events=%+v err=%v", next, events, err)
				}
			} else if !errors.Is(err, want) || outcome != "list refused" && !errors.Is(err, cause) || len(events) != 0 {
				t.Fatalf("refresh error: events=%+v err=%v", events, err)
			}
			stored, err := w.Credentials().Get(t.Context(), id)
			if err != nil || !reflect.DeepEqual(stored.StatusChecks(), []credential.StatusCheck{before}) {
				t.Fatalf("failed check replaced stored state: %+v, %v", stored.StatusChecks(), err)
			}
		})
	}
}

func TestRefreshStatusQueryIsolation(t *testing.T) {
	for _, sameURI := range []bool{false, true} {
		for _, outcome := range []string{"list refused", "unavailable"} {
			t.Run(fmt.Sprintf("sameURI=%v/%s", sameURI, outcome), func(t *testing.T) {
				o, f, resolver := scenario.Options(t)
				o.CredentialPolicy.ClockSkew = 25 * time.Second
				refs := []credential.StatusReference{statusReference(0), statusReference(1)}
				if !sameURI {
					refs[1].URI += "/other"
				}
				before := []credential.StatusCheck{
					{Reference: refs[0], Meaning: credential.MeaningValid, CheckedAt: fixture.Now.Add(-time.Hour), RecheckAfter: fixture.Now},
					{Reference: refs[1], Meaning: credential.MeaningValid, CheckedAt: fixture.Now.Add(-time.Hour), RecheckAfter: fixture.Now},
				}
				id := storeStatusCredential(t, o, f, resolver, "Ada", refs, before)
				calls := 0
				o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: refs[0].Mechanism, ResolveBatch: func(_ context.Context, _ string, at credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
					calls++
					if !at.Now.Equal(fixture.Now) || at.ClockSkew != o.CredentialPolicy.ClockSkew {
						t.Fatalf("refresh verification time: %+v", at)
					}
					outcomes := make([]wallet.StatusOutcome, len(queries))
					for n, query := range queries {
						check := credential.StatusCheck{Reference: query.Reference, Meaning: credential.MeaningSuspended, CheckedAt: fixture.Now, RecheckAfter: fixture.Now.Add(time.Hour)}
						if query.Reference.Index == 0 {
							if outcome == "unavailable" {
								outcomes[n].Err = wallet.ErrUnavailable
								continue
							}
							check.Meaning = credential.MeaningListRefused
						}
						outcomes[n].Check = check
					}
					return outcomes, nil
				}}}
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				next, events, err := w.Credentials().RefreshStatus(t.Context())
				wantCalls := 2
				if sameURI {
					wantCalls = 1
				}
				wantNext, wantErr := fixture.Now.Add(5*time.Minute), credential.ErrListRefused
				if outcome == "unavailable" {
					wantNext, wantErr = fixture.Now.Add(time.Hour), wallet.ErrUnavailable
				}
				if !errors.Is(err, wantErr) || !strings.Contains(err.Error(), string(id)) || !next.Equal(wantNext) || calls != wantCalls || !reflect.DeepEqual(events, []credential.StatusChangeEvent{{ID: id, From: credential.MeaningValid, To: credential.MeaningSuspended}}) {
					t.Fatalf("query isolation: next=%v events=%+v calls=%d err=%v", next, events, calls, err)
				}
				stored, err := w.Credentials().Get(t.Context(), id)
				if err != nil || !reflect.DeepEqual(stored.StatusChecks()[0], before[0]) || stored.StatusChecks()[1].Meaning != credential.MeaningSuspended {
					t.Fatalf("query affected sibling or lost old check: %+v err=%v", stored.StatusChecks(), err)
				}
			})
		}
	}
}

func TestRefreshStatusCredentialIsolation(t *testing.T) {
	for _, mode := range []string{"deleted", "no rule"} {
		t.Run(mode, func(t *testing.T) {
			o, f, resolver := scenario.Options(t)
			victim := storeStatusCredential(t, o, f, resolver, "Ada", []credential.StatusReference{statusReference(0)}, nil)
			other := storeStatusCredential(t, o, f, resolver, "Grace", []credential.StatusReference{statusReference(1)}, nil)
			if mode == "no rule" {
				record, err := o.Repository.Get(t.Context(), other)
				if err != nil {
					t.Fatal(err)
				}
				record.Issuance.CredentialIssuer = "https://kept.example"
				if _, err := o.Repository.Put(t.Context(), record, record.Version); err != nil {
					t.Fatal(err)
				}
				o.CredentialPolicy.Issuers = []credential.IssuerRule{{CredentialIssuer: "https://kept.example", KeyResolution: credential.KeyResolutionX5C}}
			}
			var w *wallet.Wallet
			o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: statusReference(0).Mechanism, ResolveBatch: func(ctx context.Context, _ string, _ credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
				if mode == "deleted" {
					if _, err := w.Credentials().Delete(ctx, victim); err != nil {
						t.Fatal(err)
					}
				} else if len(queries) != 1 || queries[0].Reference.Index != 1 {
					t.Fatalf("missing-rule credential reached resolver: %+v", queries)
				}
				outcomes := make([]wallet.StatusOutcome, len(queries))
				for n, query := range queries {
					outcomes[n].Check = credential.StatusCheck{Reference: query.Reference, Meaning: credential.MeaningSuspended, CheckedAt: fixture.Now, RecheckAfter: fixture.Now.Add(time.Hour)}
				}
				return outcomes, nil
			}}}
			var err error
			w, err = wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			next, events, err := w.Credentials().RefreshStatus(t.Context())
			if mode == "deleted" && err != nil || mode == "no rule" && (!errors.Is(err, credential.ErrNoRule) || !strings.Contains(err.Error(), string(victim))) || !next.Equal(fixture.Now.Add(time.Hour)) || !reflect.DeepEqual(events, []credential.StatusChangeEvent{{ID: other, From: credential.MeaningUnknown, To: credential.MeaningSuspended}}) {
				t.Fatalf("credential isolation: next=%v events=%+v err=%v", next, events, err)
			}
			stored, err := w.Credentials().Get(t.Context(), other)
			if err != nil || stored.StatusChecks()[0].Meaning != credential.MeaningSuspended {
				t.Fatalf("other credential not updated: %+v err=%v", stored.StatusChecks(), err)
			}
		})
	}
}

func TestRefreshStatusUnavailableScheduling(t *testing.T) {
	for _, checked := range []bool{false, true} {
		for _, future := range []bool{false, true} {
			t.Run(fmt.Sprintf("checked=%v/future=%v", checked, future), func(t *testing.T) {
				o, f, resolver := scenario.Options(t)
				refs := []credential.StatusReference{statusReference(0)}
				var checks []credential.StatusCheck
				if checked {
					checks = append(checks, credential.StatusCheck{Reference: refs[0], Meaning: credential.MeaningValid, CheckedAt: fixture.Now.Add(-48 * time.Hour), RecheckAfter: fixture.Now.Add(-24 * time.Hour)})
				}
				var wantNext time.Time
				if future {
					refs = append(refs, statusReference(1))
					wantNext = fixture.Now.Add(2 * time.Hour)
					checks = append(checks, credential.StatusCheck{Reference: refs[1], Meaning: credential.MeaningValid, CheckedAt: fixture.Now, RecheckAfter: wantNext})
				}
				id := storeStatusCredential(t, o, f, resolver, "Ada", refs, checks)
				calls := 0
				o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: refs[0].Mechanism, ResolveBatch: func(_ context.Context, _ string, _ credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
					calls++
					if len(queries) != 1 || !queries[0].Reference.Equal(refs[0]) {
						t.Fatalf("unavailable scheduling queries: %+v", queries)
					}
					return []wallet.StatusOutcome{{Err: wallet.ErrUnavailable}}, nil
				}}}
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				for cycle := 0; cycle < 2; cycle++ {
					next, events, err := w.Credentials().RefreshStatus(t.Context())
					if !errors.Is(err, wallet.ErrUnavailable) || !strings.Contains(err.Error(), string(id)) || !next.Equal(wantNext) || len(events) != 0 || calls != cycle+1 {
						t.Fatalf("unavailable retry policy: next=%v want=%v events=%+v calls=%d err=%v", next, wantNext, events, calls, err)
					}
				}
				stored, err := w.Credentials().Get(t.Context(), id)
				if err != nil || !reflect.DeepEqual(stored.StatusChecks(), checks) {
					t.Fatalf("unavailable check changed: %+v err=%v", stored.StatusChecks(), err)
				}
			})
		}
	}
}

func TestRefreshStatusDIDPolicy(t *testing.T) {
	o, f, resolver := scenario.Options(t)
	o.CredentialPolicy.DIDMethods = []string{"key"}
	o.CredentialPolicy.Issuers[0].KeyResolution = credential.KeyResolutionDID
	resolver.Keys.KeyResolution = credential.KeyResolutionDID
	resolver.Keys.Identity = credential.KeyIdentity{Kind: credential.KeyIdentityKindDID, Value: "did:key:issuer"}
	locator := credential.KeyLocator{KeyID: "did:key:issuer#key"}
	o.Formats = []wallet.Format{scenario.LocatorFormat{SignedFormat: f, Locators: []credential.KeyLocator{locator}}}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	ref := statusReference(0)
	event, err := w.Credentials().Import(t.Context(), scenario.Sign(t, scenario.Payload{Name: "Ada", Status: []credential.StatusReference{ref}}), f.ID())
	if err != nil {
		t.Fatal(err)
	}
	statusKeys := 0
	resolver.ResolveFunc = func(request credential.ResolveRequest) (credential.ResolvedKeys, error) {
		if request.Subject == credential.KeySubjectStatusIssuer {
			statusKeys++
		}
		return resolver.Keys, nil
	}
	o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: ref.Mechanism, ResolveFunc: func(ctx context.Context, ref credential.StatusReference, trust wallet.StatusListTrust) (credential.StatusCheck, error) {
		_, err := trust.ResolveKey(ctx, locator, "did:key:issuer", credential.VerificationTime{Now: fixture.Now})
		return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now, RecheckAfter: fixture.Now.Add(time.Hour)}, err
	}}}
	w, err = wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	_, events, err := w.Credentials().RefreshStatus(t.Context())
	if err != nil || statusKeys != 1 || !reflect.DeepEqual(events, []credential.StatusChangeEvent{{ID: event.ID, From: credential.MeaningUnknown, To: credential.MeaningValid}}) {
		t.Fatalf("refresh lost current DID policy: keys=%d events=%+v err=%v", statusKeys, events, err)
	}
}

func TestRefreshStatusRecheckPolicy(t *testing.T) {
	for _, mechanism := range []credential.StatusMechanism{credential.StatusMechanismTokenStatusList, credential.StatusMechanismBitstringStatusList} {
		for _, row := range []struct {
			name              string
			policy, ttl, want time.Duration
			validUntil        time.Time
			final, refused    bool
		}{
			{name: "no lifetime", want: 5 * time.Minute},
			{name: "configured", policy: 2 * time.Minute, want: 2 * time.Minute},
			{name: "expiry without ttl", validUntil: fixture.Now.Add(time.Hour), want: 5 * time.Minute},
			{name: "expiry caps default", validUntil: fixture.Now.Add(time.Minute), want: time.Minute},
			{name: "expiry caps configured", policy: 2 * time.Hour, validUntil: fixture.Now.Add(time.Hour), want: time.Hour},
			{name: "expiry at now", validUntil: fixture.Now, want: 5 * time.Minute},
			{name: "expiry within skew", validUntil: fixture.Now.Add(-time.Second), want: 5 * time.Minute},
			{name: "refused expired check", refused: true, validUntil: fixture.Now.Add(-time.Hour), want: 5 * time.Minute},
			{name: "refused stale ttl", refused: true, ttl: -time.Hour, want: 5 * time.Minute},
			{name: "stale ttl", ttl: -time.Second, want: 5 * time.Minute},
			{name: "expiry caps retry after stale ttl", ttl: -time.Second, validUntil: fixture.Now.Add(time.Minute), want: time.Minute},
			{name: "stated ttl", policy: time.Minute, ttl: time.Hour, validUntil: fixture.Now.Add(2 * time.Hour), want: time.Hour},
			{name: "expiry caps stated ttl", ttl: time.Hour, validUntil: fixture.Now.Add(time.Minute), want: time.Minute},
			{name: "final", final: true},
		} {
			t.Run(string(mechanism)+"/"+row.name, func(t *testing.T) {
				o, f, resolver := scenario.Options(t)
				o.StatusRecheck = row.policy
				o.CredentialPolicy.ClockSkew = 2 * time.Second
				ref := statusReference(0)
				ref.Mechanism = mechanism
				if mechanism == credential.StatusMechanismTokenStatusList {
					ref.Purpose, ref.Size = "", 0
				}
				check := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now, Final: row.final, ValidUntil: row.validUntil}
				if row.final {
					check.Meaning = credential.MeaningRevoked
				}
				if row.ttl != 0 {
					check.RecheckAfter = fixture.Now.Add(row.ttl)
				}
				var checks []credential.StatusCheck
				if row.refused {
					check.CheckedAt = fixture.Now.Add(-2 * time.Hour)
					checks = []credential.StatusCheck{check}
				}
				id := storeStatusCredential(t, o, f, resolver, "Ada", []credential.StatusReference{ref}, checks)
				o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: mechanism, ResolveFunc: func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error) {
					if row.refused {
						return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningListRefused, CheckedAt: fixture.Now}, nil
					}
					return check, nil
				}}}
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				next, _, err := w.Credentials().RefreshStatus(t.Context())
				want := time.Time{}
				if row.want > 0 {
					want = fixture.Now.Add(row.want)
				}
				if row.refused && !errors.Is(err, credential.ErrListRefused) || !row.refused && err != nil || !next.Equal(want) || !row.final && !next.After(fixture.Now) {
					t.Fatalf("next = %v, err = %v; want %v", next, err, want)
				}
				stored, err := w.Credentials().Get(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				if checks := stored.StatusChecks(); len(checks) != 1 || !reflect.DeepEqual(checks[0], check) {
					t.Fatalf("wallet policy changed list facts: %+v", checks)
				}
			})
		}
	}
}

func TestRefreshStatusAtExpiryDespiteLaterTTL(t *testing.T) {
	o, f, resolver := scenario.Options(t)
	ref := statusReference(0)
	expires := fixture.Now.Add(time.Minute)
	initial := credential.StatusCheck{
		Reference: ref, Meaning: credential.MeaningValid,
		CheckedAt: fixture.Now, ValidUntil: expires, RecheckAfter: fixture.Now.Add(time.Hour),
	}
	id := storeStatusCredential(t, o, f, resolver, "Ada", []credential.StatusReference{ref}, []credential.StatusCheck{initial})
	now := expires.Add(-time.Nanosecond)
	o.Now = func() time.Time { return now }
	calls := 0
	o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: ref.Mechanism, ResolveFunc: func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error) {
		calls++
		return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningRevoked, CheckedAt: now, Final: true}, nil
	}}}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	next, events, err := w.Credentials().RefreshStatus(t.Context())
	if err != nil || calls != 0 || !next.Equal(expires) || len(events) != 0 {
		t.Errorf("before expiry: next=%v, calls=%d, events=%v, err=%v", next, calls, events, err)
	}
	now = expires
	next, events, err = w.Credentials().RefreshStatus(t.Context())
	want := []credential.StatusChangeEvent{{ID: id, From: credential.MeaningValid, To: credential.MeaningRevoked}}
	if err != nil || calls != 1 || !next.IsZero() || !reflect.DeepEqual(events, want) {
		t.Fatalf("at expiry: next=%v, calls=%d, events=%v, err=%v", next, calls, events, err)
	}
}
