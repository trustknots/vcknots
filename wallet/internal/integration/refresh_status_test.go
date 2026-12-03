package integration_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/storage"
)

func statusReference(index int) credential.StatusReference {
	return credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://status.example/list", Index: index, Purpose: "revocation", Size: 1}
}

func storeStatusCredential(t *testing.T, o wallet.Options, f *signedFormat, resolver *issuerResolver, name string, refs []credential.StatusReference, checks []credential.StatusCheck) credential.ID {
	t.Helper()
	c := seedCredential(t, o, f, resolver, signedPayload{Name: name, Status: refs})
	record, err := o.Repository.Get(t.Context(), c.ID())
	if err != nil {
		t.Fatal(err)
	}
	record.Status = checks
	if _, err := o.Repository.Put(t.Context(), record, record.Version); err != nil {
		t.Fatal(err)
	}
	return c.ID()
}

func TestRefreshStatusOncePerURI(t *testing.T) {
	o, f, resolver := testOptions(t)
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
	resolver.resolve = func(request credential.ResolveRequest) (credential.IssuerKey, error) {
		resolved := resolver.key
		resolved.Issuer.Value = request.ClaimedIssuer
		return resolved, nil
	}
	calls := 0
	o.Status = []wallet.StatusResolver{statusResolver{mechanism: statusReference(0).Mechanism, outcomes: func(ctx context.Context, uri string, _ credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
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
			if _, err := query.Trust.ResolveKey(ctx, credential.KeyLocator{}, issuer); err != nil {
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
		if err != nil || len(stored.Status()) != 1 || stored.Status()[0].Meaning != want || event.From != credential.MeaningUnknown || event.To != want {
			t.Fatalf("per-index result: %+v status=%+v err=%v", event, stored.Status(), err)
		}
	}
}

func TestRefreshStatusNextCheckAt(t *testing.T) {
	o, f, resolver := testOptions(t)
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
	o.Status = []wallet.StatusResolver{statusResolver{mechanism: refs[0].Mechanism, outcomes: func(_ context.Context, _ string, _ credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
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
	if err != nil || calls != 2 || !reflect.DeepEqual(stored.Status()[2], checks[2]) {
		t.Fatalf("final check changed: calls=%d checks=%+v err=%v", calls, stored.Status(), err)
	}
}

func TestRefreshStatusMeaningChanges(t *testing.T) {
	for _, test := range []struct {
		name      string
		meaning   credential.Meaning
		checkedAt time.Time
	}{
		{"unchanged meaning", credential.MeaningValid, fixture.Now},
		{"changed meaning", credential.MeaningSuspended, fixture.Now},
		{"older check", credential.MeaningSuspended, fixture.Now.Add(-2 * time.Hour)},
	} {
		t.Run(test.name, func(t *testing.T) {
			o, f, resolver := testOptions(t)
			ref := statusReference(0)
			before := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now.Add(-time.Hour), RecheckAfter: fixture.Now}
			id := storeStatusCredential(t, o, f, resolver, "Ada", []credential.StatusReference{ref}, []credential.StatusCheck{before})
			o.Status = []wallet.StatusResolver{statusResolver{mechanism: ref.Mechanism, resolve: func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error) {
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
			if err != nil || stored.Status()[0].Meaning != wantMeaning || stored.Status()[0].Message != wantMessage {
				t.Fatalf("updated status: %+v, %v", stored.Status(), err)
			}
		})
	}
}

type statusRaceRepository struct {
	wallet.Repository
	race bool
}

func (r *statusRaceRepository) Put(ctx context.Context, record credential.Record, expect uint64) (uint64, error) {
	if r.race {
		r.race = false
		current, err := r.Repository.Get(ctx, credential.ID(record.Verification.RawDigest))
		if err != nil {
			return 0, err
		}
		current.Status[0].Meaning = credential.MeaningRevoked
		current.Status[0].Final = true
		current.LastPresented = fixture.Now.Add(time.Minute)
		if _, err := r.Repository.Put(ctx, current, current.Version); err != nil {
			return 0, err
		}
	}
	return r.Repository.Put(ctx, record, expect)
}

func TestRefreshStatusConcurrentFinal(t *testing.T) {
	o, f, resolver := testOptions(t)
	ref := statusReference(0)
	before := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now.Add(-time.Hour), RecheckAfter: fixture.Now}
	id := storeStatusCredential(t, o, f, resolver, "Ada", []credential.StatusReference{ref}, []credential.StatusCheck{before})
	o.Repository = &statusRaceRepository{Repository: o.Repository, race: true}
	o.Status = []wallet.StatusResolver{statusResolver{mechanism: ref.Mechanism, resolve: func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error) {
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
	if err != nil || stored.Status()[0].Meaning != credential.MeaningRevoked || !stored.Status()[0].Final || !stored.LastPresented().Equal(fixture.Now.Add(time.Minute)) {
		t.Fatalf("lost concurrent final or presentation: status=%+v last=%v err=%v", stored.Status(), stored.LastPresented(), err)
	}
}

func TestRefreshStatusDoesNotUpdateReadmittedCredential(t *testing.T) {
	o, f, resolver := testOptions(t)
	ref := statusReference(0)
	before := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now.Add(-time.Hour), RecheckAfter: fixture.Now}
	id := storeStatusCredential(t, o, f, resolver, "Ada", []credential.StatusReference{ref}, []credential.StatusCheck{before})
	o.Status = []wallet.StatusResolver{statusResolver{mechanism: ref.Mechanism, resolve: func(ctx context.Context, _ credential.StatusReference, _ wallet.StatusListTrust) (credential.StatusCheck, error) {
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
	if err != nil || !reflect.DeepEqual(got.Status(), []credential.StatusCheck{before}) {
		t.Fatalf("readmitted credential: status=%+v err=%v", got.Status(), err)
	}
}

func TestRefreshStatusErrors(t *testing.T) {
	for _, outcome := range []string{"unavailable", "query config", "list refused", "storage"} {
		t.Run(outcome, func(t *testing.T) {
			o, f, resolver := testOptions(t)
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
				o.Repository = &presentationRepository{Repository: o.Repository, putError: fmt.Errorf("%w: %w", want, cause)}
			}
			o.Status = []wallet.StatusResolver{statusResolver{mechanism: ref.Mechanism, resolve: func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error) {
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
			if err != nil || !reflect.DeepEqual(stored.Status(), []credential.StatusCheck{before}) {
				t.Fatalf("failed check replaced stored state: %+v, %v", stored.Status(), err)
			}
		})
	}
}

func TestRefreshStatusQueryIsolation(t *testing.T) {
	for _, sameURI := range []bool{false, true} {
		for _, outcome := range []string{"list refused", "unavailable"} {
			t.Run(fmt.Sprintf("sameURI=%v/%s", sameURI, outcome), func(t *testing.T) {
				o, f, resolver := testOptions(t)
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
				o.Status = []wallet.StatusResolver{statusResolver{mechanism: refs[0].Mechanism, outcomes: func(_ context.Context, _ string, at credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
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
				if err != nil || !reflect.DeepEqual(stored.Status()[0], before[0]) || stored.Status()[1].Meaning != credential.MeaningSuspended {
					t.Fatalf("query affected sibling or lost old check: %+v err=%v", stored.Status(), err)
				}
			})
		}
	}
}

func TestRefreshStatusCredentialIsolation(t *testing.T) {
	for _, mode := range []string{"deleted", "no rule"} {
		t.Run(mode, func(t *testing.T) {
			o, f, resolver := testOptions(t)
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
			o.Status = []wallet.StatusResolver{statusResolver{mechanism: statusReference(0).Mechanism, outcomes: func(ctx context.Context, _ string, _ credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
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
			if err != nil || stored.Status()[0].Meaning != credential.MeaningSuspended {
				t.Fatalf("other credential not updated: %+v err=%v", stored.Status(), err)
			}
		})
	}
}

func TestRefreshStatusUnavailableScheduling(t *testing.T) {
	for _, checked := range []bool{false, true} {
		for _, future := range []bool{false, true} {
			t.Run(fmt.Sprintf("checked=%v/future=%v", checked, future), func(t *testing.T) {
				o, f, resolver := testOptions(t)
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
				o.Status = []wallet.StatusResolver{statusResolver{mechanism: refs[0].Mechanism, outcomes: func(_ context.Context, _ string, _ credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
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
				if err != nil || !reflect.DeepEqual(stored.Status(), checks) {
					t.Fatalf("unavailable check changed: %+v err=%v", stored.Status(), err)
				}
			})
		}
	}
}

func TestRefreshStatusDIDPolicy(t *testing.T) {
	o, f, resolver := testOptions(t)
	o.CredentialPolicy.DIDMethods = []string{"key"}
	o.CredentialPolicy.Issuers[0].KeyResolution = credential.KeyResolutionDID
	resolver.key.KeyResolution = credential.KeyResolutionDID
	resolver.key.Issuer = credential.IssuerID{Kind: credential.IssuerKindDID, Value: "did:key:issuer"}
	locator := credential.KeyLocator{KeyID: "did:key:issuer#key"}
	o.Formats = []wallet.Format{locatorFormat{signedFormat: f, locators: []credential.KeyLocator{locator}}}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	ref := statusReference(0)
	event, err := w.Credentials().Import(t.Context(), signedRaw(t, signedPayload{Name: "Ada", Status: []credential.StatusReference{ref}}), f.ID())
	if err != nil {
		t.Fatal(err)
	}
	statusKeys := 0
	resolver.resolve = func(request credential.ResolveRequest) (credential.IssuerKey, error) {
		if request.Subject == credential.KeySubjectStatusIssuer {
			statusKeys++
		}
		return resolver.key, nil
	}
	o.Status = []wallet.StatusResolver{statusResolver{mechanism: ref.Mechanism, resolve: func(ctx context.Context, ref credential.StatusReference, trust wallet.StatusListTrust) (credential.StatusCheck, error) {
		_, err := trust.ResolveKey(ctx, locator, "did:key:issuer")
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
			{name: "stated ttl", policy: time.Minute, ttl: time.Hour, validUntil: fixture.Now.Add(2 * time.Hour), want: time.Hour},
			{name: "final", final: true},
		} {
			t.Run(string(mechanism)+"/"+row.name, func(t *testing.T) {
				o, f, resolver := testOptions(t)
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
				o.Status = []wallet.StatusResolver{statusResolver{mechanism: mechanism, resolve: func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error) {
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
				if checks := stored.Status(); len(checks) != 1 || !reflect.DeepEqual(checks[0], check) {
					t.Fatalf("wallet policy changed list facts: %+v", checks)
				}
			})
		}
	}
}
