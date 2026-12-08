package issuance_test

import (
	"encoding"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

func jsonRoundTrip(t *testing.T, rec issuance.Record) issuance.Record {
	t.Helper()
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var got issuance.Record
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// TestRecordRestore stores every reachable state as JSON and restores it, then
// refuses records breaking one of I1 to I5 or carrying an unknown schema.
func TestRecordRestore(t *testing.T) {
	for name, i := range reachable(t) {
		got, err := issuance.Restore(jsonRoundTrip(t, i.Record()))
		if err != nil {
			t.Fatalf("%s: Restore: %v", name, err)
		}
		if !reflect.DeepEqual(got.Record(), i.Record()) {
			t.Fatalf("%s: round trip changed the record:\n got %+v\nwant %+v", name, got.Record(), i.Record())
		}
	}

	restored, err := issuance.Restore(reachable(t)["Deferred"].Record())
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.Resume(now); !errors.Is(err, issuance.ErrTooEarly) {
		t.Fatalf("restored Deferred: early Resume err = %v, want ErrTooEarly", err)
	}

	twoRules := policy()
	twoRules.Issuers = append(twoRules.Issuers, twoRules.Issuers[0])
	tests := []struct {
		name   string
		from   string
		change func(*issuance.Record)
		want   error
	}{
		{"unknown schema", "Started", func(r *issuance.Record) { r.Schema = issuance.RecordSchema + 1 }, credential.ErrSchema},
		{"no schema", "Started", func(r *issuance.Record) { r.Schema = 0 }, credential.ErrSchema},
		{"I1: empty ID", "Started", func(r *issuance.Record) { r.ID = "" }, issuance.ErrMalformed},
		{"I1: NUL in the Credential Issuer", "Started", func(r *issuance.Record) { r.CredentialIssuer += "\x00" }, issuance.ErrMalformed},
		{"I1: invalid Policy", "Started", func(r *issuance.Record) { r.Policy = twoRules }, issuance.ErrMalformed},
		{"I2: repeated bound key ID", "Deferred", func(r *issuance.Record) { r.BoundKeys[1].ID = r.BoundKeys[0].ID }, issuance.ErrMalformed},
		{"I2: added Credential bound to a key not bound", "Completed", func(r *issuance.Record) { r.Issued[0].BoundKey = "k3" }, issuance.ErrMalformed},
		{"I2: two added Credentials on one key", "Completed", func(r *issuance.Record) { r.Issued[1].BoundKey = r.Issued[0].BoundKey }, issuance.ErrMalformed},
		{"I2: added Credential not key-bound while keys were bound", "Completed", func(r *issuance.Record) { r.Issued[0].BoundKey = "" }, issuance.ErrMalformed},
		{"added Credential with no ID", "Completed", func(r *issuance.Record) { r.Issued[0].ID = "" }, issuance.ErrMalformed},
		{"one Credential added twice", "Started, batch added", func(r *issuance.Record) { r.Issued = append(r.Issued, r.Issued[0]) }, issuance.ErrMalformed},
		{"I3: added Credential under another Policy", "Completed", func(r *issuance.Record) { r.Issued[0].PolicyDigest = "other" }, issuance.ErrMalformed},
		{"I4: Deferred without NotBefore", "Deferred", func(r *issuance.Record) { r.NotBefore = time.Time{} }, issuance.ErrMalformed},
		{"I4: NotBefore outside Deferred", "Started", func(r *issuance.Record) { r.NotBefore = now }, issuance.ErrMalformed},
		{"I5: unknown state", "Started", func(r *issuance.Record) { r.State = issuance.StateFailed + 1 }, issuance.ErrMalformed},
		{"I5: no state", "Started", func(r *issuance.Record) { r.State = 0 }, issuance.ErrMalformed},
		{"I5: Completed with no batch", "Completed", func(r *issuance.Record) { r.Issued = nil }, issuance.ErrMalformed},
		{"I5: Failed with a batch", "Started, batch added", func(r *issuance.Record) { r.State = issuance.StateFailed }, issuance.ErrMalformed},
		{"I5: Deferred with a batch", "Started, batch added", func(r *issuance.Record) {
			r.State, r.NotBefore = issuance.StateDeferred, now
		}, issuance.ErrMalformed},
		{"credential_identifier with no batch", "Started", func(r *issuance.Record) { r.CredentialIdentifier = "pid-dataset-1" }, issuance.ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := reachable(t)[tt.from].Record()
			tt.change(&rec)
			_, err := issuance.Restore(rec)
			assertError(t, err, tt.want)
		})
	}
}

// TestRestoreCopiesRecord changes the Record after Restore read it.
func TestRestoreCopiesRecord(t *testing.T) {
	rec := reachable(t)["Completed"].Record()
	i, err := issuance.Restore(rec)
	if err != nil {
		t.Fatal(err)
	}
	want := recordJSON(t, i)
	rec.Types[0], rec.Policy.Formats[0], rec.BoundKeys[0].ID, rec.Issued[0].BoundKey = "changed", "changed", "changed", "changed"
	if got := recordJSON(t, i); got != want {
		t.Fatalf("writes to the Record reached the issuance:\n got %s\nwant %s", got, want)
	}
}

// TestRecordEncoding pins the stored bytes of a Deferred Issuance, the state that outlives a process.
func TestRecordEncoding(t *testing.T) {
	i := begin(t, k1, k2)
	if err := i.Defer(now, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	got, err := json.MarshalIndent(i.Record(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/record.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(got)+"\n" != string(want) {
		t.Fatalf("Record encoding changed:\n%s", got)
	}
	var rec issuance.Record
	if err := json.Unmarshal(want, &rec); err != nil {
		t.Fatal(err)
	}
	if _, err := issuance.Restore(rec); err != nil {
		t.Fatalf("Restore of the stored bytes: %v", err)
	}
}

// TestStateNames pins the stored State names and refuses any other.
func TestStateNames(t *testing.T) {
	names := map[issuance.State]string{
		issuance.StateStarted: "started", issuance.StateDeferred: "deferred",
		issuance.StateCompleted: "completed", issuance.StateFailed: "failed",
	}
	for s, want := range names {
		var m encoding.TextMarshaler = s
		got, err := m.MarshalText()
		if err != nil || string(got) != want {
			t.Errorf("%d encodes as %q, %v; want %q", int(s), got, err, want)
		}
	}
	_, err := issuance.State(0).MarshalText()
	assertError(t, err, errArgument)
	var s issuance.State
	if err := s.UnmarshalText([]byte("pending")); !errors.Is(err, issuance.ErrMalformed) {
		t.Errorf(`UnmarshalText("pending"): err = %v, want ErrInvalid`, err)
	}
	var rec issuance.Record
	if err := json.Unmarshal([]byte(`{"State":"pending"}`), &rec); err == nil {
		t.Error("a Record with an unknown State name decoded")
	}
}

func TestRefreshRecord(t *testing.T) {
	rec := reachable(t)["Started"].Record()
	for _, refresh := range []*issuance.RefreshContext{{}, {Dataset: "dataset"}, {Version: 1}} {
		rec.Refresh = refresh
		if _, err := issuance.Restore(rec); !errors.Is(err, issuance.ErrMalformed) {
			t.Fatalf("incomplete context accepted: %v", err)
		}
	}
	rec.Refresh = &issuance.RefreshContext{GrantID: "shared-grant", Dataset: "original-dataset", Version: 7}
	is, err := issuance.Restore(jsonRoundTrip(t, rec))
	if err != nil {
		t.Fatal(err)
	}
	rec.Refresh.Dataset = "changed"
	saved := is.Record()
	saved.Refresh.Version = 99
	if is.Dataset("different-identifier") != "original-dataset" || is.Record().Refresh.Version != 7 {
		t.Fatal("refresh context aliases the record or lost Dataset")
	}
}

func TestAdoptRefreshGrantVersion(t *testing.T) {
	rec := reachable(t)["Deferred"].Record()
	rec.Refresh = &issuance.RefreshContext{GrantID: "grant", Dataset: "dataset", Version: 7}
	is, err := issuance.Restore(rec)
	if err != nil {
		t.Fatal(err)
	}
	original := *is
	if err := is.AdoptRefreshGrantVersion("grant", 7, 9); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rec, original.Record()) {
		t.Fatal("adoption changed a copy of the original Issuance")
	}
	rec.Refresh.Version = 9
	if got := is.Record(); !reflect.DeepEqual(rec, got) {
		t.Errorf("adoption changed fields other than the grant version: %+v", got)
	}
	for _, tt := range []struct {
		name, grantID       string
		expected, committed uint64
	}{
		{"wrong grant", "other", 9, 10},
		{"stale expectation", "grant", 7, 10},
		{"future expectation", "grant", 10, 11},
		{"equal acknowledgement", "grant", 9, 9},
		{"older acknowledgement", "grant", 9, 8},
		{"zero acknowledgement", "grant", 9, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := is.AdoptRefreshGrantVersion(tt.grantID, tt.expected, tt.committed); !errors.Is(err, issuance.ErrMalformed) {
				t.Errorf("adoption error = %v, want ErrMalformed", err)
			}
			if !reflect.DeepEqual(rec, is.Record()) {
				t.Error("refusal changed the Issuance")
			}
		})
	}
	ordinary := begin(t)
	before := ordinary.Record()
	if err := ordinary.AdoptRefreshGrantVersion("grant", 9, 10); !errors.Is(err, issuance.ErrMalformed) {
		t.Errorf("adoption without refresh error = %v, want ErrMalformed", err)
	}
	if !reflect.DeepEqual(before, ordinary.Record()) {
		t.Error("refusal changed an Issuance without a refresh")
	}
}
