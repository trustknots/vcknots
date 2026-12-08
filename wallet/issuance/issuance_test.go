package issuance_test

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/testkit"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

var now = time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

const issuer = "https://issuer.example"

// RFC 7517 Appendix A.1, the key package's test key and one generated key: three distinct P-256 keys.
var (
	k1 = key.Ref{ID: "k1", Algorithm: key.AlgorithmES256, Public: mustParsePublicKey(`{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}`)}
	k2 = key.Ref{ID: "k2", Algorithm: key.AlgorithmES256, Public: mustParsePublicKey(`{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`)}
	k3 = key.Ref{ID: "k3", Algorithm: key.AlgorithmES256, Public: mustParsePublicKey(`{"kty":"EC","crv":"P-256","x":"aO6as6YEYq1r_eFsPVgy9oODbEexr2exxN0d6wwQo-8","y":"Fke77XuhkQhadnTBfU8PgoC0byItKue-Xyohk6GdoTo"}`)}
)

// mustParsePublicKey builds a fixture key; a fixture JWK that ParsePublicKey refuses is a broken test.
func mustParsePublicKey(jwk string) key.PublicKey {
	p, err := key.ParsePublicKey([]byte(jwk))
	if err != nil {
		panic(err)
	}
	return p
}

var errReason = errors.New("credential response refused")

func policy() credential.Policy {
	return credential.Policy{
		Formats:           []string{"dc+sd-jwt", "jwt_vc_json"},
		SigningAlgorithms: []string{"ES256"},
		Issuers:           []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}},
		ClockSkew:         time.Minute,
	}
}

func begin(t *testing.T, keys ...key.Ref) *issuance.Issuance {
	t.Helper()
	i, err := issuance.Begin("issuance-1", issuer, []string{"urn:eu:pid:1"}, policy())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if len(keys) > 0 {
		if err := i.BindKeys(keys); err != nil {
			t.Fatalf("BindKeys: %v", err)
		}
	}
	return i
}

// cred describes one Credential of a batch; accept takes what it leaves zero from the Issuance.
type cred struct {
	holder   *key.Ref  // the key the credential is bound to; nil: not key-bound
	bound    []key.Ref // Expectation.BoundKeys; nil: the Issuance's
	format   string
	types    []string
	issuerDN string
	policy   *credential.Policy
	dataset  credential.DatasetID
}

var serial int

// accept returns the Credential c describes, accepted the way the use case accepts one for i.
func accept(t *testing.T, i *issuance.Issuance, credentialIdentifier string, c cred) credential.Credential {
	t.Helper()
	serial++
	fields := credential.ParsedCredential{
		Format:      cmp.Or(c.format, "dc+sd-jwt"),
		Types:       c.types,
		Validity:    credential.Validity{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)},
		KeyLocators: []credential.KeyLocator{{X5C: [][]byte{{0x30}}}},
	}
	if fields.Types == nil {
		fields.Types = []string{"urn:eu:pid:1", "urn:eu:pid"}
	}
	if c.holder != nil {
		fields.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: c.holder.Public}
	}
	r, err := credential.NewParsedCredential(fmt.Appendf(nil, `{"serial":%d}`, serial), fields)
	if err != nil {
		t.Fatalf("NewParsedCredential: %v", err)
	}
	p := i.Policy()
	if c.policy != nil {
		p = *c.policy
	}
	e := credential.Expectation{
		Issuance:  credential.IssuanceSnapshot{CredentialIssuer: i.CredentialIssuer()},
		Types:     i.Types(),
		BoundKeys: i.BoundKeys(),
		Dataset:   cmp.Or(c.dataset, i.Dataset(credentialIdentifier)),
	}
	if c.bound != nil {
		e.BoundKeys = c.bound
	}
	v := credential.Verification{
		KeyResolution: credential.KeyResolutionX5C,
		Issuer:        credential.KeyIdentity{Kind: credential.KeyIdentityKindX509Subject, Value: cmp.Or(c.issuerDN, "CN=Issuer")},
		Algorithm:     "ES256",
		RawDigest:     r.Digest(),
		At:            now,
	}
	got, err := credential.Accept(r, v, nil, p, e, now)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	return got
}

// batchFor returns a batch i accepts: one Credential per bound key, or one not key-bound.
func batchFor(t *testing.T, i *issuance.Issuance, credentialIdentifier string) []credential.Credential {
	t.Helper()
	if i.State() == 0 {
		return nil
	}
	keys := i.BoundKeys()
	if len(keys) == 0 {
		return []credential.Credential{accept(t, i, credentialIdentifier, cred{})}
	}
	batch := make([]credential.Credential, len(keys))
	for n := range keys {
		batch[n] = accept(t, i, credentialIdentifier, cred{holder: &keys[n]})
	}
	return batch
}

func mustAdd(t *testing.T, i *issuance.Issuance, credentialIdentifier string, batch []credential.Credential) {
	t.Helper()
	if err := i.Add(credentialIdentifier, batch); err != nil {
		t.Fatalf("Add: %v", err)
	}
}

func ids(refs []key.Ref) []string {
	out := make([]string, len(refs))
	for n, r := range refs {
		out[n] = r.ID
	}
	return out
}

// recordJSON returns i's Record marshalled to JSON, because a Record sharing memory with i would change along with it.
func recordJSON(t *testing.T, i *issuance.Issuance) string {
	t.Helper()
	b, err := json.Marshal(i.Record())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// reachable returns one Issuance in each reachable state, Started before and after Add.
// The batch-added one binds no key, so BindKeys there meets the batch guard, not the keys.
func reachable(t *testing.T) map[string]*issuance.Issuance {
	t.Helper()
	added := begin(t)
	mustAdd(t, added, "pid-dataset-1", batchFor(t, added, "pid-dataset-1"))
	deferred := begin(t, k1, k2)
	if err := deferred.Defer(now, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	completed := begin(t, k1, k2)
	mustAdd(t, completed, "", batchFor(t, completed, ""))
	if _, _, err := completed.Complete(); err != nil {
		t.Fatal(err)
	}
	failed := begin(t, k1, k2)
	if _, _, err := failed.Fail(errReason); err != nil {
		t.Fatal(err)
	}
	return map[string]*issuance.Issuance{
		"Started":              begin(t),
		"Started, batch added": added,
		"Deferred":             deferred,
		"Completed":            completed,
		"Failed":               failed,
	}
}

// TestIssuanceTransitions drives every op from every state: an unlisted pair is refused
// with ErrTransition and changes nothing; an allowed one leaves a state Restore accepts.
func TestIssuanceTransitions(t *testing.T) {
	ops := []struct {
		name string
		do   func(*testing.T, *issuance.Issuance) error
	}{
		{"BindKeys", func(_ *testing.T, i *issuance.Issuance) error { return i.BindKeys([]key.Ref{k1, k2}) }},
		{"Add", func(t *testing.T, i *issuance.Issuance) error { return i.Add("", batchFor(t, i, "")) }},
		{"Defer", func(_ *testing.T, i *issuance.Issuance) error { return i.Defer(now, time.Minute) }},
		{"Resume", func(_ *testing.T, i *issuance.Issuance) error { return i.Resume(now.Add(time.Hour)) }},
		{"NextAttemptAt", func(_ *testing.T, i *issuance.Issuance) error {
			if _, ok := i.NextAttemptAt(); !ok {
				return issuance.ErrTransition
			}
			return nil
		}},
		{"Complete", func(_ *testing.T, i *issuance.Issuance) error { _, _, err := i.Complete(); return err }},
		{"Fail", func(_ *testing.T, i *issuance.Issuance) error { _, _, err := i.Fail(errReason); return err }},
		{"FailByUser", func(_ *testing.T, i *issuance.Issuance) error { _, _, err := i.FailByUser(errReason); return err }},
	}
	const (
		refused   = issuance.State(0)
		started   = issuance.StateStarted
		deferred  = issuance.StateDeferred
		completed = issuance.StateCompleted
		failed    = issuance.StateFailed
	)
	// want is the state after each op, in the order of ops.
	table := []struct {
		from string
		want [8]issuance.State
	}{
		{"zero Issuance", [8]issuance.State{refused, refused, refused, refused, refused, refused, refused, refused}},
		{"Started", [8]issuance.State{started, started, deferred, refused, refused, refused, failed, failed}},
		{"Started, batch added", [8]issuance.State{refused, refused, refused, refused, refused, completed, failed, failed}},
		{"Deferred", [8]issuance.State{refused, refused, refused, started, deferred, refused, failed, failed}},
		{"Completed", [8]issuance.State{refused, refused, refused, refused, refused, refused, refused, refused}},
		{"Failed", [8]issuance.State{refused, refused, refused, refused, refused, refused, refused, refused}},
	}
	for _, row := range table {
		for n, op := range ops {
			t.Run(row.from+"/"+op.name, func(t *testing.T) {
				i := reachable(t)[row.from]
				if i == nil {
					i = new(issuance.Issuance)
				}
				before := i.Record()
				err := op.do(t, i)
				if row.want[n] == refused {
					if !errors.Is(err, issuance.ErrTransition) {
						t.Fatalf("%s from %s: err = %v, want ErrTransition", op.name, row.from, err)
					}
					if !reflect.DeepEqual(i.Record(), before) {
						t.Fatalf("refused %s changed the issuance:\n got %+v\nwant %+v", op.name, i.Record(), before)
					}
					return
				}
				if err != nil {
					t.Fatalf("%s from %s: %v", op.name, row.from, err)
				}
				if i.State() != row.want[n] {
					t.Fatalf("%s from %s: state %s, want %s", op.name, row.from, i.State(), row.want[n])
				}
				restored, err := issuance.Restore(i.Record())
				if err != nil {
					t.Fatalf("Restore after %s from %s: %v", op.name, row.from, err)
				}
				if !reflect.DeepEqual(restored.Record(), i.Record()) {
					t.Fatalf("Restore after %s from %s changed the record", op.name, row.from)
				}
			})
		}
	}
}

// TestIssuanceWriteOnce changes every value Begin and BindKeys took (I1).
func TestIssuanceWriteOnce(t *testing.T) {
	types := []string{"urn:eu:pid:1"}
	p := policy()
	p.Issuers = append(p.Issuers, credential.IssuerRule{CredentialIssuer: issuer, KeyResolution: credential.KeyResolutionX5C, Binding: credential.BindingMapping, Mapped: []string{"CN=Issuer"}})
	keys := []key.Ref{k1, k2}
	i, err := issuance.Begin("issuance-1", issuer, types, p)
	if err != nil {
		t.Fatal(err)
	}
	if err := i.BindKeys(keys); err != nil {
		t.Fatal(err)
	}
	want := recordJSON(t, i)

	types[0] = "changed"
	p.Formats[0], p.SigningAlgorithms[0], p.Issuers[1].Mapped[0] = "changed", "changed", "changed"
	keys[0].ID, keys[1].Public = "changed", k3.Public

	if got := recordJSON(t, i); got != want {
		t.Fatalf("outside writes reached the issuance:\n got %s\nwant %s", got, want)
	}
	if err := i.BindKeys([]key.Ref{k3}); !errors.Is(err, issuance.ErrTransition) {
		t.Fatalf("second BindKeys: err = %v, want ErrTransition", err)
	}
}

// TestIssuanceCopiesAtItsBoundary changes what each accessor returned, then compares the Record,
// which holds every field they return.
func TestIssuanceCopiesAtItsBoundary(t *testing.T) {
	tests := []struct {
		name  string
		value func(*issuance.Issuance) any
	}{
		{"Policy", func(i *issuance.Issuance) any { return i.Policy() }},
		{"Types", func(i *issuance.Issuance) any { return i.Types() }},
		{"BoundKeys", func(i *issuance.Issuance) any { return i.BoundKeys() }},
		{"Record", func(i *issuance.Issuance) any { return i.Record() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			i := reachable(t)["Completed"]
			want := recordJSON(t, i)
			v := reflect.ValueOf(tt.value(i))
			changed := reflect.New(v.Type()).Elem()
			changed.Set(v)
			testkit.SetChanged(t, changed)
			if got := recordJSON(t, i); got != want {
				t.Fatalf("a write to what %s returned reached the issuance:\n got %s\nwant %s", tt.name, got, want)
			}
		})
	}
}

// TestFewerThanKeysAccepted adds two Credentials for three bound keys (OpenID4VCI §8.3).
func TestFewerThanKeysAccepted(t *testing.T) {
	i := begin(t, k1, k2, k3)
	batch := []credential.Credential{accept(t, i, "", cred{holder: &k1}), accept(t, i, "", cred{holder: &k3})}
	mustAdd(t, i, "", batch)
	if _, _, err := i.Complete(); err != nil {
		t.Fatalf("Complete: %v", err)
	}
}

// TestMoreThanKeysRefused adds three Credentials, each bound to a distinct key, for two bound keys (I2).
func TestMoreThanKeysRefused(t *testing.T) {
	i := begin(t, k1, k2)
	all := []key.Ref{k1, k2, k3}
	batch := []credential.Credential{
		accept(t, i, "", cred{holder: &k1, bound: all}),
		accept(t, i, "", cred{holder: &k2, bound: all}),
		accept(t, i, "", cred{holder: &k3, bound: all}),
	}
	before := i.Record()
	assertError(t, i.Add("", batch), errArgument)
	if !reflect.DeepEqual(i.Record(), before) {
		t.Fatal("refused Add changed the issuance")
	}
}

// TestEachKeyBindsOneCredential refuses a batch whose Credentials are not bound one each to the bound keys (I2).
func TestEachKeyBindsOneCredential(t *testing.T) {
	tests := []struct {
		name  string
		bind  []key.Ref
		batch []cred
	}{
		{"two credentials bound to one key", []key.Ref{k1, k2}, []cred{{holder: &k1}, {holder: &k1}}},
		{"a credential not key-bound while keys were bound", []key.Ref{k1}, []cred{{holder: &k1}, {bound: []key.Ref{}}}},
		{"a key-bound credential when no key was bound", nil, []cred{{holder: &k1, bound: []key.Ref{k1}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			i := begin(t, tt.bind...)
			var batch []credential.Credential
			for _, c := range tt.batch {
				batch = append(batch, accept(t, i, "", c))
			}
			want := errArgument
			if tt.name == "two credentials bound to one key" {
				want = issuance.ErrBoundKey
			}
			err := i.Add("", batch)
			assertError(t, err, want)
			if errors.Is(want, issuance.ErrBoundKey) && !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("missing ErrRefused: %v", err)
			}
		})
	}
}

// TestAddUnderOtherPolicyRefused compares each Credential's PolicyDigest with the Issuance's Policy (I3).
func TestAddUnderOtherPolicyRefused(t *testing.T) {
	other := policy()
	other.ClockSkew = 2 * time.Minute
	tests := []struct {
		name   string
		policy *credential.Policy
		want   error
	}{
		{"accepted under the Issuance's Policy", nil, nil},
		{"accepted under another Policy", &other, errArgument},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			i := begin(t, k1)
			c := accept(t, i, "", cred{holder: &k1, policy: tt.policy})
			assertError(t, i.Add("", []credential.Credential{c}), tt.want)
		})
	}
}

// TestResumeTooEarly defers by an interval and resumes either side of it (I4).
func TestResumeTooEarly(t *testing.T) {
	i := begin(t, k1)
	if err := i.Defer(now, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	at, ok := i.NextAttemptAt()
	if want := now.Add(30 * time.Second); !ok || !at.Equal(want) {
		t.Fatalf("NextAttemptAt = %v, %v; want %v, true", at, ok, want)
	}
	if err := i.Resume(at.Add(-time.Nanosecond)); !errors.Is(err, issuance.ErrTooEarly) {
		t.Fatalf("Resume before NextAttemptAt: err = %v, want ErrTooEarly", err)
	}
	if i.State() != issuance.StateDeferred {
		t.Fatalf("early Resume left state %s, want deferred", i.State())
	}
	if err := i.Resume(at); err != nil {
		t.Fatalf("Resume at NextAttemptAt: %v", err)
	}
	if _, ok := i.NextAttemptAt(); ok {
		t.Fatal("NextAttemptAt ok after Resume")
	}
}

// TestDatasetDerivation pins I7's two derivations with vectors computed outside Go.
func TestDatasetDerivation(t *testing.T) {
	i := begin(t)
	record := i.Record()
	record.Refresh = &issuance.RefreshContext{Dataset: "pinned-dataset", GrantID: "grant", Version: 7}
	refresh, err := issuance.Restore(record)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, credentialIdentifier string
		want                       credential.DatasetID
	}{
		{"credential_identifier present: Credential Issuer, 0x00, identifier", "pid-dataset-1", "KEbiSTE1s7wdE8TEAYApBUWFUZcmSsF13X-DtUvCLZc"},
		{"credential_identifier absent: this Issuance's batch", "", "h60e6TgDvTZLsHE5Qt89pK1YqAy4m7At7kruHTroSUI"},
	}
	for _, tt := range tests {
		if got := i.Dataset(tt.credentialIdentifier); got != tt.want {
			t.Errorf("%s: Dataset = %q, want %q", tt.name, got, tt.want)
		}
		if got := refresh.OriginDataset(tt.credentialIdentifier); got != tt.want {
			t.Errorf("%s: OriginDataset = %q, want %q", tt.name, got, tt.want)
		}
		if got := refresh.Dataset(tt.credentialIdentifier); got != record.Refresh.Dataset {
			t.Errorf("%s: Dataset = %q, want %q", tt.name, got, record.Refresh.Dataset)
		}
	}
	if got := new(issuance.Issuance).Dataset("pid-dataset-1"); got != "" {
		t.Errorf("zero Issuance: Dataset = %q, want empty so Accept refuses it", got)
	}
	if got := new(issuance.Issuance).OriginDataset("pid-dataset-1"); got != "" {
		t.Errorf("zero Issuance: OriginDataset = %q, want empty", got)
	}
	if !reflect.DeepEqual(record, refresh.Record()) {
		t.Error("Dataset derivation changed the record")
	}
}

// TestBatchSharesDataset adds a pair of Credentials that differ in one value (I7).
func TestBatchSharesDataset(t *testing.T) {
	const id = "pid-dataset-1"
	tests := []struct {
		name   string
		second cred
		want   error
	}{
		{"same Dataset, Format, Types and Issuer", cred{holder: &k2}, nil},
		{"same Types in another order", cred{holder: &k2, types: []string{"urn:eu:pid", "urn:eu:pid:1"}}, nil},
		{"another Dataset", cred{holder: &k2, dataset: "other-dataset"}, errArgument},
		{"another Format", cred{holder: &k2, format: "jwt_vc_json"}, issuance.ErrBatch},
		{"other Types", cred{holder: &k2, types: []string{"urn:eu:pid:1", "urn:eu:other"}}, issuance.ErrBatch},
		{"another Issuer", cred{holder: &k2, issuerDN: "CN=Other"}, issuance.ErrBatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			i := begin(t, k1, k2)
			batch := []credential.Credential{accept(t, i, id, cred{holder: &k1}), accept(t, i, id, tt.second)}
			err := i.Add(id, batch)
			assertError(t, err, tt.want)
			if errors.Is(tt.want, issuance.ErrBatch) && !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("missing ErrRefused: %v", err)
			}
		})
	}
}

// TestUnusedKeysReturned checks the keys Complete and Fail hand back for deletion (I9), as copies.
func TestUnusedKeysReturned(t *testing.T) {
	complete := func(i *issuance.Issuance) ([]key.Ref, error) { _, unused, err := i.Complete(); return unused, err }
	fail := func(i *issuance.Issuance) ([]key.Ref, error) {
		_, unused, err := i.Fail(errReason)
		return unused, err
	}
	failByUser := func(i *issuance.Issuance) ([]key.Ref, error) {
		_, unused, err := i.FailByUser(errReason)
		return unused, err
	}
	tests := []struct {
		name     string
		bind     []key.Ref
		add      []*key.Ref // holders of the added batch; nil: no batch
		deferred bool
		end      func(*issuance.Issuance) ([]key.Ref, error)
		want     []string
	}{
		{name: "Complete: the key the batch left unused", bind: []key.Ref{k1, k2, k3}, add: []*key.Ref{&k1, &k3}, end: complete, want: []string{"k2"}},
		{name: "Complete: every key used", bind: []key.Ref{k1, k2}, add: []*key.Ref{&k1, &k2}, end: complete},
		{name: "Complete: no key bound", add: []*key.Ref{nil}, end: complete},
		{name: "Fail before a batch: every key", bind: []key.Ref{k1, k2}, end: fail, want: []string{"k1", "k2"}},
		{name: "Fail after a batch: every key, since nothing is stored", bind: []key.Ref{k1, k2}, add: []*key.Ref{&k1}, end: fail, want: []string{"k1", "k2"}},
		{name: "Fail while Deferred: every key", bind: []key.Ref{k1, k2}, deferred: true, end: fail, want: []string{"k1", "k2"}},
		{name: "FailByUser before a batch: every key", bind: []key.Ref{k1, k2}, end: failByUser, want: []string{"k1", "k2"}},
		{name: "FailByUser after a batch: every key, since nothing is stored", bind: []key.Ref{k1, k2}, add: []*key.Ref{&k1}, end: failByUser, want: []string{"k1", "k2"}},
		{name: "FailByUser while Deferred: every key", bind: []key.Ref{k1, k2}, deferred: true, end: failByUser, want: []string{"k1", "k2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			i := begin(t, tt.bind...)
			if tt.add != nil {
				var batch []credential.Credential
				for _, holder := range tt.add {
					batch = append(batch, accept(t, i, "", cred{holder: holder}))
				}
				mustAdd(t, i, "", batch)
			}
			if tt.deferred {
				if err := i.Defer(now, time.Minute); err != nil {
					t.Fatal(err)
				}
			}
			unused, err := tt.end(i)
			if err != nil {
				t.Fatal(err)
			}
			if got := ids(unused); !slices.Equal(got, tt.want) {
				t.Fatalf("unused keys = %q, want %q", got, tt.want)
			}
			want := recordJSON(t, i)
			for n := range unused {
				unused[n].ID = "changed"
			}
			if got := recordJSON(t, i); got != want {
				t.Fatalf("a write to the returned keys reached the issuance:\n got %s\nwant %s", got, want)
			}
		})
	}
}

func TestCompletedAndFailedEvents(t *testing.T) {
	i := begin(t, k1, k2)
	batch := batchFor(t, i, "pid-dataset-1")
	mustAdd(t, i, "pid-dataset-1", batch)
	done, _, err := i.Complete()
	if err != nil {
		t.Fatal(err)
	}
	want := issuance.Completed{ID: "issuance-1", Dataset: i.Dataset("pid-dataset-1"), CredentialIDs: []credential.ID{batch[0].ID(), batch[1].ID()}}
	if !reflect.DeepEqual(done, want) {
		t.Fatalf("Completed = %+v, want %+v", done, want)
	}

	for _, tc := range []struct {
		name   string
		byUser bool
		fail   func(*issuance.Issuance, error) (issuance.Failed, []key.Ref, error)
	}{
		{"failure", false, (*issuance.Issuance).Fail},
		{"user refusal", true, (*issuance.Issuance).FailByUser},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failed, _, err := tc.fail(begin(t), errReason)
			if err != nil {
				t.Fatal(err)
			}
			if failed.ID != "issuance-1" || !errors.Is(failed.Reason, errReason) || failed.ByUser != tc.byUser {
				t.Fatalf("Failed = %+v, want issuance-1, the reason and ByUser=%t", failed, tc.byUser)
			}
		})
	}
}

func TestFailureRefusalsNameOperation(t *testing.T) {
	for name, fail := range map[string]func(*issuance.Issuance, error) (issuance.Failed, []key.Ref, error){
		"Fail":       (*issuance.Issuance).Fail,
		"FailByUser": (*issuance.Issuance).FailByUser,
	} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				i      *issuance.Issuance
				reason error
			}{
				{new(issuance.Issuance), errReason},
				{begin(t), nil},
			} {
				_, _, err := fail(tc.i, tc.reason)
				if err == nil || !strings.Contains(err.Error(), name+" ") {
					t.Errorf("%s refusal = %v, want the called operation", name, err)
				}
			}
		})
	}
}

func TestInputRefusals(t *testing.T) {
	twoRules := policy()
	twoRules.Issuers = append(twoRules.Issuers, twoRules.Issuers[0])
	beginWith := func(id issuance.ID, credentialIssuer string, p credential.Policy) func(*testing.T) error {
		return func(*testing.T) error { _, err := issuance.Begin(id, credentialIssuer, nil, p); return err }
	}
	tests := []struct {
		name string
		do   func(*testing.T) error
		want error
	}{
		{"Begin: empty ID", beginWith("", issuer, policy()), errArgument},
		{"Begin: NUL in the ID", beginWith("a\x00b", issuer, policy()), errArgument},
		{"Begin: empty Credential Issuer", beginWith("issuance-1", "", policy()), issuance.ErrMalformed},
		{"Begin: NUL in the Credential Issuer", beginWith("issuance-1", issuer+"\x00x", policy()), issuance.ErrMalformed},
		{"Begin: invalid Policy", beginWith("issuance-1", issuer, twoRules), wallet.ErrConfig},
		{"BindKeys: no keys", func(t *testing.T) error { return begin(t).BindKeys(nil) }, errArgument},
		{"BindKeys: empty key ID", func(t *testing.T) error { return begin(t).BindKeys([]key.Ref{{Public: k1.Public}}) }, errArgument},
		{"BindKeys: repeated key ID", func(t *testing.T) error { return begin(t).BindKeys([]key.Ref{k1, k1}) }, errArgument},
		{"BindKeys: zero PublicKey", func(t *testing.T) error { return begin(t).BindKeys([]key.Ref{k1, {ID: "k2"}}) }, errArgument},
		{"Add: empty batch", func(t *testing.T) error { return begin(t).Add("", nil) }, errArgument},
		{"Add: one Credential twice", func(t *testing.T) error {
			i := begin(t)
			c := accept(t, i, "", cred{})
			return i.Add("", []credential.Credential{c, c})
		}, issuance.ErrBatch},
		{"Defer: zero interval", func(t *testing.T) error { return begin(t).Defer(now, 0) }, errArgument},
		{"Defer: negative interval", func(t *testing.T) error { return begin(t).Defer(now, -time.Second) }, errArgument},
		{"Fail: no reason", func(t *testing.T) error { _, _, err := begin(t).Fail(nil); return err }, errArgument},
		{"FailByUser: no reason", func(t *testing.T) error { _, _, err := begin(t).FailByUser(nil); return err }, errArgument},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.do(t)
			assertError(t, err, tt.want)
			if errors.Is(tt.want, issuance.ErrBatch) && !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("missing ErrRefused: %v", err)
			}
		})
	}
}
