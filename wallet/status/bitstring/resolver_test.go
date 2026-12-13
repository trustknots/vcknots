package bitstring_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jsonnumber"
	"github.com/trustknots/vcknots/wallet/internal/vcdm"
	"github.com/trustknots/vcknots/wallet/status/bitstring"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

type listTrust struct {
	err   error
	calls atomic.Int32
}

func (*listTrust) ResolveKey(context.Context, credential.KeyLocator, string, credential.VerificationTime) (credential.ResolvedKeys, error) {
	panic("BSL uses VerifyCredential")
}

func (l *listTrust) VerifyCredential(_ context.Context, raw []byte, format string, _ credential.VerificationTime) (credential.ParsedCredential, credential.Verification, error) {
	l.calls.Add(1)
	if l.err != nil {
		return credential.ParsedCredential{}, credential.Verification{}, l.err
	}
	if format != "ldp_vc" {
		return credential.ParsedCredential{}, credential.Verification{}, fmt.Errorf("wrong format %q", format)
	}
	var claims credential.Claims
	if err := jsonnumber.Unmarshal(raw, &claims); err != nil {
		return credential.ParsedCredential{}, credential.Verification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	types, err := vcdm.Strings(claims["type"])
	if err != nil {
		return credential.ParsedCredential{}, credential.Verification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	fields := credential.ParsedCredential{Format: format, Claims: claims, Types: types, KeyLocators: []credential.KeyLocator{{KeyID: "list-key"}}}
	for name, target := range map[string]*time.Time{"validFrom": &fields.Validity.NotBefore, "validUntil": &fields.Validity.NotAfter} {
		if text, ok := claims[name].(string); ok {
			*target, err = time.Parse(time.RFC3339Nano, text)
			if err != nil {
				return credential.ParsedCredential{}, credential.Verification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
			}
		}
	}
	parsed, err := credential.NewParsedCredential(raw, fields)
	return parsed, credential.Verification{RawDigest: parsed.Digest()}, err
}

type endpoint struct {
	t        *testing.T
	resolver *bitstring.Resolver
	ref      credential.StatusReference
	trust    *listTrust
	claims   map[string]any
	subject  map[string]any
	now      time.Time
	skew     time.Duration
	media    string
	status   int
	requests atomic.Int32
}

func compressed(t *testing.T, list []byte) string {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(list); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return "u" + base64.RawURLEncoding.EncodeToString(buffer.Bytes())
}

func newEndpoint(t *testing.T) *endpoint {
	t.Helper()
	e := &endpoint{t: t, trust: &listTrust{}, now: fixture.Now, media: "application/vc", status: http.StatusOK}
	e.subject = map[string]any{"type": "BitstringStatusList", "statusPurpose": "revocation", "encodedList": compressed(t, make([]byte, 16384)), "ttl": 250}
	e.claims = map[string]any{"type": []any{"VerifiableCredential", "BitstringStatusListCredential"}, "credentialSubject": e.subject, "validUntil": fixture.Now.Add(time.Hour).Format(time.RFC3339)}
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.requests.Add(1)
		if r.Header.Get("Accept") != "application/vc" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", e.media)
		w.Header().Set("Location", "/redirect")
		w.WriteHeader(e.status)
		raw, err := json.Marshal(e.claims)
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := w.Write(raw); err != nil {
			t.Error(err)
		}
	}))
	client.Timeout = time.Second
	var err error
	e.resolver, err = bitstring.New(bitstring.Options{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	e.ref = credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: server.URL, Purpose: "revocation", Size: 1}
	return e
}

func (e *endpoint) resolve(queries ...wallet.StatusQuery) []wallet.StatusOutcome {
	e.t.Helper()
	if len(queries) == 0 {
		queries = []wallet.StatusQuery{{Reference: e.ref, Trust: e.trust}}
	}
	got, err := e.resolver.Resolve(e.t.Context(), e.ref.URI, func() credential.VerificationTime { return credential.VerificationTime{Now: e.now, ClockSkew: e.skew} }, queries)
	if err != nil {
		e.t.Fatal(err)
	}
	if len(got) != len(queries) {
		e.t.Fatalf("outcomes = %d; want %d", len(got), len(queries))
	}
	for i := range got {
		if got[i].Err == nil && (!got[i].Check.Reference.Equal(queries[i].Reference) || !got[i].Check.CheckedAt.Equal(e.now)) {
			e.t.Fatalf("reference or CheckedAt changed: %+v", got[i])
		}
	}
	return got
}

func TestBSLBitOrder(t *testing.T) {
	e := newEndpoint(t)
	list := make([]byte, 16384)
	list[0], list[1], list[len(list)-1] = 0x81, 0x40, 1
	e.subject["encodedList"] = compressed(t, list)
	var queries []wallet.StatusQuery
	for _, index := range []int{0, 1, 6, 7, 8, 9, 131071} {
		ref := e.ref
		ref.Index = index
		queries = append(queries, wallet.StatusQuery{Reference: ref, Trust: e.trust})
	}
	want := []int{1, 0, 0, 1, 0, 1, 1}
	for i, got := range e.resolve(queries...) {
		if got.Check.Value != want[i] || got.Check.Meaning == credential.MeaningListRefused {
			t.Fatalf("index %d = %+v; want %d", queries[i].Reference.Index, got, want[i])
		}
	}
	if e.requests.Load() != 1 {
		t.Fatalf("fetches = %d", e.requests.Load())
	}
}

func TestBSLMinimumLength(t *testing.T) {
	for _, row := range []struct {
		size, bytes int
		valid       bool
	}{{1, 16383, false}, {1, 16384, true}, {2, 16384, false}, {2, 32767, false}, {2, 32768, true}, {3, 49151, false}, {3, 49152, true}} {
		t.Run(fmt.Sprintf("%d/%d", row.size, row.bytes), func(t *testing.T) {
			e := newEndpoint(t)
			e.ref.Size = row.size
			if row.size > 1 {
				e.ref.Messages = make([]credential.StatusMessage, 1<<row.size)
				for i := range e.ref.Messages {
					e.ref.Messages[i] = credential.StatusMessage{Value: i}
				}
			}
			e.subject["encodedList"] = compressed(t, make([]byte, row.bytes))
			got := e.resolve()[0].Check
			if (got.Meaning != credential.MeaningListRefused) != row.valid {
				t.Fatalf("status = %+v; valid = %t", got, row.valid)
			}
		})
	}
}

func TestBSLPurposeValues(t *testing.T) {
	for _, purpose := range []string{"revocation", "suspension", "refresh", "message", "custom"} {
		for _, row := range []struct {
			size, index, value int
			prefix             []byte
		}{{1, 0, 0, []byte{0}}, {1, 0, 1, []byte{0x80}}, {3, 2, 5, []byte{0x02, 0x80}}, {9, 0, 257, []byte{0x80, 0x80}}} {
			t.Run(fmt.Sprintf("%s/%d/%d", purpose, row.size, row.value), func(t *testing.T) {
				e := newEndpoint(t)
				e.ref.Purpose, e.ref.Size, e.ref.Index = purpose, row.size, row.index
				e.ref.Messages = make([]credential.StatusMessage, 1<<row.size)
				for i := range e.ref.Messages {
					e.ref.Messages[i] = credential.StatusMessage{Value: i, Message: fmt.Sprintf("entry-%d", i)}
				}
				e.subject["statusPurpose"] = []any{"other", purpose}
				e.subject["statusMessages"] = []any{map[string]any{"status": "0x0", "message": "wrong list mapping"}}
				list := make([]byte, 16384*row.size)
				copy(list, row.prefix)
				e.subject["encodedList"] = compressed(t, list)
				want, final, message := credential.MeaningValid, false, ""
				switch {
				case purpose == "message":
					want, message = credential.MeaningMessage, fmt.Sprintf("entry-%d", row.value)
				case row.value == 0:
				case purpose == "revocation":
					want, final = credential.MeaningRevoked, true
				case purpose == "suspension":
					want = credential.MeaningSuspended
				case purpose == "refresh":
					want, final = credential.MeaningRefresh, true
				default:
					want = credential.MeaningApplicationSpecific
				}
				got := e.resolve()[0].Check
				if got.Value != row.value || got.Meaning != want || got.Final != final || got.Message != message {
					t.Fatalf("value=%d meaning=%v final=%t message=%q; want %d/%v/%t/%q", got.Value, got.Meaning, got.Final, got.Message, row.value, want, final, message)
				}
			})
		}
	}
	for _, value := range []int{0, 1} {
		t.Run(fmt.Sprintf("default-message/%d", value), func(t *testing.T) {
			e := newEndpoint(t)
			e.ref.Purpose = "message"
			e.subject["statusPurpose"] = "message"
			list := make([]byte, 16384)
			list[0] = byte(value << 7)
			e.subject["encodedList"] = compressed(t, list)
			want := "unset"
			if value == 1 {
				want = "set"
			}
			if got := e.resolve()[0].Check; got.Message != want || got.Meaning != credential.MeaningMessage {
				t.Fatalf("status = %+v", got)
			}
		})
	}
}

func TestListCachedForTTL(t *testing.T) {
	for _, row := range []struct {
		name          string
		ttl           any
		offset, until time.Duration
	}{{"milliseconds", 250, 250 * time.Millisecond, time.Hour}, {"minimum", 0.1, time.Millisecond, time.Hour}, {"maximum", 1e20, 24 * time.Hour, 48 * time.Hour}, {"validUntil", 1000, 100 * time.Millisecond, 100 * time.Millisecond}, {"absent ttl", nil, 0, time.Hour}, {"no lifetime", nil, 0, 0}, {"ttl without validUntil", 250, 250 * time.Millisecond, 0}} {
		t.Run(row.name, func(t *testing.T) {
			e := newEndpoint(t)
			if row.ttl == nil {
				delete(e.subject, "ttl")
			} else {
				e.subject["ttl"] = row.ttl
			}
			delete(e.claims, "validUntil")
			until := time.Time{}
			if row.until > 0 {
				until = fixture.Now.Add(row.until)
				e.claims["validUntil"] = until.Format(time.RFC3339Nano)
			}
			first := e.resolve()[0].Check
			want := fixture.Now.Add(row.offset)
			if row.ttl == nil {
				want = time.Time{}
			}
			if !first.RecheckAfter.Equal(want) || !first.ValidUntil.Equal(until) {
				t.Fatalf("bounds = %+v", first)
			}
			if row.offset > 0 {
				e.now = fixture.Now.Add(row.offset - time.Nanosecond)
				if got := e.resolve()[0].Check; got.Meaning == credential.MeaningListRefused || !got.RecheckAfter.Equal(first.RecheckAfter) {
					t.Fatalf("cache hit = %+v", got)
				}
				if e.requests.Load() != 1 {
					t.Fatalf("early fetches = %d", e.requests.Load())
				}
			}
			e.now = fixture.Now.Add(row.offset)
			e.resolve()
			if e.requests.Load() != 2 {
				t.Fatalf("expired fetches = %d", e.requests.Load())
			}
			if e.trust.calls.Load() < 2 {
				t.Fatal("cache skipped trust verification")
			}
		})
	}
}

func TestBSLRefusedLists(t *testing.T) {
	for _, row := range []struct {
		name   string
		change func(*endpoint)
		reason string
	}{
		{"purpose", func(e *endpoint) { e.ref.Purpose = "suspension" }, "statusPurpose mismatch"},
		{"credential type", func(e *endpoint) { e.claims["type"] = "VerifiableCredential" }, "BitstringStatusListCredential"},
		{"subject type syntax", func(e *endpoint) { e.subject["type"] = 42 }, "subject type"},
		{"response cap", func(e *endpoint) { e.claims["padding"] = strings.Repeat("a", 70<<10) }, "response body exceeds"},
		{"subject type", func(e *endpoint) { e.subject["type"] = "Other" }, "BitstringStatusList"},
		{"subject", func(e *endpoint) { e.claims["credentialSubject"] = nil }, "credentialSubject"},
		{"purpose type", func(e *endpoint) { e.subject["statusPurpose"] = 42 }, "statusPurpose"},
		{"media", func(e *endpoint) { e.media = "application/vc+jwt" }, "application/vc+jwt"},
		{"sd-jwt media", func(e *endpoint) { e.media = "application/sd-jwt" }, "application/sd-jwt"},
		{"media syntax", func(e *endpoint) { e.media = "invalid/;bad=" }, "content type"},
		{"expired", func(e *endpoint) { e.claims["validUntil"] = fixture.Now.Format(time.RFC3339) }, "expired"},
		{"not yet valid", func(e *endpoint) { e.claims["validFrom"] = fixture.Now.Add(time.Hour).Format(time.RFC3339) }, "not yet valid"},
		{"negative index", func(e *endpoint) { e.ref.Index = -1 }, "index"},
		{"outside", func(e *endpoint) { e.ref.Index = 131072 }, "index out of range"},
		{"overflow index", func(e *endpoint) { e.ref.Index = math.MaxInt }, "index out of range"},
		{"zero size", func(e *endpoint) { e.ref.Size = 0 }, "size"},
		{"encoded type", func(e *endpoint) { e.subject["encodedList"] = 42 }, "encodedList"},
		{"multibase", func(e *endpoint) { e.subject["encodedList"] = "mAAAA" }, "multibase"},
		{"base64", func(e *endpoint) { e.subject["encodedList"] = "u!" }, "base64url"},
		{"padded", func(e *endpoint) { e.subject["encodedList"] = "uAAAA=" }, "base64url"},
		{"newline", func(e *endpoint) { e.subject["encodedList"] = "uAA\nAA" }, "multibase"},
		{"gzip", func(e *endpoint) { e.subject["encodedList"] = "uAAAA" }, "gzip"},
		{"inflate cap", func(e *endpoint) { e.subject["encodedList"] = compressed(e.t, make([]byte, (1<<20)+1)) }, "1 MiB"},
		{"gzip checksum", func(e *endpoint) {
			raw := compressed(e.t, make([]byte, 16384))
			b, err := base64.RawURLEncoding.DecodeString(raw[1:])
			if err != nil {
				e.t.Fatal(err)
			}
			b[len(b)-8] ^= 1
			e.subject["encodedList"] = "u" + base64.RawURLEncoding.EncodeToString(b)
		}, "inflate"},
		{"zero ttl", func(e *endpoint) { e.subject["ttl"] = 0 }, "ttl"},
		{"negative ttl", func(e *endpoint) { e.subject["ttl"] = -1 }, "ttl"},
		{"string ttl", func(e *endpoint) { e.subject["ttl"] = "250" }, "ttl"},
		{"null ttl", func(e *endpoint) { e.subject["ttl"] = nil }, "ttl"},
		{"redirect", func(e *endpoint) { e.status = 302 }, "HTTP 302"},
		{"not found", func(e *endpoint) { e.status = 404 }, "HTTP 404"},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := newEndpoint(t)
			row.change(e)
			got := e.resolve()[0]
			if got.Err != nil || got.Check.Meaning != credential.MeaningListRefused || !strings.Contains(got.Check.Message, row.reason) {
				t.Fatalf("status = %+v; want refused %q", got, row.reason)
			}
			e.resolve()
			if e.requests.Load() != 2 {
				t.Fatal("refused list cached")
			}
		})
	}
}

func TestBSLTrustIsolation(t *testing.T) {
	e := newEndpoint(t)
	cause := errors.New("proof refused")
	refused := &listTrust{err: fmt.Errorf("%w: %w", credential.ErrRefused, cause)}
	unavailable := &listTrust{err: fmt.Errorf("%w: %w", wallet.ErrUnavailable, cause)}
	queries := []wallet.StatusQuery{{Reference: e.ref, Trust: e.trust}, {Reference: e.ref, Trust: refused}, {Reference: e.ref, Trust: unavailable}}
	for range 2 {
		got := e.resolve(queries...)
		if got[0].Check.Meaning != credential.MeaningValid || got[1].Check.Meaning != credential.MeaningListRefused || !strings.Contains(got[1].Check.Message, cause.Error()) || !errors.Is(got[2].Err, cause) || !errors.Is(got[2].Err, wallet.ErrUnavailable) {
			t.Fatalf("outcomes = %+v", got)
		}
	}
	if e.requests.Load() != 1 || e.trust.calls.Load() != 2 || refused.calls.Load() != 2 {
		t.Fatal("cache did not preserve per-query trust")
	}
	for _, err := range []error{wallet.ErrConfig, errors.New("unexpected verifier fault"), fmt.Errorf("%w: %w", credential.ErrRefused, wallet.ErrConfig)} {
		_, got := e.resolver.Resolve(t.Context(), e.ref.URI, func() credential.VerificationTime { return credential.VerificationTime{Now: e.now} }, []wallet.StatusQuery{{Reference: e.ref, Trust: &listTrust{err: err}}})
		if !errors.Is(got, err) {
			t.Fatalf("error = %v; want %v", got, err)
		}
	}
	t.Run("refused unavailable", func(t *testing.T) {
		e := newEndpoint(t)
		cause := fmt.Errorf("%w: %w", credential.ErrRefused, wallet.ErrUnavailable)
		outcomes, err := e.resolver.Resolve(t.Context(), e.ref.URI, func() credential.VerificationTime { return credential.VerificationTime{Now: e.now} }, []wallet.StatusQuery{{Reference: e.ref, Trust: &listTrust{err: cause}}})
		if err != nil || len(outcomes) != 1 || !errors.Is(outcomes[0].Err, cause) {
			t.Fatalf("outcomes = %+v, err = %v; want query error %v", outcomes, err, cause)
		}
	})
}

func TestBSLFetchUnavailable(t *testing.T) {
	for _, status := range []int{408, 429, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			e := newEndpoint(t)
			e.status = status
			if got := e.resolve()[0]; !errors.Is(got.Err, wallet.ErrUnavailable) {
				t.Fatalf("outcome = %+v", got)
			}
			if e.trust.calls.Load() != 0 {
				t.Fatal("verified an unavailable response")
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestBSLTransportCause(t *testing.T) {
	cause := io.ErrUnexpectedEOF
	r, err := bitstring.New(bitstring.Options{Client: &http.Client{Timeout: time.Second, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, cause })}})
	if err != nil {
		t.Fatal(err)
	}
	ref := credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://list.example", Size: 1, Purpose: "revocation"}
	got, err := r.Resolve(t.Context(), ref.URI, func() credential.VerificationTime { return credential.VerificationTime{Now: fixture.Now} }, []wallet.StatusQuery{{Reference: ref, Trust: &listTrust{}}})
	if err != nil || len(got) != 1 || !errors.Is(got[0].Err, wallet.ErrUnavailable) || !errors.Is(got[0].Err, cause) {
		t.Fatalf("Resolve = %+v, %v", got, err)
	}
}

func TestBSLConfiguration(t *testing.T) {
	if _, err := bitstring.New(bitstring.Options{}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("New = %v", err)
	}
	var zero bitstring.Resolver
	if _, err := zero.Resolve(t.Context(), "", func() credential.VerificationTime { return credential.VerificationTime{} }, nil); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("zero Resolve = %v", err)
	}
	e := newEndpoint(t)
	for _, row := range []struct {
		at    credential.VerificationTime
		trust wallet.StatusListTrust
	}{{credential.VerificationTime{}, e.trust}, {credential.VerificationTime{Now: e.now, ClockSkew: -1}, e.trust}, {credential.VerificationTime{Now: e.now}, nil}} {
		if _, err := e.resolver.Resolve(t.Context(), e.ref.URI, func() credential.VerificationTime { return row.at }, []wallet.StatusQuery{{Reference: e.ref, Trust: row.trust}}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("Resolve = %v", err)
		}
	}
	r, err := bitstring.New(bitstring.Options{Client: &http.Client{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(context.Background(), e.ref.URI, func() credential.VerificationTime { return credential.VerificationTime{Now: e.now} }, nil); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("unbounded Resolve = %v", err)
	}
	if _, err := e.resolver.Resolve(t.Context(), e.ref.URI, func() credential.VerificationTime { return credential.VerificationTime{Now: e.now} }, nil); err != nil {
		t.Fatal(err)
	}
	if e.requests.Load() != 0 {
		t.Fatal("configuration/empty batch performed I/O")
	}
	t.Run("uninitialized", func(t *testing.T) {
		for _, resolver := range []*bitstring.Resolver{nil, new(bitstring.Resolver)} {
			if _, err := resolver.Resolve(t.Context(), "", func() credential.VerificationTime { return credential.VerificationTime{} }, nil); !errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), "bitstring: use New") {
				t.Fatalf("Resolve = %v", err)
			}
		}
	})
}

func TestBSLStatusValueStored(t *testing.T) {
	e := newEndpoint(t)
	e.ref.Size, e.ref.Purpose = 9, "message"
	e.ref.Messages = make([]credential.StatusMessage, 512)
	for i := range e.ref.Messages {
		e.ref.Messages[i] = credential.StatusMessage{Value: i, Message: fmt.Sprint(i)}
	}
	e.subject["statusPurpose"] = "message"
	list := make([]byte, 9*16384)
	list[0], list[1] = 0x80, 0x80
	e.subject["encodedList"] = compressed(t, list)
	status := e.resolve()[0].Check
	raw := []byte("credential")
	sum := sha256.Sum256(raw)
	id := credential.ID(base64.RawURLEncoding.EncodeToString(sum[:]))
	record := credential.Record{Schema: credential.RecordSchema, Raw: raw, Format: "example", Dataset: credential.DatasetID(id), Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}, RawDigest: string(id)}, StatusChecks: []credential.StatusCheck{status}}
	path := filepath.Join(t.TempDir(), "wallet.db")
	repo, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Add(t.Context(), []credential.Record{record}, wallet.GrantWrite{}, ""); err != nil {
		repo.Close() //nolint:errcheck // Keep the Add failure as the primary test failure.
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	repo, err = bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := repo.Close(); err != nil {
			t.Error(err)
		}
	}()
	restored, err := repo.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.StatusChecks) != 1 {
		t.Fatalf("stored status count = %d", len(restored.StatusChecks))
	}
	if restored.StatusChecks[0].Value != 257 || restored.StatusChecks[0].Message != "257" || !restored.StatusChecks[0].Reference.Equal(e.ref) {
		t.Fatalf("stored value=%d message=%q reference matches=%t", restored.StatusChecks[0].Value, restored.StatusChecks[0].Message, restored.StatusChecks[0].Reference.Equal(e.ref))
	}
}

func TestBSLConcurrentURIs(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	raw := []byte(`{"type":["VerifiableCredential","BitstringStatusListCredential"],"credentialSubject":{"type":"BitstringStatusList","statusPurpose":"revocation","encodedList":"` + compressed(t, make([]byte, 16384)) + `","ttl":250}}`)
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(entered)
			<-release
		}
		w.Header().Set("Content-Type", "application/vc; charset=utf-8")
		if _, err := w.Write(raw); err != nil {
			t.Error(err)
		}
	}))
	client.Timeout = time.Second
	resolver, err := bitstring.New(bitstring.Options{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(path string) error {
		ref := credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: server.URL + path, Size: 1, Purpose: "revocation"}
		got, err := resolver.Resolve(t.Context(), ref.URI, func() credential.VerificationTime { return credential.VerificationTime{Now: fixture.Now} }, []wallet.StatusQuery{{Reference: ref, Trust: &listTrust{}}})
		if err == nil && (len(got) != 1 || got[0].Err != nil || got[0].Check.Meaning != credential.MeaningValid) {
			return fmt.Errorf("outcome = %+v", got)
		}
		return err
	}
	slow := make(chan error, 1)
	go func() { slow <- resolve("/slow") }()
	<-entered
	defer func() {
		close(release)
		if err := <-slow; err != nil {
			t.Error(err)
		}
	}()
	fast := make(chan error, 1)
	go func() { fast <- resolve("/fast") }()
	select {
	case err := <-fast:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("another URI blocked behind the slow fetch")
	}
}

func TestBSLValidityClockSkew(t *testing.T) {
	for _, row := range []struct {
		name, field  string
		offset, skew time.Duration
		valid        bool
	}{
		{"not before within skew", "validFrom", time.Second, time.Second, true},
		{"not before beyond skew", "validFrom", time.Second + time.Nanosecond, time.Second, false},
		{"not after within skew", "validUntil", -time.Second + time.Nanosecond, time.Second, true},
		{"not after at skew boundary", "validUntil", -time.Second, time.Second, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := newEndpoint(t)
			e.skew = row.skew
			e.claims[row.field] = e.now.Add(row.offset).Format(time.RFC3339Nano)
			got := e.resolve()[0].Check
			if (got.Meaning == credential.MeaningValid) != row.valid {
				t.Fatalf("status = %+v; valid=%t", got, row.valid)
			}
		})
	}
}

func TestBSLReferenceBinding(t *testing.T) {
	for _, field := range []string{"uri", "mechanism"} {
		t.Run(field, func(t *testing.T) {
			e := newEndpoint(t)
			ref := e.ref
			if field == "uri" {
				ref.URI += "/other"
			} else {
				ref.Mechanism = credential.StatusMechanismTokenStatusList
			}
			got := e.resolve(wallet.StatusQuery{Reference: ref, Trust: e.trust})[0].Check
			if got.Meaning != credential.MeaningListRefused {
				t.Fatalf("foreign reference = %+v", got)
			}
		})
	}
}

type mutatingTrust struct{ listTrust }

func (l *mutatingTrust) VerifyCredential(ctx context.Context, raw []byte, format string, at credential.VerificationTime) (credential.ParsedCredential, credential.Verification, error) {
	parsed, verified, err := l.listTrust.VerifyCredential(ctx, raw, format, at)
	raw[0] = '!'
	return parsed, verified, err
}

func TestBSLRawCacheOwned(t *testing.T) {
	e := newEndpoint(t)
	queries := []wallet.StatusQuery{{Reference: e.ref, Trust: &mutatingTrust{}}, {Reference: e.ref, Trust: e.trust}}
	for range 2 {
		for _, outcome := range e.resolve(queries...) {
			if outcome.Check.Meaning != credential.MeaningValid {
				t.Fatalf("mutated cache = %+v", outcome)
			}
		}
	}
	if e.requests.Load() != 1 {
		t.Fatalf("fetches = %d", e.requests.Load())
	}
}

func TestBSLSingleSubjectArray(t *testing.T) {
	e := newEndpoint(t)
	e.claims["credentialSubject"] = []any{e.subject}
	if got := e.resolve()[0].Check; got.Meaning != credential.MeaningValid {
		t.Fatalf("status = %+v", got)
	}
}

func TestBSLListURI(t *testing.T) {
	for _, uri := range []string{"http://list.example", "https://user@list.example", "https://list.example/#fragment", "https:///path", "https://["} {
		t.Run(uri, func(t *testing.T) {
			e := newEndpoint(t)
			e.ref.URI = uri
			if got := e.resolve()[0].Check; got.Meaning != credential.MeaningListRefused {
				t.Fatalf("URI accepted: %+v", got)
			}
			if e.requests.Load() != 0 {
				t.Fatal("invalid URI performed I/O")
			}
		})
	}
}
