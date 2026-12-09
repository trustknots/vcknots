package tokenlist_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/status/tokenlist"
)

type listTrust struct {
	mu      sync.Mutex
	keys    []key.PublicKey
	err     error
	issuer  string
	locator credential.KeyLocator
}

func (l *listTrust) ResolveKey(_ context.Context, locator credential.KeyLocator, issuer string, _ credential.VerificationTime) (credential.ResolvedKeys, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.issuer, l.locator = issuer, locator
	return credential.ResolvedKeys{Candidates: l.keys}, l.err
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCrossURIResolveDoesNotWait(t *testing.T) {
	e := newEndpoint(t)
	entered, release := make(chan struct{}), make(chan struct{})
	client := e.server.Client()
	base := client.Transport
	client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/slow" {
			close(entered)
			<-release
		}
		return base.RoundTrip(r)
	})
	client.Timeout = time.Second
	resolver, err := tokenlist.New(tokenlist.Options{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		slow := e.ref
		slow.URI += "/slow"
		_, _ = resolver.Resolve(t.Context(), slow.URI, e.at, []wallet.StatusQuery{{Reference: slow, Trust: e.trust}}) //nolint:errcheck // The slow request only holds the transport open during the other lookup.
	}()
	<-entered
	defer func() { close(release); <-slowDone }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := resolver.Resolve(ctx, e.ref.URI, e.at, []wallet.StatusQuery{{Reference: e.ref, Trust: e.trust}})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("another URI waited for the slow fetch past its deadline")
	}
}

func (*listTrust) VerifyCredential(context.Context, []byte, string, credential.VerificationTime) (credential.ParsedCredential, credential.Verification, error) {
	panic("TSL must verify the JWT, not a list credential")
}

type endpoint struct {
	t        *testing.T
	server   *httptest.Server
	resolver *tokenlist.Resolver
	trust    *listTrust
	ref      credential.StatusReference
	claims   map[string]any
	header   map[string]any
	private  ed25519.PrivateKey
	now      time.Time
	skew     time.Duration
	status   int
	media    string
	raw      string
	rewrite  func(string) string
	requests atomic.Int32
}

func newEndpoint(t *testing.T) *endpoint {
	t.Helper()
	private, ok := fixture.Key(t, jose.EdDSA).(ed25519.PrivateKey)
	if !ok {
		t.Fatal("EdDSA fixture did not supply an Ed25519 private key")
	}
	e := &endpoint{
		t: t, now: fixture.Now, status: http.StatusOK, media: "application/statuslist+jwt",
		header:  map[string]any{"typ": "statuslist+jwt", "kid": "list-key"},
		private: private,
	}
	public, err := (&jose.JSONWebKey{Key: e.private.Public()}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := key.ParsePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	e.trust = &listTrust{keys: []key.PublicKey{parsed}}
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.requests.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/statuslist+jwt" {
			t.Errorf("request = %s, Accept %q", r.Method, r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", e.media)
		w.Header().Set("Location", "/redirected")
		w.WriteHeader(e.status)
		raw := e.raw
		if raw == "" {
			payload, err := json.Marshal(e.claims)
			if err != nil {
				t.Error(err)
				return
			}
			raw, err = jws.Sign(jose.EdDSA, e.header, payload, func(message []byte) ([]byte, error) {
				return ed25519.Sign(e.private, message), nil
			})
			if err != nil {
				t.Error(err)
				return
			}
		}
		if e.rewrite != nil {
			raw = e.rewrite(raw)
		}
		if _, err := fmt.Fprint(w, raw); err != nil {
			t.Error(err)
		}
	}))
	e.server = server
	client.Timeout = time.Second
	e.resolver, err = tokenlist.New(tokenlist.Options{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	e.ref = credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: server.URL, Index: 0}
	e.claims = map[string]any{
		"sub": server.URL, "iss": "https://issuer.example", "iat": fixture.Now.Add(-time.Minute).Unix(),
		"exp": fixture.Now.Add(time.Hour).Unix(), "ttl": 60, "status_list": map[string]any{"bits": 1, "lst": compressed(t, []byte{0})},
	}
	return e
}

func compressed(t *testing.T, data []byte) string {
	t.Helper()
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(buf.Bytes())
}

func (e *endpoint) at() credential.VerificationTime {
	return credential.VerificationTime{Now: e.now, ClockSkew: e.skew}
}

func (e *endpoint) resolve() credential.StatusCheck {
	e.t.Helper()
	got, err := e.resolver.Resolve(context.Background(), e.ref.URI, e.at, []wallet.StatusQuery{{Reference: e.ref, Trust: e.trust}})
	if err != nil {
		e.t.Fatal(err)
	}
	if len(got) != 1 || got[0].Err != nil || !got[0].Check.Reference.Equal(e.ref) || got[0].Check.Final {
		e.t.Fatalf("reference/finality = %+v", got)
	}
	return got[0].Check
}

func TestTSLVectors(t *testing.T) {
	for _, tt := range []struct {
		bits   int
		zlib   string
		values []uint8
	}{
		{1, "78dadbb918000217015d", []uint8{1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1}},
		{2, "78da3be9f2130003df0207", []uint8{1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3}},
	} {
		t.Run(fmt.Sprint(tt.bits), func(t *testing.T) {
			e := newEndpoint(t)
			data, err := hex.DecodeString(tt.zlib)
			if err != nil {
				t.Fatal(err)
			}
			e.claims["status_list"] = map[string]any{"bits": tt.bits, "lst": base64.RawURLEncoding.EncodeToString(data)}
			for index, value := range tt.values {
				e.ref.Index = index
				got := e.resolve()
				if got.Value != int(value) || got.Meaning == credential.MeaningListRefused {
					t.Fatalf("index %d = %+v, want %d", index, got, value)
				}
			}
			if e.requests.Load() != 1 {
				t.Fatalf("fetches = %d", e.requests.Load())
			}
		})
	}
}

func TestValueMapping(t *testing.T) {
	want := []credential.Meaning{
		credential.MeaningValid, credential.MeaningRevoked, credential.MeaningSuspended,
		credential.MeaningApplicationSpecific, credential.MeaningUnknown, credential.MeaningApplicationSpecific,
		credential.MeaningApplicationSpecific, credential.MeaningApplicationSpecific, credential.MeaningApplicationSpecific, credential.MeaningUnknown,
	}
	values := []byte{0, 1, 2, 3, 4, 12, 13, 14, 15, 255}
	for _, bits := range []int{4, 8} {
		t.Run(fmt.Sprint(bits), func(t *testing.T) {
			e := newEndpoint(t)
			data := values
			if bits == 4 {
				data = []byte{0x10, 0x32, 0xc4, 0xed, 0x0f}
			}
			e.claims["status_list"] = map[string]any{"bits": bits, "lst": compressed(t, data)}
			count := len(values)
			if bits == 4 {
				count--
			}
			for index := range count {
				e.ref.Index = index
				if got := e.resolve(); got.Value != int(values[index]) || got.Meaning != want[index] {
					t.Fatalf("index %d = %+v, want %d/%v", index, got, values[index], want[index])
				}
			}
		})
	}
}

func TestListCachedForTTL(t *testing.T) {
	for _, tt := range []struct {
		name string
		ttl  any
		exp  time.Duration
		want time.Duration
	}{
		{"seconds", 2, time.Hour, 2 * time.Second},
		{"fractional seconds", 1.5, time.Hour, 1500 * time.Millisecond},
		{"exp bounds ttl", 60, 3 * time.Second, 3 * time.Second},
		{"lower clamp", 0.001, time.Hour, time.Second},
		{"upper clamp", 1e30, 48 * time.Hour, 24 * time.Hour},
		{"absent ttl", nil, time.Hour, 0},
		{"absent ttl with long expiry", nil, 48 * time.Hour, 0},
		{"ttl without exp", 60, 0, time.Minute},
		{"neither ttl nor exp", nil, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newEndpoint(t)
			delete(e.claims, "ttl")
			delete(e.claims, "exp")
			if tt.ttl != nil {
				e.claims["ttl"] = tt.ttl
			}
			if tt.exp > 0 {
				e.claims["exp"] = fixture.Now.Add(tt.exp).Unix()
			}
			first := e.resolve()
			want := time.Time{}
			if tt.want > 0 {
				want = fixture.Now.Add(tt.want)
			}
			if !first.RecheckAfter.Equal(want) || !first.CheckedAt.Equal(fixture.Now) {
				t.Fatalf("timing = %+v, want recheck after %s", first, tt.want)
			}
			if tt.exp > 0 && !first.ValidUntil.Equal(fixture.Now.Add(tt.exp)) || tt.exp == 0 && !first.ValidUntil.IsZero() {
				t.Fatalf("ValidUntil = %s", first.ValidUntil)
			}
			if tt.want > 0 {
				e.now = fixture.Now.Add(tt.want - time.Nanosecond)
				cached := e.resolve()
				if !cached.RecheckAfter.Equal(first.RecheckAfter) || e.requests.Load() != 1 {
					t.Fatalf("cache timing = %+v, requests %d", cached, e.requests.Load())
				}
			}
			e.now = fixture.Now.Add(tt.want)
			if tt.exp > 0 {
				e.claims["exp"] = e.now.Add(tt.exp).Unix()
			}
			e.claims["status_list"] = map[string]any{"bits": 1, "lst": compressed(t, []byte{1})}
			if got := e.resolve(); got.Meaning != credential.MeaningRevoked || e.requests.Load() != 2 {
				t.Fatalf("refetched = %+v, requests %d", got, e.requests.Load())
			}
		})
	}
}

func TestCheckRefusesUnverifiedList(t *testing.T) {
	for _, mode := range []string{"bad signature", "no candidates", "trust refused", "cached different trust"} {
		t.Run(mode, func(t *testing.T) {
			e := newEndpoint(t)
			switch mode {
			case "bad signature":
				e.private = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
			case "no candidates":
				e.trust.keys = nil
			case "trust refused":
				e.trust.err = fmt.Errorf("%w: not this credential's issuer", credential.ErrRefused)
			case "cached different trust":
				if got := e.resolve(); got.Meaning != credential.MeaningValid {
					t.Fatal(got)
				}
				e.trust = &listTrust{err: credential.ErrRefused}
			}
			if got := e.resolve(); got.Meaning != credential.MeaningListRefused || got.Message == "" {
				t.Fatalf("unverified list = %+v", got)
			}
		})
	}
}

func TestRefusedLists(t *testing.T) {
	editStatusList := func(name string, value any) func(*endpoint) {
		return func(e *endpoint) {
			e.t.Helper()
			list, ok := e.claims["status_list"].(map[string]any)
			if !ok {
				e.t.Fatal("fixture status_list must be an object")
			}
			list[name] = value
		}
	}
	for _, tt := range []struct {
		name string
		edit func(*endpoint)
	}{
		{"sub differs", func(e *endpoint) { e.claims["sub"] = e.server.URL + "/other" }},
		{"index out of range", func(e *endpoint) { e.ref.Index = 8 }},
		{"negative index", func(e *endpoint) { e.ref.Index = -1 }},
		{"wrong mechanism", func(e *endpoint) { e.ref.Mechanism = credential.StatusMechanismBitstringStatusList }},
		{"http URI", func(e *endpoint) { e.ref.URI = strings.Replace(e.ref.URI, "https:", "http:", 1) }},
		{"userinfo", func(e *endpoint) { e.ref.URI = strings.Replace(e.ref.URI, "https://", "https://user@", 1) }},
		{"fragment", func(e *endpoint) { e.ref.URI += "#" }},
		{"bad bits", editStatusList("bits", 3)},
		{"bad base64", editStatusList("lst", "a\nb")},
		{"not zlib", editStatusList("lst", "YWJj")},
		{"truncated zlib", editStatusList("lst", "eNo")},
		{"expired", func(e *endpoint) { e.claims["exp"] = fixture.Now.Unix() }},
		{"future nbf", func(e *endpoint) { e.claims["nbf"] = fixture.Now.Add(time.Second).Unix() }},
		{"missing iat", func(e *endpoint) { delete(e.claims, "iat") }},
		{"oversized exp", func(e *endpoint) { e.claims["exp"] = 1e30 }},
		{"time overflow exp", func(e *endpoint) { e.claims["exp"] = int64(9223372036854775807) }},
		{"null exp", func(e *endpoint) { e.claims["exp"] = nil }},
		{"null ttl", func(e *endpoint) { e.claims["ttl"] = nil }},
		{"zero ttl", func(e *endpoint) { e.claims["ttl"] = 0 }},
		{"negative ttl", func(e *endpoint) { e.claims["ttl"] = -1 }},
		{"wrong typ", func(e *endpoint) { e.header["typ"] = "JWT" }},
		{"redirect", func(e *endpoint) { e.status = http.StatusFound }},
		{"http refusal", func(e *endpoint) { e.status = http.StatusNotFound }},
		{"wrong media", func(e *endpoint) { e.media = "text/html" }},
		{"body cap", func(e *endpoint) { e.raw = strings.Repeat("x", (64<<10)+1) }},
		{"token CR", func(e *endpoint) { e.rewrite = func(raw string) string { return strings.Replace(raw, ".", ".\r", 1) } }},
		{"token LF", func(e *endpoint) { e.rewrite = func(raw string) string { return strings.Replace(raw, ".", ".\n", 1) } }},
		{"token padding bits", func(e *endpoint) {
			e.rewrite = func(raw string) string {
				const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
				return raw[:len(raw)-1] + string(alphabet[strings.IndexByte(alphabet, raw[len(raw)-1])|1])
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newEndpoint(t)
			tt.edit(e)
			if got := e.resolve(); got.Meaning != credential.MeaningListRefused || got.Message == "" {
				t.Fatalf("refusal = %+v", got)
			}
			if e.requests.Load() > 1 {
				t.Fatalf("followed redirect: %d requests", e.requests.Load())
			}
		})
	}
}

func TestFractionalExpiryBoundsCache(t *testing.T) {
	e := newEndpoint(t)
	e.claims["exp"] = jsonv1.Number(fmt.Sprintf("%d.0000001001", fixture.Now.Unix()))
	expires := fixture.Now.Add(101 * time.Nanosecond)
	first := e.resolve()
	if first.Meaning != credential.MeaningValid || !first.ValidUntil.Equal(expires) || !first.RecheckAfter.Equal(expires) {
		t.Errorf("cache bounds: until=%s, recheck=%s, meaning=%v; want %s", first.ValidUntil, first.RecheckAfter, first.Meaning, expires)
	}
	e.now = expires.Add(-time.Nanosecond)
	if got := e.resolve(); got.Meaning != credential.MeaningValid || e.requests.Load() != 1 {
		t.Errorf("before expiry: status=%v requests=%d", got.Meaning, e.requests.Load())
	}
	e.now = expires
	if got := e.resolve(); got.Meaning != credential.MeaningListRefused || e.requests.Load() != 2 {
		t.Fatalf("at expiry: status=%v requests=%d", got.Meaning, e.requests.Load())
	}
}

func TestClockSkew(t *testing.T) {
	for _, claim := range []string{"iat", "nbf", "exp"} {
		for _, seconds := range []int{1, 11} {
			t.Run(fmt.Sprintf("%s/%d", claim, seconds), func(t *testing.T) {
				e := newEndpoint(t)
				e.skew = 10 * time.Second
				offset := time.Duration(seconds) * time.Second
				if claim == "exp" {
					offset = -offset
				}
				e.claims[claim] = fixture.Now.Add(offset).Unix()
				want := credential.MeaningValid
				if seconds > 10 {
					want = credential.MeaningListRefused
				}
				if got := e.resolve(); got.Meaning != want {
					t.Fatalf("%s with skew = %+v, want %v", claim, got, want)
				}
			})
		}
	}
}

func TestCompressionBomb(t *testing.T) {
	for _, size := range []int{1 << 20, (1 << 20) + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			e := newEndpoint(t)
			e.claims["status_list"] = map[string]any{"bits": 1, "lst": compressed(t, make([]byte, size))}
			got := e.resolve()
			want := credential.MeaningValid
			if size > 1<<20 {
				want = credential.MeaningListRefused
			}
			if got.Meaning != want {
				t.Fatalf("%d inflated bytes = %+v", size, got)
			}
		})
	}
}

func TestUnavailableAndConfig(t *testing.T) {
	for _, status := range []int{408, 429, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			e := newEndpoint(t)
			e.status = status
			outcomes, err := e.resolver.Resolve(context.Background(), e.ref.URI, e.at, []wallet.StatusQuery{{Reference: e.ref, Trust: e.trust}})
			if err != nil || len(outcomes) != 1 || !errors.Is(outcomes[0].Err, wallet.ErrUnavailable) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	t.Run("transport cause", func(t *testing.T) {
		e := newEndpoint(t)
		e.server.Close()
		outcomes, err := e.resolver.Resolve(context.Background(), e.ref.URI, e.at, []wallet.StatusQuery{{Reference: e.ref, Trust: e.trust}})
		if err != nil || len(outcomes) != 1 {
			t.Fatalf("outcomes %v, error %v", outcomes, err)
		}
		err = outcomes[0].Err
		var cause interface{ Unwrap() error }
		if !errors.Is(err, wallet.ErrUnavailable) || !errors.As(err, &cause) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("configuration", func(t *testing.T) {
		if _, err := tokenlist.New(tokenlist.Options{}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("err = %v", err)
		}
		e := newEndpoint(t)
		e.trust.err = wallet.ErrConfig
		if _, err := e.resolver.Resolve(context.Background(), e.ref.URI, e.at, []wallet.StatusQuery{{Reference: e.ref, Trust: e.trust}}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("refused configuration", func(t *testing.T) {
		e := newEndpoint(t)
		cause := fmt.Errorf("%w: %w", credential.ErrRefused, wallet.ErrConfig)
		e.trust.err = cause
		if outcomes, err := e.resolver.Resolve(context.Background(), e.ref.URI, e.at, []wallet.StatusQuery{{Reference: e.ref, Trust: e.trust}}); outcomes != nil || !errors.Is(err, wallet.ErrConfig) || !errors.Is(err, cause) {
			t.Fatalf("outcomes = %+v, err = %v; want %v", outcomes, err, cause)
		}
	})
	t.Run("refused unavailable", func(t *testing.T) {
		e := newEndpoint(t)
		cause := fmt.Errorf("%w: %w", credential.ErrRefused, wallet.ErrUnavailable)
		e.trust.err = cause
		outcomes, err := e.resolver.Resolve(t.Context(), e.ref.URI, e.at, []wallet.StatusQuery{{Reference: e.ref, Trust: e.trust}})
		if err != nil || len(outcomes) != 1 || !errors.Is(outcomes[0].Err, cause) {
			t.Fatalf("outcomes = %+v, err = %v; want query error %v", outcomes, err, cause)
		}
	})
	t.Run("uninitialized", func(t *testing.T) {
		for _, resolver := range []*tokenlist.Resolver{nil, new(tokenlist.Resolver)} {
			if _, err := resolver.Resolve(t.Context(), "", func() credential.VerificationTime { return credential.VerificationTime{} }, nil); !errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), "tokenlist: use New") {
				t.Fatalf("Resolve = %v", err)
			}
		}
	})
}

func TestTrustKeyLocator(t *testing.T) {
	e := newEndpoint(t)
	e.header["x5c"] = []string{base64.StdEncoding.EncodeToString(e.server.Certificate().Raw)}
	e.claims["extra"] = "permitted"
	e.header["extra"] = "permitted"
	if got := e.resolve(); got.Meaning != credential.MeaningValid || e.trust.issuer != "https://issuer.example" ||
		e.trust.locator.KeyID != "list-key" || len(e.trust.locator.X5C) != 1 || !bytes.Equal(e.trust.locator.X5C[0], e.server.Certificate().Raw) {
		t.Fatalf("got %+v, trust %+v", got, e.trust)
	}
}

func TestConcurrentResolve(t *testing.T) {
	e := newEndpoint(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			got, err := e.resolver.Resolve(context.Background(), e.ref.URI, e.at, []wallet.StatusQuery{{Reference: e.ref, Trust: e.trust}})
			if err != nil || len(got) != 1 || got[0].Err != nil || got[0].Check.Meaning != credential.MeaningValid {
				t.Errorf("got %+v, err %v", got, err)
			}
		})
	}
	wg.Wait()
}

func TestBatchResolvesEachTrustAndIndex(t *testing.T) {
	e := newEndpoint(t)
	e.claims["status_list"] = map[string]any{"bits": 2, "lst": compressed(t, []byte{0xc9})}
	queries := []wallet.StatusQuery{
		{Reference: e.ref, Trust: e.trust},
		{Reference: e.ref, Trust: &listTrust{err: wallet.ErrUnavailable}},
		{Reference: e.ref, Trust: &listTrust{err: credential.ErrRefused}},
		{Reference: e.ref, Trust: e.trust},
		{Reference: e.ref, Trust: e.trust},
	}
	queries[3].Reference.Index = 1
	queries[4].Reference.Index = 8
	got, err := e.resolver.Resolve(context.Background(), e.ref.URI, e.at, queries)
	if err != nil {
		t.Fatal(err)
	}
	want := []credential.Meaning{credential.MeaningRevoked, credential.MeaningUnknown, credential.MeaningListRefused, credential.MeaningSuspended, credential.MeaningListRefused}
	if len(got) != len(want) || e.requests.Load() != 1 {
		t.Fatalf("got %+v, requests %d", got, e.requests.Load())
	}
	for i, outcome := range got {
		if i == 1 {
			if !errors.Is(outcome.Err, wallet.ErrUnavailable) {
				t.Fatalf("query %d error = %v", i, outcome.Err)
			}
			continue
		}
		result := outcome.Check
		if outcome.Err != nil || result.Meaning != want[i] || !result.Reference.Equal(queries[i].Reference) || result.Final {
			t.Fatalf("query %d = %+v, want %v", i, result, want[i])
		}
	}
}

func TestQueryRefusesDifferentURI(t *testing.T) {
	e := newEndpoint(t)
	ref := e.ref
	ref.URI += "/other"
	e.claims["sub"] = ref.URI
	outcomes, err := e.resolver.Resolve(t.Context(), e.ref.URI, e.at, []wallet.StatusQuery{{Reference: ref, Trust: e.trust}})
	if err != nil || len(outcomes) != 1 || outcomes[0].Err != nil || outcomes[0].Check.Meaning != credential.MeaningListRefused {
		t.Fatalf("outcomes = %+v, error = %v", outcomes, err)
	}
}
