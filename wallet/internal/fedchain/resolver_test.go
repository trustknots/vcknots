package fedchain

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

func TestResolverBounds(t *testing.T) {
	t.Run("depth", func(t *testing.T) {
		// v -> i0 -> i1 -> anchor holds four Entities.
		g := newGenerated(t, line(2))
		r := g.resolver(t)
		r.MaxDepth = 4
		if _, err := r.ResolveTrustChains(t.Context(), g.entity("v"), federationEntityType, testNow, 0); err != nil {
			t.Fatalf("a chain of MaxDepth Entities: %v", err)
		}
		r.MaxDepth = 3
		_, err := r.ResolveTrustChains(t.Context(), g.entity("v"), federationEntityType, testNow, 0)
		requireErr(t, err, ErrUnresolved, "maximum depth")
	})

	t.Run("authority_hints", func(t *testing.T) {
		g := newGenerated(t, fanOut(3))
		r := g.resolver(t)
		r.MaxFetches, r.MaxDepth, r.MaxAuthorityHints = 1000, 3, 2
		_, err := r.ResolveTrustChains(t.Context(), g.entity("v"), federationEntityType, testNow, 0)
		requireErr(t, err, ErrUnresolved)
		requested := g.requested()
		for _, uri := range requested {
			if strings.Contains(uri, ".c") {
				t.Fatalf("a hint beyond the limit was followed: %s", uri)
			}
		}
		if len(requested) != 7 { // v, v.a, v.b, and the first two hints of each
			t.Fatalf("requests = %v", requested)
		}
	})

	t.Run("fetches", func(t *testing.T) {
		g := newGenerated(t, fanOut(3))
		r := g.resolver(t)
		r.MaxFetches = 5
		_, err := r.ResolveTrustChains(t.Context(), g.entity("v"), federationEntityType, testNow, 0)
		requireErr(t, err, ErrUnresolved, "fetch budget of 5")
		if got := len(g.requested()); got != 5 {
			t.Fatalf("%d fetches, want 5", got)
		}

		g = newGenerated(t, fanOut(12))
		_, err = g.resolver(t).ResolveTrustChains(t.Context(), g.entity("v"), federationEntityType, testNow, 0)
		requireErr(t, err, ErrUnresolved, "fetch budget")
		if got := len(g.requested()); got != DefaultMaxFetches {
			t.Fatalf("%d fetches under the default budget %d", got, DefaultMaxFetches)
		}
	})

	t.Run("duration", func(t *testing.T) {
		release := make(chan struct{})
		server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(func() { close(release) })
		r := &Resolver{HTTPClient: client, TrustAnchors: []TrustAnchor{newKey(t, "anchor-key").anchor(t, server.URL+"/anchor")}, MaxDuration: 50 * time.Millisecond}
		_, err := r.ResolveTrustChains(t.Context(), server.URL+"/v", verifierType, testNow, 0)
		requireErr(t, err, ErrUnresolved, "stopped")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want the deadline as its cause", err)
		}
	})

	t.Run("statement_bytes", func(t *testing.T) {
		h := newHierarchy(t, hierarchyOptions{})
		r := h.resolver()
		configuration, err := configurationURL(h.verifier)
		if err != nil {
			t.Fatal(err)
		}
		large := sign(t, statement{
			iss: h.verifier, sub: h.verifier, jwks: h.leafKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 600,
			hints: []string{h.intermediate}, metadata: map[string]any{verifierType: map[string]any{}}, extra: map[string]any{"pad": strings.Repeat("x", 4096)},
		}, h.leafKey, header{})
		h.serve(configuration, large)
		r.MaxStatementBytes = int64(len(large)) - 1
		_, err = r.ResolveTrustChains(t.Context(), h.verifier, verifierType, testNow, 0)
		requireErr(t, err, ErrStatementRefused)
		if !errors.Is(err, httpfetch.ErrBodyTooLarge) {
			t.Fatalf("err = %v, want the body limit as its cause", err)
		}
		r.MaxStatementBytes = int64(len(large))
		if _, err := r.ResolveTrustChains(t.Context(), h.verifier, verifierType, testNow, 0); err != nil {
			t.Fatalf("a statement of exactly MaxStatementBytes: %v", err)
		}
	})
}

func TestResolveTrustChains(t *testing.T) {
	t.Run("through an intermediate", func(t *testing.T) {
		h := newHierarchy(t, hierarchyOptions{
			leafPolicy:         map[string]any{verifierType: map[string]any{"client_name": map[string]any{"value": "Federated"}}},
			intermediatePolicy: map[string]any{verifierType: map[string]any{"logo_uri": map[string]any{"default": "logo.png"}}},
		})
		chains, err := h.resolver().ResolveTrustChains(t.Context(), h.verifier, verifierType, testNow, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := pairs(chains[0]); !reflect.DeepEqual(got, h.viaIntermediate()) {
			t.Fatalf("statements = %v", got)
		}
		metadata, err := EntityMetadata(chains[0], verifierType)
		if err != nil {
			t.Fatal(err)
		}
		requireJSON(t, metadata, `{"client_name": "Federated", "logo_uri": "logo.png"}`)
		requireFetchedOnce(t, h.requested())
	})

	t.Run("anchor itself", func(t *testing.T) {
		h := newHierarchy(t, hierarchyOptions{})
		chains, err := h.resolver().ResolveTrustChains(t.Context(), h.anchor, federationEntityType, testNow, 0)
		if err != nil || !reflect.DeepEqual(pairs(chains[0]), [][2]string{{h.anchor, h.anchor}}) {
			t.Fatalf("chains = %v, err = %v", chains, err)
		}
	})

	for _, tc := range []struct {
		name   string
		opts   hierarchyOptions
		remove bool
		want   func(*hierarchy) [][2]string
	}{
		{"shortest first", hierarchyOptions{verifierHints: bothHints, direct: true}, false, (*hierarchy).directPath},
		{"longer when the shortest is invalid", hierarchyOptions{verifierHints: bothHints, direct: true, directSignedByVerifier: true}, false, (*hierarchy).viaIntermediate},
		{"other hint when one cannot be fetched", hierarchyOptions{verifierHints: bothHints, direct: true}, true, (*hierarchy).directPath},
		{"longer when the shortest policy fails", hierarchyOptions{verifierHints: bothHints, direct: true, directPolicy: essentialName}, false, (*hierarchy).viaIntermediate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHierarchy(t, tc.opts)
			if tc.remove {
				u, err := configurationURL(h.intermediate)
				if err != nil {
					t.Fatal(err)
				}
				h.serve(u, "")
			}
			chains, err := h.resolver().ResolveTrustChains(t.Context(), h.verifier, verifierType, testNow, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := pairs(chains[0]); !reflect.DeepEqual(got, tc.want(h)) {
				t.Fatalf("statements = %v, want %v", got, tc.want(h))
			}
		})
	}

	t.Run("dense graph keeps the shortest paths and fetches each URL once", func(t *testing.T) {
		layer := func(prefix string) []string { return []string{prefix + "0", prefix + "1", prefix + "2", prefix + "3"} }
		g := newGenerated(t, func(name string) []string {
			switch {
			case name == "v":
				return layer("a")
			case strings.HasPrefix(name, "a"):
				return layer("b")
			}
			return []string{"anchor"}
		})
		r := g.resolver(t)
		r.MaxFetches = 100
		chains, err := r.ResolveTrustChains(t.Context(), g.entity("v"), federationEntityType, testNow, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(chains) != maxPathsPerEntity {
			t.Fatalf("%d chains, want %d", len(chains), maxPathsPerEntity)
		}
		requireFetchedOnce(t, g.requested())
	})

	for _, tc := range []struct {
		name     string
		opts     hierarchyOptions
		tweak    func(*hierarchy, *Resolver)
		sentinel error
		fragment string
	}{
		{"hint loop", hierarchyOptions{noAnchor: true, intermediateHints: func(h *hierarchy) []string { return []string{h.verifier} }}, nil, ErrUnresolved, "could not be resolved"},
		{"no anchor configured", hierarchyOptions{}, func(_ *hierarchy, r *Resolver) { r.TrustAnchors = nil }, errconfig.ErrConfig, "no trust anchor"},
		{"zero TrustAnchor", hierarchyOptions{}, func(_ *hierarchy, r *Resolver) { r.TrustAnchors = []TrustAnchor{{}} }, errconfig.ErrConfig, "not built by NewTrustAnchor"},
		{"policy of every chain fails", hierarchyOptions{leafPolicy: essentialName}, nil, ErrPolicy, "essential value is missing"},
		{"host refused before any fetch", hierarchyOptions{}, func(_ *hierarchy, r *Resolver) { r.AllowHost = func(string) bool { return false } }, ErrStatementRefused, `host "127.0.0.1" is not allowed`},
		{"superior without a fetch endpoint", hierarchyOptions{}, func(h *hierarchy, _ *Resolver) {
			h.serveConfiguration(t, h.intermediate, sign(t, statement{
				iss: h.intermediate, sub: h.intermediate, jwks: h.intermediateKey.jwks,
				iat: testIssuedAt, exp: testIssuedAt + 700, hints: []string{h.anchor}, metadata: map[string]any{},
			}, h.intermediateKey, header{}))
		}, ErrUnresolved, "federation_fetch_endpoint"},
		{"configuration of another entity", hierarchyOptions{}, func(h *hierarchy, _ *Resolver) {
			u, err := configurationURL(h.verifier)
			if err != nil {
				t.Fatal(err)
			}
			h.mu.Lock()
			leaf := h.responses[u]
			h.mu.Unlock()
			h.serveConfiguration(t, h.intermediate, leaf)
		}, ErrUnresolved, "subject does not match entity identifier"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHierarchy(t, tc.opts)
			r := h.resolver()
			if tc.tweak != nil {
				tc.tweak(h, r)
			}
			_, err := r.ResolveTrustChains(t.Context(), h.verifier, verifierType, testNow, 0)
			requireErr(t, err, tc.sentinel, tc.fragment)
			if (errors.Is(tc.sentinel, ErrStatementRefused) || errors.Is(tc.sentinel, errconfig.ErrConfig)) && len(h.requested()) != 0 {
				t.Fatalf("fetched before refusing: %v", h.requested())
			}
		})
	}
}

func TestResolveTrustChainsRefusals(t *testing.T) {
	t.Run("host of a hint", func(t *testing.T) {
		h := newHierarchy(t, hierarchyOptions{})
		r := h.resolver()
		var hosts []string
		r.AllowHost = func(host string) bool {
			hosts = append(hosts, host)
			return len(hosts) == 1
		}
		_, err := r.ResolveTrustChains(t.Context(), h.verifier, verifierType, testNow, 0)
		requireErr(t, err, ErrStatementRefused, "is not allowed")
		if got := h.requested(); len(got) != 1 || len(hosts) != 2 {
			t.Fatalf("requests = %v, AllowHost saw %v", got, hosts)
		}
	})

	t.Run("unsigned configuration", func(t *testing.T) {
		h := newHierarchy(t, hierarchyOptions{})
		payload, err := json.Marshal(map[string]any{"iss": h.verifier, "sub": h.verifier, "authority_hints": []string{h.intermediate}})
		if err != nil {
			t.Fatal(err)
		}
		u, err := configurationURL(h.verifier)
		if err != nil {
			t.Fatal(err)
		}
		h.serve(u, base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))+"."+base64.RawURLEncoding.EncodeToString(payload)+".")
		_, err = h.resolver().ResolveTrustChains(t.Context(), h.verifier, verifierType, testNow, 0)
		requireErr(t, err, ErrUnresolved, "algorithm not allowed")
		if got := h.requested(); len(got) != 1 {
			t.Fatalf("hints of an unsigned configuration were followed: %v", got)
		}
	})
}

func TestFetchStatement(t *testing.T) {
	serve := func(contentType, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			if _, err := w.Write([]byte(body)); err != nil {
				t.Error(err)
			}
		}
	}
	for _, tc := range []struct {
		name, want, fragment string
		handler              http.HandlerFunc
	}{
		{name: "statement", handler: serve(statementMediaType, " a.b.c\n"), want: "a.b.c"},
		{name: "media type with parameters", handler: serve("Application/Entity-Statement+JWT; charset=utf-8", "a.b.c"), want: "a.b.c"},
		{name: "redirect", handler: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.test/", http.StatusFound)
		}, fragment: "returned HTTP 302"},
		{name: "error status", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, fragment: "returned HTTP 404"},
		{name: "400", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(400) }, fragment: "returned HTTP 400"},
		{name: "499", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(499) }, fragment: "returned HTTP 499"},
		{name: "600", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(600) }, fragment: "returned HTTP 600"},
		{name: "malformed media type", handler: serve("invalid", "a.b.c"), fragment: "did not answer with"},
		{name: "JSON", handler: serve("application/json", `{"jwt":"a.b.c"}`), fragment: "did not answer with " + statementMediaType},
		{name: "media type as a prefix", handler: serve(statementMediaType+"-bad", "a.b.c"), fragment: "did not answer with"},
		{name: "empty", handler: serve(statementMediaType, " \n"), fragment: "empty statement"},
		{name: "declared length over the limit", handler: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", statementMediaType)
			w.Header().Set("Content-Length", strconv.FormatInt(DefaultMaxStatementBytes+1, 10))
			_, _ = w.Write([]byte(strings.Repeat("x", int(DefaultMaxStatementBytes+1)))) //nolint:errcheck // The client can close the connection when the size limit is reached.
		}, fragment: "exceeds the limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := fixture.NewTLSServer(t, tc.handler)
			r := &Resolver{HTTPClient: client}
			ctx, cancel := context.WithTimeout(t.Context(), DefaultMaxDuration) // ResolveTrustChains always sets one
			defer cancel()
			got, err := r.fetchStatement(ctx, server.URL+"/x")
			if tc.fragment != "" {
				requireErr(t, err, ErrStatementRefused, tc.fragment)
				if strings.Contains(err.Error(), "a.b.c") {
					t.Fatalf("error leaks the body: %v", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	t.Run("URLs", func(t *testing.T) {
		for _, tc := range []struct{ in, want string }{
			{"https://e.test", "https://e.test/.well-known/openid-federation"},
			{"https://e.test/org/", "https://e.test/org/.well-known/openid-federation"},
			{"http://e.test", ""},
			{"https://u@e.test", ""},
			{"https://e.test?q=1", ""},
			{"https://e.test#f", ""},
		} {
			got, err := configurationURL(tc.in)
			if tc.want == "" {
				requireErr(t, err, ErrStatementRefused)
			} else if got != tc.want {
				t.Errorf("configurationURL(%q) = %q, %v", tc.in, got, err)
			}
		}
		_, err := subordinateURL("https://a.test/fetch?x=1", "https://v.test/p?")
		requireErr(t, err, ErrStatementRefused, "query")
		if got, err := subordinateURL("https://a.test/fetch?x=1", "https://v.test/p"); err != nil || got != "https://a.test/fetch?x=1&sub=https%3A%2F%2Fv.test%2Fp" {
			t.Fatalf("subordinateURL = %q, %v", got, err)
		}
	})
}

func TestFetchStatementUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		cause  error
	}{
		{name: "408", status: 408},
		{name: "429", status: 429},
		{name: "500", status: 500},
		{name: "599", status: 599},
		{name: "transport", cause: io.EOF},
		{name: "timeout", cause: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if errors.Is(tc.cause, io.EOF) {
					panic(http.ErrAbortHandler)
				}
				if errors.Is(tc.cause, context.DeadlineExceeded) {
					<-r.Context().Done()
					return
				}
				w.WriteHeader(tc.status)
			}))
			client.Timeout = 100 * time.Millisecond
			r := Resolver{HTTPClient: client}
			_, err := r.fetchStatement(t.Context(), server.URL)
			requireErr(t, err, ErrFetch)
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("err = %v, want cause %v", err, tc.cause)
			}
		})
	}
}

func TestDiscoveryFetchFailures(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		branches               []string
		subordinate            bool
		wantFetch, wantRefusal bool
		wantRequests           int32
		maxFetches             int
		wantMessage            string
	}{
		{name: "denied authority hint", branches: []string{"denied"}, wantRefusal: true, wantRequests: 1},
		{name: "denied then 404", branches: []string{"denied", "404"}, wantRefusal: true, wantRequests: 2, wantMessage: "is not allowed"},
		{name: "404 then denied", branches: []string{"404", "denied"}, wantRefusal: true, wantRequests: 2, wantMessage: "returned HTTP 404"},
		{name: "denied then 500", branches: []string{"denied", "500"}, wantFetch: true, wantRequests: 2},
		{name: "500 then denied", branches: []string{"500", "denied"}, wantFetch: true, wantRequests: 2},
		{name: "404 then transport", branches: []string{"404", "transport"}, wantFetch: true, wantRequests: 3},
		{name: "unavailable only", branches: []string{"500", "500"}, wantFetch: true, wantRequests: 3},
		{name: "500 then budget ends", branches: []string{"500", "404"}, wantFetch: true, wantRequests: 2, maxFetches: 2},
		{name: "subordinate 404 then 500", branches: []string{"404", "500"}, subordinate: true, wantFetch: true, wantRequests: 5},
		{name: "subordinate 500 then 404", branches: []string{"500", "404"}, subordinate: true, wantFetch: true, wantRequests: 5},
		{name: "subordinate refusals", branches: []string{"404", "404"}, subordinate: true, wantRefusal: true, wantRequests: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := newKey(t, "key")
			var subject string
			var hints []string
			var requests, deniedRequests atomic.Int32
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if strings.HasPrefix(r.Host, "localhost:") {
					deniedRequests.Add(1)
				}
				claims := statement{iss: subject, sub: subject, jwks: key.jwks, iat: testIssuedAt, exp: testIssuedAt + 600, hints: hints}
				for i, hint := range hints {
					if !strings.HasPrefix(r.URL.Path, "/branch"+strconv.Itoa(i)+"/") {
						continue
					}
					if !tc.subordinate || strings.HasSuffix(r.URL.Path, "/fetch") {
						if tc.branches[i] == "transport" {
							panic(http.ErrAbortHandler)
						}
						status, err := strconv.Atoi(tc.branches[i])
						if err != nil {
							t.Errorf("denied host was dialled: %s", r.Host)
							status = http.StatusForbidden
						}
						w.WriteHeader(status)
						return
					}
					claims.iss, claims.sub, claims.hints = hint, hint, nil
					claims.metadata = fetchEndpointMetadata(hint + "/fetch")
				}
				w.Header().Set("Content-Type", statementMediaType)
				if _, err := io.WriteString(w, sign(t, claims, key, header{})); err != nil {
					t.Error(err)
				}
			}))
			subject = server.URL + "/verifier"
			var anchors []TrustAnchor
			for i, branch := range tc.branches {
				hint := server.URL + "/branch" + strconv.Itoa(i)
				if branch == "denied" {
					hint = strings.Replace(hint, "127.0.0.1", "localhost", 1)
				}
				hints = append(hints, hint)
				anchors = append(anchors, key.anchor(t, hint))
			}
			fixture.As[*http.Transport](client.Transport).DisableKeepAlives = true
			r := Resolver{HTTPClient: client, TrustAnchors: anchors, MaxFetches: tc.maxFetches, AllowHost: func(host string) bool { return host != "localhost" }}
			_, err := r.ResolveTrustChains(t.Context(), subject, verifierType, testNow, 0)
			if errors.Is(err, ErrFetch) != tc.wantFetch || errors.Is(err, ErrStatementRefused) != tc.wantRefusal {
				t.Fatalf("err = %v, want ErrFetch=%v, ErrStatementRefused=%v", err, tc.wantFetch, tc.wantRefusal)
			}
			if requests.Load() != tc.wantRequests || deniedRequests.Load() != 0 {
				t.Fatalf("requests = %d, want %d; denied requests = %d, want 0", requests.Load(), tc.wantRequests, deniedRequests.Load())
			}
			if tc.wantMessage != "" && !strings.Contains(err.Error(), tc.wantMessage) {
				t.Fatalf("err = %v, want first branch failure %q", err, tc.wantMessage)
			}
			if slices.Contains(tc.branches, "transport") && !errors.Is(err, io.EOF) {
				t.Fatalf("err = %v, want transport cause EOF", err)
			}
		})
	}
}

func TestDiscoveryUnavailableAndInvalidChain(t *testing.T) {
	nestedHints := func(h *hierarchy) []string { return []string{h.entity("unavailable"), h.anchor} }
	for _, tc := range []struct {
		name      string
		opts      hierarchyOptions
		outage    string
		wantFetch bool
	}{
		{"invalid candidate", hierarchyOptions{verifierHints: bothHints, direct: true, directSignedByVerifier: true}, "/intermediate", true},
		{"valid candidate", hierarchyOptions{verifierHints: bothHints, direct: true}, "/intermediate", false},
		{"nested invalid candidate", hierarchyOptions{intermediateHints: nestedHints, leafPolicy: essentialName}, "/unavailable", true},
		{"nested valid candidate", hierarchyOptions{intermediateHints: nestedHints}, "/unavailable", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHierarchy(t, tc.opts)
			statements := h.Server.Config.Handler
			h.Server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tc.outage+configurationWellKnown {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				statements.ServeHTTP(w, r)
			})
			chains, err := h.resolver().ResolveTrustChains(t.Context(), h.verifier, verifierType, testNow, 0)
			if tc.wantFetch {
				requireErr(t, err, ErrFetch, "returned HTTP 500")
			} else if err != nil || len(chains) == 0 {
				t.Fatalf("valid candidate must survive an unavailable branch: chains=%v, err=%v", chains, err)
			}
		})
	}
}

func TestDiscoveryFailureSize(t *testing.T) {
	key := newKey(t, "key")
	var base string
	var requests atomic.Int32
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSuffix(r.URL.Path, "/.well-known/openid-federation"), "/e"))
		if err != nil {
			t.Error(err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		self := base + "/e" + strconv.Itoa(n)
		next := base + "/e" + strconv.Itoa(n+1)
		claims := statement{iss: self, sub: self, jwks: key.jwks, iat: testIssuedAt, exp: testIssuedAt + 600, hints: []string{next, next, next, next}}
		w.Header().Set("Content-Type", statementMediaType)
		if _, err := io.WriteString(w, sign(t, claims, key, header{})); err != nil {
			t.Error(err)
		}
	}))
	base = server.URL
	r := Resolver{HTTPClient: client, TrustAnchors: []TrustAnchor{key.anchor(t, base+"/anchor")}}
	_, err := r.ResolveTrustChains(t.Context(), base+"/e0", verifierType, testNow, 0)
	requireErr(t, err, ErrUnresolved, "maximum depth")
	if requests.Load() != int32(DefaultMaxDepth) || len(err.Error()) > 1024 {
		t.Fatalf("requests = %d, want %d; error bytes = %d, want at most 1024", requests.Load(), DefaultMaxDepth, len(err.Error()))
	}
}

func requireFetchedOnce(t *testing.T, requested []string) {
	t.Helper()
	seen := map[string]bool{}
	for _, uri := range requested {
		if seen[uri] {
			t.Fatalf("%s fetched twice in %v", uri, requested)
		}
		seen[uri] = true
	}
}

type cancelingTransport struct {
	cancel context.CancelFunc
	err    error
}

func (c cancelingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.cancel()
	return nil, c.err
}

func TestCanceledFetchKeepsTransportCause(t *testing.T) {
	h := newHierarchy(t, hierarchyOptions{})
	r := h.resolver()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cause := errors.New("transport closed during cancellation")
	r.HTTPClient = &http.Client{Transport: cancelingTransport{cancel, cause}}
	_, err := r.ResolveTrustChains(ctx, h.verifier, verifierType, testNow, 0)
	if !errors.Is(err, ErrUnresolved) || !errors.Is(err, ErrFetch) || !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
		t.Fatalf("canceled fetch must retain ErrUnresolved, ErrFetch, context.Canceled and transport cause: %v", err)
	}
}

func TestFetchStatementConfiguration(t *testing.T) {
	r := Resolver{HTTPClient: &http.Client{}}
	_, err := r.fetchStatement(t.Context(), "https://example.com/statement")
	requireErr(t, err, errconfig.ErrConfig)
}

func TestResolveVerificationOptions(t *testing.T) {
	g := newGenerated(t, line(0))
	r := g.resolver(t)
	for _, test := range []struct {
		at   time.Time
		skew time.Duration
		want string
	}{
		{time.Time{}, 0, "verification time is required"},
		{time.Time{}, -time.Nanosecond, "verification time is required"},
		{testNow, -time.Nanosecond, "negative clock skew"},
	} {
		_, err := r.ResolveTrustChains(t.Context(), g.entity("v"), federationEntityType, test.at, test.skew)
		if got := g.requested(); len(got) != 0 {
			t.Fatalf("invalid verification options fetched %v", got)
		}
		requireErr(t, err, errconfig.ErrConfig, test.want)
	}
}
