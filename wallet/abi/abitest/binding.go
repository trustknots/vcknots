// Package abitest supplies the byte-binding contract shared by ABI bindings.
package abitest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
)

type methodFunc func(jsontext.Value) (any, error)

func hostTransport(t *testing.T, bind func(*testing.T, abi.HostFunc) abi.HostFunc, methods map[string]methodFunc) abi.HostFunc {
	t.Helper()
	return bind(t, func(_ context.Context, method string, data []byte) ([]byte, error) {
		var request struct {
			abi.Request
			RepositoryVersion *int `json:"repository_version,omitempty"`
		}
		if err := abi.Unmarshal(data, &request); err != nil {
			return nil, err
		}
		if method == "repository.capabilities" {
			return abi.Marshal(abi.Response{Output: []byte(`{"repository_version":2,"retire_holder_key":true}`)})
		}
		call, ok := methods[method]
		if !ok {
			return nil, fmt.Errorf("unexpected host method %q", method)
		}
		output, err := call(request.Input)
		response := abi.Response{Error: abi.NewError(err)}
		if err == nil {
			response.Output, err = abi.Marshal(output)
			if err != nil {
				return nil, err
			}
		}
		return abi.Marshal(response)
	})
}
func input[T any](data []byte) (T, error) { var v T; err := abi.Unmarshal(data, &v); return v, err }

// TestBinding tests port values, refusals, signing encodings and reentry through bind's byte transport.
func TestBinding(t *testing.T, bind func(t *testing.T, host abi.HostFunc) abi.HostFunc) {
	t.Helper()
	TestOpsOverHostTransport(t, bind)
	publicJSON, err := (&jose.JSONWebKey{Key: fixture.Key(t, jose.ES256).Public()}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.ParsePublicKey(publicJSON)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("signature encodings", func(t *testing.T) {
		raw := make([]byte, 64)
		raw[31] = 1
		raw[63] = 2
		der, err := asn1.Marshal(struct{ R, S *big.Int }{big.NewInt(1), big.NewInt(2)})
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range []struct {
			name, encoding string
			signature      []byte
			refused        bool
		}{
			{"raw", "raw", raw, false}, {"der", "der", der, false}, {"63 bytes", "raw", raw[:63], true}, {"65 bytes", "raw", append(bytes.Clone(raw), 0), true}, {"unknown encoding", "other", raw, true},
		} {
			t.Run(row.name, func(t *testing.T) {
				host := hostTransport(t, bind, map[string]methodFunc{"key_store.sign": func(data jsontext.Value) (any, error) {
					request, err := input[struct {
						ID        string        `json:"id"`
						Algorithm key.Algorithm `json:"algorithm"`
						Message   []byte        `json:"message"`
					}](data)
					if err != nil {
						return nil, err
					}
					if request.ID != "holder" || request.Algorithm != key.AlgorithmES256 || !bytes.Equal(request.Message, []byte{0, 255}) {
						return nil, fmt.Errorf("sign request changed: %+v", request)
					}
					return struct {
						Signature []byte `json:"signature"`
						Encoding  string `json:"encoding"`
					}{row.signature, row.encoding}, nil
				}})
				got, err := abi.NewKeyStore(host).Sign(t.Context(), "holder", key.AlgorithmES256, []byte{0, 255})
				if row.refused {
					if err == nil {
						t.Fatal("invalid signature accepted")
					}
				} else if err != nil || !bytes.Equal(got, raw) {
					t.Fatalf("normalized signature %x, %v", got, err)
				}
			})
		}
	})
	t.Run("public errors", func(t *testing.T) {
		chains := []error{fmt.Errorf("front: %w: %w", credential.ErrRefused, credential.ErrExpired), credential.ErrExpired, fmt.Errorf("translated: %w", wallet.ErrConfig), fmt.Errorf("nested: %w", fmt.Errorf("translated: %w: %w", credential.ErrRefused, wallet.ErrConfig)), fmt.Errorf("joined: %w %w", key.ErrCancelled, wallet.ErrUnavailable)}
		for _, entry := range abi.ErrorCodes() {
			if entry.Sentinel != nil {
				chains = append(chains, entry.Sentinel)
			}
		}
		for _, cause := range chains {
			host := hostTransport(t, bind, map[string]methodFunc{"key_store.sign": func(jsontext.Value) (any, error) { return nil, cause }})
			_, got := abi.NewKeyStore(host).Sign(t.Context(), "holder", key.AlgorithmES256, []byte("message"))
			invalid := errors.Is(cause, wallet.ErrConfig) || errors.Is(cause, abi.ErrReference)
			if invalid {
				if errors.Is(got, wallet.ErrConfig) || errors.Is(got, abi.ErrReference) || !reflect.DeepEqual(abi.NewError(got).Codes, []string{"internal"}) {
					t.Errorf("non-port refusal escaped as a public sentinel: %v", got)
				}
				continue
			}
			for _, entry := range abi.ErrorCodes() {
				if entry.Sentinel != nil && errors.Is(got, entry.Sentinel) != errors.Is(cause, entry.Sentinel) {
					t.Errorf("%v round trip lost %s: %v", cause, entry.Code, got)
				}
			}
			if !reflect.DeepEqual(abi.NewError(got).Codes, abi.NewError(cause).Codes) {
				t.Errorf("error order changed: %v -> %v", abi.NewError(cause).Codes, abi.NewError(got).Codes)
			}
		}
	})
	t.Run("storage refusals", func(t *testing.T) {
		version := uint64(17)
		host := hostTransport(t, bind, map[string]methodFunc{
			"repository.put": func(data jsontext.Value) (any, error) {
				request, err := input[struct {
					Record credential.Record `json:"record"`
					Expect uint64            `json:"expect"`
				}](data)
				if err != nil {
					return nil, err
				}
				if request.Expect != version {
					return nil, wallet.ErrConflict
				}
				version++
				return version, nil
			},
			"repository.delete_grant": func(data jsontext.Value) (any, error) {
				request, err := input[struct {
					Dataset credential.DatasetID `json:"dataset"`
					Expect  uint64               `json:"expect"`
				}](data)
				if err != nil {
					return nil, err
				}
				if request.Dataset != "dataset" {
					return nil, fmt.Errorf("dataset changed")
				}
				return struct{}{}, nil
			},
		})
		record := credential.Record{Schema: credential.RecordSchema, Raw: []byte("raw"), Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}
		repo := abi.NewRepository(host)
		if v, err := repo.Put(t.Context(), record, 17); err != nil || v != 18 {
			t.Fatalf("Put=%d,%v", v, err)
		}
		if _, err := repo.Put(t.Context(), record, 0); !errors.Is(err, wallet.ErrConflict) {
			t.Fatalf("stale Put=%v", err)
		}
		for range 2 {
			if err := repo.DeleteGrant(t.Context(), "dataset", 0); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("attestations and resolution", func(t *testing.T) {
		host := hostTransport(t, bind, map[string]methodFunc{
			"key_attester.attest": func(data jsontext.Value) (any, error) {
				r, err := input[oid4vci.KeyAttestationRequest](data)
				if err != nil {
					return nil, err
				}
				if len(r.Keys) != 1 || !bytes.Equal(r.Keys[0].JWK(), public.JWK()) {
					return nil, fmt.Errorf("keys changed")
				}
				return struct {
					JWT string `json:"jwt"`
				}{r.Nonce + ":" + r.Audience}, nil
			},
			"wallet_attester.attest": func(data jsontext.Value) (any, error) {
				r, err := input[struct {
					InstanceKey         key.PublicKey `json:"instance_key"`
					AuthorizationServer string        `json:"authorization_server"`
				}](data)
				if err != nil {
					return nil, err
				}
				if !bytes.Equal(r.InstanceKey.JWK(), public.JWK()) {
					return nil, fmt.Errorf("instance key changed")
				}
				return struct {
					JWT      string `json:"jwt"`
					ClientID string `json:"client_id"`
				}{"jwt", r.AuthorizationServer}, nil
			},
			"roots_of_trust.roots": func(data jsontext.Value) (any, error) {
				purpose, err := input[credential.TrustPurpose](data)
				if err != nil {
					return nil, err
				}
				if purpose == credential.TrustPurposeVerifiers {
					return []credential.RootOfTrust{{Attester: &credential.VerifierAttester{Issuer: "https://attester.example", JWKS: []byte(`{"keys":[]}`)}}}, nil
				}
				if purpose != credential.TrustPurposeIssuerKeys {
					return nil, fmt.Errorf("purpose changed")
				}
				return []credential.RootOfTrust{{Certificate: []byte{0, 255}, Lists: []string{"list"}}}, nil
			},
			"type_metadata.fetch": func(data jsontext.Value) (any, error) {
				uri, err := input[string](data)
				if err != nil {
					return nil, err
				}
				return []byte(`{"vct":"` + uri + `"}`), nil
			},
		})
		jwt, err := abi.NewKeyAttester(host).Attest(t.Context(), oid4vci.KeyAttestationRequest{Keys: []key.PublicKey{public}, Nonce: "nonce", Audience: "issuer"})
		if err != nil || jwt != "nonce:issuer" {
			t.Fatalf("key attestation %q,%v", jwt, err)
		}
		jwt, clientID, err := abi.NewWalletAttester(host).Attest(t.Context(), public, "https://as.example")
		if err != nil || jwt != "jwt" || clientID != "https://as.example" {
			t.Fatalf("wallet attestation %q,%q,%v", jwt, clientID, err)
		}
		roots, err := abi.NewRootsOfTrust(host).Roots(t.Context(), credential.TrustPurposeIssuerKeys)
		if err != nil || len(roots) != 1 || !bytes.Equal(roots[0].Certificate, []byte{0, 255}) || !slices.Equal(roots[0].Lists, []string{"list"}) {
			t.Fatalf("roots %+v,%v", roots, err)
		}
		roots, err = abi.NewRootsOfTrust(host).Roots(t.Context(), credential.TrustPurposeVerifiers)
		if err != nil || len(roots) != 1 || roots[0].Attester == nil || roots[0].Attester.Issuer != "https://attester.example" || string(roots[0].Attester.JWKS) != `{"keys":[]}` {
			t.Fatalf("attester root changed: %+v,%v", roots, err)
		}
		metadata, err := abi.NewTypeMetadata(host).Fetch(t.Context(), "urn:example")
		if err != nil || string(metadata) != `{"vct":"urn:example"}` {
			t.Fatalf("metadata %q,%v", metadata, err)
		}
	})
	t.Run("HTTP and logs", func(t *testing.T) {
		var logged jsontext.Value
		host := hostTransport(t, bind, map[string]methodFunc{
			"http.round_trip": func(data jsontext.Value) (any, error) {
				r, err := input[struct {
					Method string      `json:"method"`
					URL    string      `json:"url"`
					Header http.Header `json:"header"`
					Body   []byte      `json:"body"`
				}](data)
				if err != nil {
					return nil, err
				}
				if r.Method != "POST" || r.Header.Get("X-Test") != "header" {
					return nil, fmt.Errorf("HTTP request changed")
				}
				return struct {
					StatusCode int         `json:"status_code"`
					Header     http.Header `json:"header"`
					Body       []byte      `json:"body"`
				}{201, http.Header{"x-request-url": {r.URL}}, append([]byte("received:"), r.Body...)}, nil
			},
			"log.handle": func(data jsontext.Value) (any, error) { logged = bytes.Clone(data); return struct{}{}, nil },
		})
		request, err := http.NewRequestWithContext(t.Context(), "POST", "https://example.test/path", strings.NewReader("body"))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("X-Test", "header")
		response, err := abi.NewRoundTripper(host).RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		if closeErr := response.Body.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil || response.StatusCode != 201 || string(body) != "received:body" || response.Header.Get("X-Request-Url") != request.URL.String() {
			t.Fatalf("HTTP response %+v,%q,%v", response, body, err)
		}
		handler := abi.NewLogSink(host).WithAttrs([]slog.Attr{slog.String("bound", "first")}).WithGroup("request")
		record := slog.NewRecord(fixture.Now, slog.LevelWarn, "message", 0)
		record.AddAttrs(slog.String("empty", ""), slog.Int("count", 3))
		if err := handler.Handle(t.Context(), record); err != nil {
			t.Fatal(err)
		}
		var value map[string]any
		if err := abi.Unmarshal(logged, &value); err != nil {
			t.Fatal(err)
		}
		if value["level"] != "WARN" || value["message"] != "message" || !bytes.Contains(logged, []byte(`"bound"`)) || !bytes.Contains(logged, []byte(`"request"`)) || !bytes.Contains(logged, []byte(`"value":""`)) {
			t.Fatalf("log fields lost: %s", logged)
		}
	})
	t.Run("log attribute values", func(t *testing.T) {
		for _, row := range []struct {
			name      string
			attribute slog.Attr
			want      any
		}{
			{"error", slog.Any("error", errors.New("disconnected")), "disconnected"},
			{"duration", slog.Duration("elapsed", 1500*time.Millisecond), float64(1500000000)},
			{"time", slog.Time("at", fixture.Now), fixture.Now.Format(time.RFC3339Nano)},
			{"boolean", slog.Bool("ok", true), true},
			{"integer", slog.Int64("count", -3), float64(-3)},
			{"unsigned", slog.Uint64("size", 7), float64(7)},
			{"float", slog.Float64("ratio", 0.5), 0.5},
			{"NaN", slog.Float64("ratio", math.NaN()), "NaN"},
			{"infinity", slog.Float64("ratio", math.Inf(1)), "+Inf"},
			{"arbitrary", slog.Any("value", struct{ OK bool }{true}), "{true}"},
		} {
			t.Run(row.name, func(t *testing.T) {
				var logged jsontext.Value
				host := hostTransport(t, bind, map[string]methodFunc{
					"log.handle": func(data jsontext.Value) (any, error) { logged = bytes.Clone(data); return struct{}{}, nil },
				})
				record := slog.NewRecord(fixture.Now, slog.LevelError, "failed", 0)
				record.AddAttrs(row.attribute)
				if err := abi.NewLogSink(host).Handle(t.Context(), record); err != nil {
					t.Fatal(err)
				}
				var value struct {
					Time       time.Time `json:"time"`
					Level      string    `json:"level"`
					Message    string    `json:"message"`
					Attributes []struct {
						Key   string `json:"key"`
						Value any    `json:"value"`
					} `json:"attributes"`
				}
				if err := abi.Unmarshal(logged, &value); err != nil {
					t.Fatal(err)
				}
				if len(value.Attributes) != 1 || value.Attributes[0].Key != row.attribute.Key || value.Attributes[0].Value != row.want {
					t.Fatalf("log attribute value changed: %s", logged)
				}
			})
		}
	})
	for _, row := range []struct {
		method string
		call   func(context.Context, abi.HostFunc) error
	}{
		{"repository.list", func(ctx context.Context, host abi.HostFunc) error {
			_, err := abi.NewRepository(host).List(ctx)
			return err
		}},
		{"key_store.algorithms", func(ctx context.Context, host abi.HostFunc) error {
			_, err := abi.NewKeyStore(host).Algorithms(ctx)
			return err
		}},
		{"key_attester.attest", func(ctx context.Context, host abi.HostFunc) error {
			_, err := abi.NewKeyAttester(host).Attest(ctx, oid4vci.KeyAttestationRequest{})
			return err
		}},
	} {
		t.Run("in-flight cancellation without deadline/"+row.method, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			host := bind(t, func(ctx context.Context, method string, data []byte) ([]byte, error) {
				if method == "repository.capabilities" {
					return abi.Marshal(abi.Response{Output: []byte(`{"repository_version":2,"retire_holder_key":true}`)})
				}
				calls++
				var request abi.RepositoryRequest
				if err := abi.Unmarshal(data, &request); err != nil {
					return nil, err
				}
				if method != row.method || request.DeadlineMS != 0 {
					return nil, fmt.Errorf("unexpected cancellation call %s: %+v", method, request)
				}
				cancel()
				select {
				case <-ctx.Done():
					return nil, fmt.Errorf("host stopped: %w", ctx.Err())
				case <-time.After(2 * time.Second):
					return nil, fmt.Errorf("host did not receive cancellation")
				}
			})
			var inFlightCodes []string
			for _, phase := range []string{"in-flight", "pre-call"} {
				err := row.call(ctx, host)
				method := row.method
				if phase == "pre-call" && method == "repository.list" {
					method = "repository.capabilities"
				}
				if calls != 1 || !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), method) {
					t.Fatalf("%s cancellation=%v; host calls=%d", phase, err, calls)
				}
				codes := abi.NewError(err).Codes
				if row.method == "repository.list" && (!errors.Is(err, wallet.ErrUnavailable) || !slices.Equal(codes, []string{"unavailable", "call_cancelled"})) {
					t.Fatalf("%s repository cancellation=%v, codes=%v", phase, err, codes)
				}
				if phase == "in-flight" {
					inFlightCodes = codes
				} else if !slices.Equal(codes, inFlightCodes) {
					t.Fatalf("cancellation codes changed from %v to %v", inFlightCodes, codes)
				}
			}
		})
	}
	t.Run("deadline-free calls", func(t *testing.T) {
		host := bind(t, func(_ context.Context, method string, data []byte) ([]byte, error) {
			fields, err := input[map[string]jsontext.Value](data)
			if err != nil {
				return nil, err
			}
			if deadline, ok := fields["deadline_ms"]; ok {
				return nil, fmt.Errorf("deadline-free call sent deadline_ms: %s", deadline)
			}
			if method == "repository.capabilities" {
				return abi.Marshal(abi.Response{Output: []byte(`{"repository_version":2,"retire_holder_key":true}`)})
			}
			return abi.Marshal(abi.Response{Output: []byte(`{}`)})
		})
		if err := abi.NewRepository(host).DeleteGrant(context.Background(), "dataset", 0); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("deadline and callback reentry", func(t *testing.T) {
		deadline := time.Now().Add(time.Minute)
		ctx, cancel := context.WithDeadline(t.Context(), deadline)
		defer cancel()
		var proxy wallet.Repository
		host := bind(t, func(_ context.Context, method string, data []byte) ([]byte, error) {
			var request abi.RepositoryRequest
			if err := abi.Unmarshal(data, &request); err != nil {
				return nil, err
			}
			if request.DeadlineMS != deadline.UnixMilli() {
				return nil, fmt.Errorf("deadline lost")
			}
			if method == "repository.capabilities" {
				return abi.Marshal(abi.Response{Output: []byte(`{"repository_version":2,"retire_holder_key":true}`)})
			}
			if method == "repository.add" {
				if err := proxy.DeleteGrant(ctx, "callback", 0); err != nil {
					return nil, err
				}
				return abi.Marshal(abi.Response{Output: []byte(`0`)})
			}
			return abi.Marshal(abi.Response{Output: []byte(`{}`)})
		})
		proxy = abi.NewRepository(host)
		done := make(chan error, 1)
		go func() { done <- func() error { _, err := proxy.Add(ctx, nil, wallet.GrantWrite{}, ""); return err }() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("binding held a lock across a host callback")
		}
	})
}

// TestRefreshRepository tests shared grant CAS and Add versions through the byte transport.
func TestRefreshRepository(t *testing.T, bind func(*testing.T, abi.HostFunc) abi.HostFunc, repository wallet.Repository) {
	t.Helper()
	loseEndReply, loseAckReply := false, false
	host := bind(t, func(ctx context.Context, method string, raw []byte) ([]byte, error) {
		var request abi.RepositoryRequest
		if err := abi.Unmarshal(raw, &request); err != nil {
			return nil, err
		}
		if err := abi.ValidateRepositoryRequest(method, request); err != nil {
			return nil, err
		}
		out, err := repositoryOutput(ctx, repository, method, request.Input)
		if err == nil && (method == "repository.put_issuance_end" && loseEndReply || method == "repository.delete_issuance_keys" && loseAckReply) {
			loseEndReply, loseAckReply = false, false
			return abi.Marshal(abi.Response{Error: abi.NewError(wallet.ErrUnavailable)})
		}

		response := abi.Response{Error: abi.NewError(err)}
		if err == nil {
			response.Output, err = abi.Marshal(out)
			if err != nil {
				return nil, err
			}
		}
		return abi.Marshal(response)
	})
	proxy := abi.NewRepository(host)
	a := credential.Record{Schema: credential.RecordSchema, Raw: []byte("a"), Dataset: "a", Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}
	b := a
	b.Raw = []byte("b")
	b.Dataset = "b"
	first, err := proxy.Add(t.Context(), []credential.Record{a}, wallet.GrantWrite{ID: "shared", KeyID: "dpop", Value: []byte("original")}, "")
	if err != nil || first == 0 {
		t.Fatal("creation version", err)
	}
	joined, err := proxy.Add(t.Context(), []credential.Record{b}, wallet.GrantWrite{ID: "shared", KeyID: "dpop", JoinVersion: first, Value: []byte("ignored")}, "")
	if err != nil || joined != first {
		t.Fatal("join version", err)
	}
	version, err := proxy.PutGrant(t.Context(), wallet.GrantUpdate{ID: "shared", Expect: first, ExpectDatasets: []credential.DatasetID{"a", "b"}, Value: []byte("rotated")})
	if err != nil || version <= first {
		t.Fatal("complete membership CAS", err)
	}
	for _, dataset := range []credential.DatasetID{"a", "b"} {
		grant, ok, err := proxy.LookupGrant(t.Context(), dataset)
		if err != nil || !ok || grant.Version != version || grant.KeyID != "dpop" || !bytes.Equal(grant.Value, []byte("rotated")) || !slices.Equal(grant.Datasets, []credential.DatasetID{"a", "b"}) {
			t.Fatal("shared rotation roundtrip", err)
		}
	}
	fresh := a
	fresh.Raw = []byte("fresh")
	admitted, err := proxy.Add(t.Context(), []credential.Record{fresh}, wallet.GrantWrite{ID: "shared", Expect: version, ReferenceOnly: true}, "")
	if err != nil || admitted != version {
		t.Fatal("reference-only result", err)
	}
	_, err = proxy.PutGrant(t.Context(), wallet.GrantUpdate{ID: "shared", Expect: version, ExpectDatasets: []credential.DatasetID{"a"}, Value: []byte("partial")})
	if !errors.Is(err, wallet.ErrConflict) {
		t.Fatal("subset CAS admitted", err)
	}

	is, err := issuance.Begin(issuance.ID(t.Name()+"-terminal"), "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := is.Policy().Digest()
	if err != nil {
		t.Fatal(err)
	}
	terminalRecord := a
	terminalRecord.Raw = []byte("terminal-wire-record")
	terminalRecord.Dataset = is.Dataset("")
	terminalRecord.PolicyDigest = digest
	rec := is.Record()
	sum := sha256.Sum256(terminalRecord.Raw)
	credentialID := credential.ID(base64.RawURLEncoding.EncodeToString(sum[:]))
	rec.Issued = []issuance.IssuedCredential{{ID: credentialID, PolicyDigest: digest}}
	if _, err := proxy.Add(t.Context(), []credential.Record{terminalRecord}, wallet.GrantWrite{ID: string(is.ID()), KeyID: "terminal-grant", Value: []byte("retire")}, is.ID()); err != nil {
		t.Fatal(err)
	}
	end, err := proxy.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true})
	if err != nil || !end.NewDecision || end.State != issuance.StateFailed || len(end.GrantKeys) != 1 {
		t.Fatal("terminal byte round trip", end, err)
	}
	if _, err := proxy.Add(t.Context(), nil, wallet.GrantWrite{}, is.ID()); !errors.Is(err, issuance.ErrTransition) {
		t.Fatal("byte boundary lost empty Add fence", err)
	}
	if _, err := proxy.Get(t.Context(), credentialID); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatal("terminal record removal was not committed", err)
	}
	observed, err := proxy.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeReconcile})
	if !errors.Is(err, issuance.ErrTransition) || observed.Mode != issuance.EndModeFail || observed.NewDecision {
		t.Fatal("trusted transition output lost", observed, err)
	}
	if err := proxy.DeleteIssuanceKeys(t.Context(), wallet.IssuanceKeys{ID: is.ID(), GrantKeys: end.GrantKeys}); err != nil {
		t.Fatal(err)
	}
	observed, ok, err := proxy.LookupIssuanceEnd(t.Context(), is.ID())
	if err != nil || !ok || observed.NewDecision || len(observed.GrantKeys) != 0 {
		t.Fatal("terminal acknowledgment round trip", observed, ok, err)
	}
	lost, err := issuance.Begin(issuance.ID(t.Name()+"-lost-terminal"), "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	lostRecord := lost.Record()
	loseEndReply = true
	if unknown, err := proxy.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: lostRecord, Mode: issuance.EndModeFail, HasCause: true}); !errors.Is(err, wallet.ErrUnavailable) || unknown.ID != "" {
		t.Fatal("unknown decision reply became trusted", unknown, err)
	}
	clean, ok, err := proxy.LookupIssuanceEnd(t.Context(), lost.ID())
	if err != nil || !ok || clean.NewDecision || clean.State != issuance.StateFailed {
		t.Fatal("lost decision was not committed", clean, err)
	}
	if retry, err := proxy.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: lostRecord, Mode: issuance.EndModeFail, HasCause: true}); !errors.Is(err, issuance.ErrTransition) || retry.NewDecision || retry.ID != lost.ID() {
		t.Fatal("lost reply replayed fresh decision", retry, err)
	}
	loseAckReply = true
	if err := proxy.DeleteIssuanceKeys(t.Context(), wallet.IssuanceKeys{ID: lost.ID()}); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal("lost ack reply became success", err)
	}
	clean, ok, err = proxy.LookupIssuanceEnd(t.Context(), lost.ID())
	if err != nil || !ok || len(clean.HolderKeys)+len(clean.GrantKeys) != 0 {
		t.Fatal("lost acknowledgment cannot reconcile", clean, err)
	}
}

func repositoryOutput(ctx context.Context, repo wallet.Repository, method string, data []byte) (any, error) {
	switch method {
	case "repository.capabilities":
		return struct {
			RepositoryVersion int  `json:"repository_version"`
			RetireHolderKey   bool `json:"retire_holder_key"`
		}{2, true}, nil
	case "repository.list":
		return repo.List(ctx)
	case "repository.get":
		r, err := input[struct {
			ID credential.ID `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return repo.Get(ctx, r.ID)
	case "repository.add":
		r, err := input[struct {
			Records    []credential.Record `json:"records"`
			Grant      wallet.GrantWrite   `json:"grant"`
			IssuanceID issuance.ID         `json:"issuance_id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return repo.Add(ctx, r.Records, r.Grant, r.IssuanceID)
	case "repository.put":
		r, err := input[struct {
			Record credential.Record `json:"record"`
			Expect uint64            `json:"expect"`
		}](data)
		if err != nil {
			return nil, err
		}
		return repo.Put(ctx, r.Record, r.Expect)
	case "repository.delete":
		r, err := input[struct {
			ID              credential.ID `json:"id"`
			AddedVersion    uint64        `json:"added_version"`
			RetireHolderKey bool          `json:"retire_holder_key,omitempty"`
		}](data)
		if err != nil {
			return nil, err
		}
		if r.RetireHolderKey {
			return struct{}{}, repo.RetireCredential(ctx, r.ID, r.AddedVersion)
		}
		return struct{}{}, repo.Delete(ctx, r.ID, r.AddedVersion)
	case "repository.put_grant":
		r, err := input[wallet.GrantUpdate](data)
		if err != nil {
			return nil, err
		}
		return repo.PutGrant(ctx, r)
	case "repository.lookup_grant":
		r, err := input[struct {
			Dataset credential.DatasetID `json:"dataset"`
		}](data)
		if err != nil {
			return nil, err
		}
		grant, ok, err := repo.LookupGrant(ctx, r.Dataset)
		return struct {
			Grant wallet.Grant `json:"grant"`
			OK    bool         `json:"ok"`
		}{grant, ok}, err
	case "repository.delete_grant":
		r, err := input[struct {
			Dataset credential.DatasetID `json:"dataset"`
			Expect  uint64               `json:"expect"`
		}](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, repo.DeleteGrant(ctx, r.Dataset, r.Expect)
	case "repository.list_grant_keys":
		return repo.ListGrantKeys(ctx)
	case "repository.delete_grant_key":
		r, err := input[struct {
			ID string `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, repo.DeleteGrantKey(ctx, r.ID)
	case "repository.put_issuance_end":
		r, err := input[wallet.IssuanceEndRequest](data)
		if err != nil {
			return nil, err
		}
		end, err := repo.PutIssuanceEnd(ctx, r)
		transition := errors.Is(err, issuance.ErrTransition) && end.ID != ""
		if err != nil && !transition {
			return nil, err
		}
		return struct {
			End        wallet.IssuanceEnd `json:"end"`
			Transition bool               `json:"transition"`
		}{end, transition}, nil
	case "repository.lookup_issuance_end":
		r, err := input[struct {
			ID issuance.ID `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		end, ok, err := repo.LookupIssuanceEnd(ctx, r.ID)
		var result *wallet.IssuanceEnd
		if ok {
			result = &end
		}
		return struct {
			End *wallet.IssuanceEnd `json:"end"`
			OK  bool                `json:"ok"`
		}{result, ok}, err
	case "repository.delete_issuance_keys":
		r, err := input[wallet.IssuanceKeys](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, repo.DeleteIssuanceKeys(ctx, r)
	default:
		return nil, fmt.Errorf("unknown repository method %s", method)
	}
}
