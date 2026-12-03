package abitest

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
)

// OpBindingFunc constructs a binding with the supplied host registrations.
type OpBindingFunc func(t *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc

// TestOps tests wallet operations and callback reentry through wallet_call.
func TestOps(t *testing.T, bind OpBindingFunc) {
	t.Helper()
	for _, algorithms := range [][]string{nil, {"sha-256"}} {
		t.Run(fmt.Sprintf("TestOpenUsesRegisteredPorts/transaction algorithms %v", algorithms), func(t *testing.T) {
			h := newOpHost(t)
			call := bind(t, map[string]abi.HostFunc{"host": h.host})
			invoke := func(ref uint64, op string, in any) ([]jsontext.Value, error) {
				input, err := abi.Marshal(in)
				if err != nil {
					return nil, err
				}
				req, err := abi.Marshal(abi.Request{Input: input})
				if err != nil {
					return nil, err
				}
				data, err := call(func() context.Context {
					if op == "release" {
						return context.Background()
					}
					return t.Context()
				}(), ref, op, req)
				if err != nil {
					return nil, err
				}
				var response struct {
					Output []jsontext.Value `json:"output"`
					Error  *abi.Error       `json:"error"`
				}
				if err := abi.Unmarshal(data, &response); err != nil {
					return nil, fmt.Errorf("%s: %w", op, err)
				}
				if response.Error != nil {
					return response.Output, response.Error
				}
				return response.Output, nil
			}
			must := func(ref uint64, op string, in any) []jsontext.Value {
				t.Helper()
				out, err := invoke(ref, op, in)
				if err != nil {
					t.Fatalf("%s: %v", op, err)
				}
				return out
			}
			handle := func(values []jsontext.Value) uint64 {
				t.Helper()
				if len(values) == 0 {
					t.Fatal("missing handle output")
				}
				var ref uint64
				if err := abi.Unmarshal(values[0], &ref); err != nil || ref == 0 {
					t.Fatalf("handle %s: %v", values[0], err)
				}
				return ref
			}

			raw, err := call(t.Context(), 0, "open", []byte(`{"deadline_ms":1,"input":{}}`))
			if err != nil {
				t.Fatal(err)
			}
			var expired struct {
				Output []any      `json:"output"`
				Error  *abi.Error `json:"error"`
			}
			if err := abi.Unmarshal(raw, &expired); err != nil || expired.Error == nil || !errors.Is(expired.Error, context.DeadlineExceeded) || errors.Is(expired.Error, key.ErrCancelled) {
				t.Fatalf("expired call: %s, %v", raw, err)
			}
			empty := struct{}{}
			open := map[string]any{"repository_version": 2, "ports": map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host", "wallet_attester": "host", "key_attester": "host", "type_metadata": "host", "log": "host"}, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host", "transaction_data_hash_algorithms": algorithms}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}

			_, unknownErr := invoke(0, "open", map[string]any{"repository_version": 2, "ports": map[string]string{"repository": "unregistered", "keys": "host", "http": "host"}})
			var unknown *abi.Error
			if !errors.As(unknownErr, &unknown) || !slices.Equal(unknown.Codes, []string{"config"}) {
				t.Fatalf("unregistered port classification = %v", unknownErr)
			}
			walletRef := handle(must(0, "open", open))
			t.Cleanup(func() {
				if _, err := invoke(walletRef, "release", empty); err != nil {
					t.Error(err)
				}
			})
			if _, err := invoke(0, "open", open); !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("second open: %v", err)
			}
			{
				event := must(walletRef, "credentials.import", map[string]any{"raw": h.raw("Ada", ""), "format": "dc+sd-jwt"})
				var stored credential.StorageEvent
				if err := abi.Unmarshal(event[0], &stored); err != nil {
					t.Fatal(err)
				}
				got := must(walletRef, "credentials.get", map[string]any{"id": stored.ID})
				var view struct {
					ID      credential.ID               `json:"id"`
					Record  credential.Record           `json:"record"`
					Parsed  credential.ParsedCredential `json:"parsed"`
					Display []credential.Display        `json:"display"`
				}
				if err := abi.Unmarshal(got[0], &view); err != nil || view.ID != stored.ID || view.Parsed.Claims["name"] != "Ada" {
					t.Fatalf("credential view %+v: %v", view, err)
				}
				must(walletRef, "credentials.list", empty)
				must(walletRef, "credentials.registry_entries", map[string]any{"locales": []string{"en"}})
				must(walletRef, "credentials.refresh_status", empty)
				must(walletRef, "credentials.receive", map[string]any{"raw": h.raw("Grace", ""), "format": "dc+sd-jwt", "expectation": credential.Expectation{Dataset: "received"}})
				must(walletRef, "credentials.delete", map[string]any{"id": stored.ID})
				for _, method := range []string{"repository.add", "repository.get", "repository.list", "repository.delete", "format.parse", "format.verify_proof", "roots_of_trust.roots"} {
					if h.calls[method] == 0 {
						t.Errorf("registered port not reached: %s", method)
					}
				}
			}
			issuanceRef := handle(must(walletRef, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
			refsJSON := must(walletRef, "issuances.bind_keys", map[string]any{"issuance": issuanceRef, "spec": key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}})
			var refs []key.Ref
			if err := abi.Unmarshal(refsJSON[0], &refs); err != nil {
				t.Fatal(err)
			}
			received := must(walletRef, "issuances.receive_issued_batch", map[string]any{"issuance": issuanceRef, "batch": wallet.Batch{Format: "dc+sd-jwt", CredentialIdentifier: "dataset", Credentials: [][]byte{h.raw("Bound", refs[0].ID)}, Grant: []byte("refresh"), GrantID: "grant", ConfigurationID: "degree"}})
			var batchResult wallet.BatchResult
			if len(received) != 1 {
				t.Fatalf("Receive result count: %d", len(received))
			}
			if err := abi.Unmarshal(received[0], &batchResult); err != nil || len(batchResult.Events) != 1 {
				t.Fatalf("received %s: %v", received[0], err)
			}
			if _, err := invoke(walletRef, "issuances.complete", map[string]any{"issuance": issuanceRef}); !errors.Is(err, issuance.ErrTransition) {
				t.Fatalf("completed issuance: %v", err)
			}
			stored := batchResult.Events
			admitted := batchResult.GrantVersion
			if admitted == 0 {
				t.Fatal("known Add version missing")
			}
			captured := must(walletRef, "issuances.begin_refresh", map[string]any{"dataset": stored[0].Dataset})
			refresh := handle(captured)
			var original wallet.RefreshGrant
			if err := abi.Unmarshal(captured[1], &original); err != nil || original.Grant.Version != admitted || len(original.Datasets) != 1 {
				t.Fatal("capture tuple lost original identity", err)
			}
			update := wallet.GrantUpdate{ID: original.Grant.ID, Expect: original.Grant.Version, ExpectDatasets: original.Grant.Datasets, Value: []byte("rotated")}
			rotated := must(walletRef, "issuances.put_refresh_grant", map[string]any{"issuance": refresh, "update": update})
			var version uint64
			if err := abi.Unmarshal(rotated[0], &version); err != nil || version <= admitted {
				t.Fatal("rotation version lost", err)
			}
			lookup := must(walletRef, "issuances.lookup_refresh_grant", map[string]any{"dataset": stored[0].Dataset})
			var current wallet.Grant
			var live bool
			if err := abi.Unmarshal(lookup[0], &current); err != nil {
				t.Fatal(err)
			}
			if err := abi.Unmarshal(lookup[1], &live); err != nil || !live || current.Version != version || !bytes.Equal(current.Value, update.Value) {
				t.Fatal("current grant tuple lost", err)
			}

			must(walletRef, "issuances.delete_refresh_grant", map[string]any{"issuance": refresh})
			must(walletRef, "issuances.fail", map[string]any{"issuance": refresh, "reason": abi.NewError(credential.ErrExpired)})
			partial := handle(must(walletRef, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
			keys := must(walletRef, "issuances.bind_keys", map[string]any{"issuance": partial, "spec": key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding}})
			if err := abi.Unmarshal(keys[0], &refs); err != nil {
				t.Fatal(err)
			}
			h.deleteError = wallet.ErrUnavailable
			result, receiveErr := invoke(walletRef, "issuances.receive_issued_batch", map[string]any{"issuance": partial, "batch": wallet.Batch{Format: "dc+sd-jwt", CredentialIdentifier: "partial", Credentials: [][]byte{h.raw("Partial", refs[0].ID)}, Grant: []byte("partial-grant"), GrantID: "partial-grant", ConfigurationID: "degree"}})
			h.deleteError = nil
			if !errors.Is(receiveErr, wallet.ErrUnavailable) || len(result) != 1 {
				t.Fatalf("result with cleanup error: %v", receiveErr)
			}
			if err := abi.Unmarshal(result[0], &batchResult); err != nil || batchResult.GrantVersion == 0 {
				t.Fatal("cleanup error erased known Add version", err)
			}
			deferred := handle(must(walletRef, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
			must(walletRef, "issuances.defer", map[string]any{"issuance": deferred, "interval_ns": int64(time.Nanosecond)})
			must(walletRef, "issuances.next_attempt_at", map[string]any{"issuance": deferred})
			must(walletRef, "issuances.resume", map[string]any{"issuance": deferred})
			must(walletRef, "issuances.fail_by_user", map[string]any{"issuance": deferred, "reason": abi.NewError(key.ErrCancelled)})
			request := presentation.Request{Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example", Nonce: "nonce", Query: presentation.Query{Credentials: []presentation.CredentialQuery{{ID: "identity", Format: "dc+sd-jwt", RequireKeyBinding: true, Claims: []presentation.ClaimsQuery{{ID: "name", Path: credential.ClaimPath{"name"}}}}}}}
			must(walletRef, "presentations.validate_verifier", map[string]any{"request": request})
			session := handle(must(walletRef, "presentations.restore_session", map[string]any{"request": request, "session_input": wallet.SessionInput{ID: "stable-session"}}))
			for _, op := range []string{"id", "request", "matches", "state", "outcome", "snapshot"} {
				must(session, "session."+op, empty)
			}
			h.nested = func() error {
				out, err := invoke(session, "session.id", empty)
				if err != nil {
					return err
				}
				if string(out[0]) != `"stable-session"` {
					return fmt.Errorf("callback resolved another guest object: %s", out[0])
				}
				return nil
			}
			t.Run("TestPortCallbackDoesNotDeadlock", func(t *testing.T) {
				if _, err := invoke(walletRef, "credentials.list", empty); err != nil {
					t.Fatal(err)
				}
			})
			t.Run("TestConcurrentWalletOps", func(t *testing.T) {
				h.nested = func() error {
					current := h.nested
					h.nested = nil
					defer func() { h.nested = current }()
					done := make(chan error, 1)
					go func() {
						_, err := invoke(walletRef, "credentials.registry_entries", map[string]any{"locales": []string{"en"}})
						done <- err
					}()
					if err := <-done; err != nil {
						return fmt.Errorf("overlapping wallet op: %w", err)
					}
					if _, err := invoke(walletRef, "release", empty); !errors.Is(err, abi.ErrBusy) {
						return fmt.Errorf("release during wallet call: %v", err) //nolint:errorlint // Report the observed error, which can be nil, as diagnostic text.
					}
					return nil
				}
				if _, err := invoke(walletRef, "credentials.list", empty); err != nil {
					t.Fatal(err)
				}
			})

			h.nested = nil
			selection := []presentation.Selection{{QueryID: "identity", CredentialID: stored[0].ID, Disclose: []credential.ClaimPath{{"name"}}}}
			must(session, "session.select", map[string]any{"selections": selection, "choices": []int{}})
			view := must(session, "session.view", empty)
			var consent presentation.View
			if err := abi.Unmarshal(view[0], &consent); err != nil {
				t.Fatal(err)
			}
			if len(consent.Items) != 1 || len(consent.Items[0].Disclosed) != 1 {
				t.Fatalf("consent view %+v", consent)
			}
			snapshot := must(session, "session.snapshot", empty)
			var snap presentation.Snapshot
			if err := abi.Unmarshal(snapshot[0], &snap); err != nil {
				t.Fatal(err)
			}
			restoring := handle(must(walletRef, "presentations.start_session", map[string]any{"request": request}))
			must(restoring, "session.restore", map[string]any{"snapshot": snap})
			must(session, "session.approve", map[string]any{"version": consent.Version})
			saved := wallet.SessionInput{ID: "stable-session", Selections: snap.Selections, Choices: snap.Choices, SnapshotVersion: snap.Version, ApprovedVersion: snap.Version, ConsentDigest: snap.ConsentDigest}
			resumed := handle(must(walletRef, "presentations.restore_session", map[string]any{"request": request, "session_input": saved}))
			must(resumed, "session.presentations", empty)
			must(resumed, "release", empty)
			changed := request
			changed.Nonce = "another nonce"
			if _, err := invoke(walletRef, "presentations.restore_session", map[string]any{"request": changed, "session_input": saved}); !errors.Is(err, presentation.ErrStale) {
				t.Fatalf("restored approval for a different nonce: %v", err)
			}
			must(walletRef, "presentations.build_presentations", map[string]any{"session": session})
			must(session, "session.presentations", empty)
			must(session, "session.complete", map[string]any{"outcome": presentation.OutcomeDelivered})
			decline := handle(must(walletRef, "presentations.start_session", map[string]any{"request": request}))
			must(decline, "session.decline", map[string]any{"reason": presentation.DeclineReasonDenied})
			must(decline, "session.declined", empty)
			transaction := request
			transaction.TransactionData = []presentation.TransactionData{{Type: "payment", CredentialIDs: []string{"identity"}, Encoded: "e30", HashAlgorithms: []string{"sha-256"}}}
			_, err = invoke(walletRef, "presentations.start_session", map[string]any{"request": transaction})
			if len(algorithms) == 0 && !errors.Is(err, presentation.ErrInvalidTransaction) {
				t.Fatalf("undeclared transaction algorithms: %v", err)
			}
			if len(algorithms) > 0 && err != nil {
				t.Fatalf("declared transaction algorithms: %v", err)
			}
			h.t = t
			jwk := jose.JSONWebKey{Key: h.private.Public(), KeyID: "response", Algorithm: "ECDH-ES", Use: "enc"}
			dcapi := map[string]any{"protocol": "openid4vp-v1-unsigned", "origin": "https://verifier.example", "data": map[string]any{"response_type": "vp_token", "response_mode": "dc_api.jwt", "nonce": "nonce", "dcql_query": map[string]any{"credentials": []any{map[string]any{"id": "identity", "format": "dc+sd-jwt"}}}, "client_metadata": map[string]any{"jwks": map[string]any{"keys": []any{jwk}}}}}
			exchange := handle(must(walletRef, "oid4vp.receive_dcapi_request", map[string]any{"invocation": dcapi}))
			checkpoint := must(exchange, "exchange.checkpoint", empty)
			var checkpointBytes []byte
			if err := abi.Unmarshal(checkpoint[0], &checkpointBytes); err != nil {
				t.Fatal(err)
			}
			restored := handle(must(walletRef, "oid4vp.restore", map[string]any{"raw": checkpointBytes}))
			must(restored, "exchange.authenticate", empty)
			t.Run("TestSameAggregateCallbackReturnsBusy", func(t *testing.T) {
				h.nested = func() error {
					if _, err := invoke(exchange, "exchange.checkpoint", empty); !errors.Is(err, abi.ErrBusy) {
						return fmt.Errorf("same aggregate callback = %v", err) //nolint:errorlint // Report the observed error, which can be nil, as diagnostic text.
					}
					return nil
				}
				if _, err := invoke(exchange, "exchange.authenticate", empty); err != nil {
					t.Fatal(err)
				}
			})
			t.Run("TestConcurrentAggregateMutationReturnsBusy", func(t *testing.T) {
				h.nested = func() error {
					done := make(chan error, 1)
					go func() { _, err := invoke(exchange, "exchange.authenticate", empty); done <- err }()
					if err := <-done; !errors.Is(err, abi.ErrBusy) {
						return fmt.Errorf("concurrent mutation = %v", err) //nolint:errorlint // Report the observed error, which can be nil, as diagnostic text.
					}
					return nil
				}
				if _, err := invoke(exchange, "exchange.authenticate", empty); err != nil {
					t.Fatal(err)
				}
			})
			h.nested = nil

			exchangeSession := handle(must(exchange, "exchange.session", empty))
			must(exchangeSession, "session.decline", map[string]any{"reason": presentation.DeclineReasonDenied})
			delivered := must(exchange, "exchange.send", empty)
			if len(delivered) != 1 || !bytes.Contains(delivered[0], []byte(`"dcapi"`)) {
				t.Fatalf("missing DCAPI delivery: %s", delivered)
			}
			if _, err := invoke(walletRef, "oid4vp.receive_request", map[string]any{"invocation": "invalid"}); !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("redirect refusal: %v", err)
			}
			dcapi["origin"] = ""
			t.Run("TestOpenDCAPIEmptyOriginRefused", func(t *testing.T) {
				if _, err := invoke(walletRef, "oid4vp.receive_dcapi_request", map[string]any{"invocation": dcapi}); !errors.Is(err, presentation.ErrMalformed) {
					t.Fatalf("empty origin: %v", err)
				}
			})
			testFlowOps(t, invoke, must, handle, walletRef, empty)
			if h.calls["key_attester.attest"] == 0 {
				t.Fatal("registered key attester not reached")
			}

			if _, err := invoke(walletRef, "credentials.get", map[string]any{"id": "missing"}); !errors.Is(err, wallet.ErrNotFound) {
				t.Fatalf("missing credential: %v", err)
			}
			if _, err := invoke(walletRef, "session.id", empty); !errors.Is(err, abi.ErrReference) {
				t.Fatalf("wrong-type handle: %v", err)
			}
			must(session, "release", empty)
			if _, err := invoke(session, "session.id", empty); !errors.Is(err, abi.ErrReference) {
				t.Fatalf("stale session handle: %v", err)
			}

			late := handle(must(walletRef, "oid4vp.restore", map[string]any{"raw": checkpointBytes}))
			h.nested = func() error { _, err := invoke(walletRef, "release", empty); return err }
			if _, err := invoke(late, "exchange.authenticate", empty); !errors.Is(err, abi.ErrReference) {
				t.Fatalf("late result survived wallet release: %v", err)
			}
			h.nested = nil
			walletRef = handle(must(0, "open", open))

			if _, err := invoke(decline, "session.id", empty); !errors.Is(err, abi.ErrReference) {
				t.Fatalf("session survived wallet release: %v", err)
			}
			must(walletRef, "release", empty)
			preset := map[string]any{"repository_version": 2, "ports": open["ports"]}
			walletRef = handle(must(0, "open", preset))
			must(walletRef, "credentials.import", map[string]any{"raw": h.sdjwt(), "format": "dc+sd-jwt"})
			if h.calls["type_metadata.fetch"] == 0 || h.calls["log.handle"] == 0 {
				t.Fatalf("registered optional ports not reached: %v", h.calls)
			}
			matched := false
			for _, raw := range h.logs {
				if strings.Contains(string(raw), "host metadata offline") {
					t.Error("metadata dependency text entered observation")
				}
				if strings.Contains(string(raw), `"level":"WARN"`) && strings.Contains(string(raw), "sdjwtvc: type metadata unavailable") && strings.Contains(string(raw), `"key":"cause","value":"unavailable"`) && strings.Contains(string(raw), `"key":"count","value":1`) {
					matched = true
				}
			}
			if !matched {
				t.Fatalf("missing metadata warning and cause: %s", h.logs)
			}
		})
	}
}

// TestOpsOverHostTransport includes operation rows in an existing port binding kit.
func TestOpsOverHostTransport(t *testing.T, bind func(*testing.T, abi.HostFunc) abi.HostFunc) {
	TestOps(t, func(t *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
		bound := map[string]abi.HostFunc{}
		table := abi.NewOpTable(func(name string) (abi.HostFunc, error) {
			host, ok := ports[name]
			if !ok {
				return nil, fmt.Errorf("unregistered %s", name)
			}
			if cached := bound[name]; cached != nil {
				return cached, nil
			}
			bound[name] = bind(t, host)
			return bound[name], nil
		})
		return table.Call
	})
}

func testFlowOps(t *testing.T, invoke func(uint64, string, any) ([]jsontext.Value, error), must func(uint64, string, any) []jsontext.Value, handle func([]jsontext.Value) uint64, walletRef uint64, empty any) {
	t.Helper()
	flow := handle(must(walletRef, "oid4vci.receive_offer", map[string]any{"offer_url": `openid-credential-offer://?credential_offer={"credential_issuer":"https://issuer.example","credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"code"}}}`}))
	must(flow, "flow.offer", empty)
	must(flow, "flow.next_attempt_at", empty)
	saved := must(flow, "flow.checkpoint", empty)
	var raw []byte
	if err := abi.Unmarshal(saved[0], &raw); err != nil {
		t.Fatal(err)
	}
	must(walletRef, "oid4vci.restore", map[string]any{"raw": raw})
	if _, err := invoke(flow, "flow.request_deferred_credential", empty); !errors.Is(err, oid4vci.ErrState) {
		t.Fatalf("undeferred flow: %v", err)
	}
	if _, err := invoke(flow, "flow.receive_authorization_response", map[string]any{"response_url": "https://wallet.example/callback?code=bad"}); !errors.Is(err, oid4vci.ErrState) {
		t.Fatalf("unsolicited authorization: %v", err)
	}
	if _, err := invoke(flow, "flow.begin_authorization", empty); !errors.Is(err, oid4vci.ErrState) {
		t.Fatalf("preauthorized flow began authorization: %v", err)
	}
	if _, err := invoke(flow, "flow.request_credentials", empty); !errors.Is(err, oid4vci.ErrState) {
		t.Fatalf("credential request before token: %v", err)
	}
	must(flow, "flow.request_token", map[string]any{"tx_code": ""})
	if _, err := invoke(flow, "flow.request_credentials", empty); !errors.Is(err, wallet.ErrUnavailable) || !strings.Contains(err.Error(), "host credential endpoint offline") {
		t.Fatalf("credential endpoint cause lost: %v", err)
	}
	must(walletRef, "oid4vci.begin_issuance", map[string]any{"request": map[string]any{"credential_issuer": "https://issuer.example", "configuration_ids": []string{"degree"}}})
	if _, err := invoke(walletRef, "oid4vci.refresh", map[string]any{"dataset": "missing"}); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatalf("missing refresh: %v", err)
	}
}
