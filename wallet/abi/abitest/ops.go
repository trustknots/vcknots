package abitest

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
)

// reconcileCalls are the only callbacks key cleanup reconciliation may make:
// it reads recorded obligations, removes their keys and acknowledges them.
var reconcileCalls = map[string]bool{
	"repository.capabilities": true, "repository.list_pending_key_deletions": true, "repository.list_key_releases": true, "repository.lookup_key_allocation": true,
	"repository.key_allocation_of": true, "repository.list": true, "repository.acknowledge_key_release": true,
	"repository.acknowledge_key_deletion": true, "key_store.capabilities": true, "key_store.release": true, "key_store.retire": true, "key_store.delete": true,
}

// OpBindingFunc constructs a binding with the supplied host registrations.
type OpBindingFunc func(t *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc

// TestOps tests wallet operations and callback reentry through wallet_call.
func TestOps(t *testing.T, bind OpBindingFunc) {
	t.Helper()
	t.Run("TestOpLogicalDelete", func(t *testing.T) { TestOpLogicalDelete(t, bind) })
	for _, algorithms := range [][]string{nil, {"sha-256"}} {
		t.Run(fmt.Sprintf("TestOpenUsesRegisteredPorts/transaction algorithms %v", algorithms), func(t *testing.T) {
			h := scenario.NewHost(t)
			legacyCalls := []string{}
			legacy := func(ctx context.Context, method string, data []byte) ([]byte, error) {
				legacyCalls = append(legacyCalls, method)
				if method == "repository.capabilities" {
					return []byte(`{"output":{"repository_version":2,"retire_holder_key":true}}`), nil
				}
				return h.Serve(ctx, method, data)
			}
			previousCalls := []string{}
			previous := func(ctx context.Context, method string, data []byte) ([]byte, error) {
				previousCalls = append(previousCalls, method)
				if method == "repository.capabilities" {
					return []byte(`{"output":{"repository_version":"1.0.0"}}`), nil
				}
				return h.Serve(ctx, method, data)
			}
			call := bind(t, map[string]abi.HostFunc{"host": h.Serve, "legacy": legacy, "previous": previous})
			c := scenario.OpClient{T: t, Call: call}
			invoke := func(ref uint64, op string, in any) ([]jsontext.Value, error) {
				if op == "release" {
					return c.Invoke(context.Background(), ref, op, in)
				}
				return c.Invoke(t.Context(), ref, op, in)
			}
			must, handle := c.Must, c.Handle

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
			open := map[string]any{"repository_version": abi.RepositoryWireVersion, "ports": map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host", "wallet_attester": "host", "key_attester": "host", "type_metadata": "host", "log": "host"}, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host", "transaction_data_hash_algorithms": algorithms}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}
			open["enable_mdoc"] = true

			_, unknownErr := invoke(0, "open", map[string]any{"repository_version": abi.RepositoryWireVersion, "ports": map[string]string{"repository": "unregistered", "keys": "host", "http": "host"}})
			var unknown *abi.Error
			if !errors.As(unknownErr, &unknown) || !slices.Equal(unknown.Codes, []string{"config"}) {
				t.Fatalf("unregistered port classification = %v", unknownErr)
			}
			legacyOpen := map[string]any{
				"repository_version": open["repository_version"],
				"ports":              map[string]string{"repository": "legacy", "keys": "legacy", "http": "legacy"},
			}
			if out, err := invoke(0, "open", legacyOpen); len(out) != 0 || err == nil || !slices.Equal(legacyCalls, []string{"repository.capabilities"}) {
				t.Fatalf("legacy Repository open = %s, %v; callbacks = %v", out, err, legacyCalls)
			}
			// The development host with the same wire number stops at the probe.
			previousOpen := map[string]any{
				"repository_version": open["repository_version"],
				"ports":              map[string]string{"repository": "previous", "keys": "previous", "http": "previous"},
			}
			if out, err := invoke(0, "open", previousOpen); len(out) != 0 || err == nil || !slices.Equal(previousCalls, []string{"repository.capabilities"}) {
				t.Fatalf("unnamed Repository contract at open = %s, %v; callbacks = %v", out, err, previousCalls)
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
			reconcile := func() error {
				t.Helper()
				before := maps.Clone(h.Calls)
				out, err := invoke(walletRef, "wallet.reconcile_key_cleanup", empty)
				if err == nil && len(out) != 0 {
					t.Fatalf("reconcile output = %s", out)
				}
				for method, n := range h.Calls {
					if n != before[method] && !reconcileCalls[method] {
						t.Fatalf("reconcile called %s", method)
					}
				}
				return err
			}
			if err := reconcile(); err != nil {
				t.Fatalf("reconcile without work: %v", err)
			}
			{
				event := must(walletRef, "credentials.import", map[string]any{"raw": h.Raw("Ada", ""), "format": "dc+sd-jwt"})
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
				must(walletRef, "credentials.receive", map[string]any{"raw": h.Raw("Grace", ""), "format": "dc+sd-jwt", "expectation": credential.Expectation{Dataset: "received"}})
				must(walletRef, "credentials.delete", map[string]any{"id": stored.ID})
				for _, method := range []string{"repository.add", "repository.get", "repository.list", "repository.retire_credential", "format.parse", "format.verify_proof", "roots_of_trust.roots"} {
					if h.Calls[method] == 0 {
						t.Errorf("registered port not reached: %s", method)
					}
				}
			}
			if algorithms == nil {
				raw, holder := h.Mdoc()
				out := must(walletRef, "credentials.import", map[string]any{"raw": raw, "format": "mso_mdoc", "bound_keys": []key.Ref{holder}})
				var stored credential.StorageEvent
				if err := abi.Unmarshal(out[0], &stored); err != nil {
					t.Fatal(err)
				}
				request := presentation.Request{
					Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example", Nonce: "nonce",
					SessionTranscript: []byte{0x83, 0xf6, 0xf6, 0x01},
					IssuerAlgorithms:  map[string][]string{"mso_mdoc": {"ES256"}},
					Query: presentation.Query{Credentials: []presentation.CredentialQuery{{
						ID: "mdoc", Format: "mso_mdoc", Meta: map[string][][]string{"doctype_value": {{scenario.MdocType}}},
						RequireKeyBinding: true, Claims: []presentation.ClaimsQuery{{Path: credential.ClaimPath{scenario.MdocType, "given_name"}}},
					}}},
				}
				session := handle(must(walletRef, "presentations.begin_session", map[string]any{"request": request}))
				approved := credential.ClaimPath{scenario.MdocType, "given_name"}
				selection := presentation.Selection{QueryID: "mdoc", CredentialID: stored.ID, Disclose: []credential.ClaimPath{approved}}
				must(session, "session.select", map[string]any{"selections": []presentation.Selection{selection}})
				must(session, "session.approve", map[string]any{"version": 1})
				signCalls := h.Calls["key_store.sign"]
				presented := must(walletRef, "presentations.create_tokens", map[string]any{"session": session})
				var presentations []presentation.Presentation
				if err := abi.Unmarshal(presented[0], &presentations); err != nil {
					t.Fatal(err)
				}
				if len(presentations) != 1 || !presentations[0].KeyBound || h.Calls["key_store.sign"] != signCalls+1 {
					t.Fatal("mdoc presentation did not use the injected holder key store")
				}
				must(walletRef, "credentials.delete", map[string]any{"id": stored.ID})
				must(session, "release", empty)
			}
			issuanceRef := handle(must(walletRef, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
			refsJSON := must(walletRef, "issuances.bind_keys", map[string]any{"issuance": issuanceRef, "spec": key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}})
			var refs []key.Ref
			if err := abi.Unmarshal(refsJSON[0], &refs); err != nil {
				t.Fatal(err)
			}
			received := must(walletRef, "issuances.receive_issued_batch", map[string]any{"issuance": issuanceRef, "batch": wallet.Batch{Format: "dc+sd-jwt", CredentialIdentifier: "dataset", Credentials: [][]byte{h.Raw("Bound", refs[0].ID)}, Grant: []byte("refresh"), GrantID: "grant", ConfigurationID: "degree"}})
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
			h.DeleteError = wallet.ErrUnavailable
			result, receiveErr := invoke(walletRef, "issuances.receive_issued_batch", map[string]any{"issuance": partial, "batch": wallet.Batch{Format: "dc+sd-jwt", CredentialIdentifier: "partial", Credentials: [][]byte{h.Raw("Partial", refs[0].ID)}, Grant: []byte("partial-grant"), GrantID: "partial-grant", ConfigurationID: "degree"}})
			h.DeleteError = nil
			if !errors.Is(receiveErr, wallet.ErrUnavailable) || len(result) != 1 {
				t.Fatalf("result with cleanup error: %v", receiveErr)
			}
			if err := abi.Unmarshal(result[0], &batchResult); err != nil || batchResult.GrantVersion == 0 {
				t.Fatal("cleanup error erased known Add version", err)
			}
			// An aborted allocation whose release was unavailable stays recorded
			// until the explicit operation completes it without the issuance handle.
			abandoned := handle(must(walletRef, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
			if err := abi.Unmarshal(must(walletRef, "issuances.bind_keys", map[string]any{"issuance": abandoned, "spec": key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding}})[0], &refs); err != nil {
				t.Fatal(err)
			}
			h.DeleteError = wallet.ErrUnavailable
			if _, err := invoke(walletRef, "issuances.fail", map[string]any{"issuance": abandoned, "reason": abi.NewError(credential.ErrExpired)}); !errors.Is(err, wallet.ErrUnavailable) {
				t.Fatalf("fail with an unavailable release: %v", err)
			}
			must(abandoned, "release", empty)
			if err := reconcile(); !errors.Is(err, wallet.ErrUnavailable) {
				t.Fatalf("reconcile with an unavailable release: %v", err)
			}
			h.DeleteError = nil
			for _, ref := range refs {
				if _, ok := h.Keys[ref.ID]; !ok {
					t.Fatal("unavailable release dropped a key")
				}
			}
			if err := reconcile(); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			for _, ref := range refs {
				if _, ok := h.Keys[ref.ID]; ok {
					t.Fatal("reconcile left a released key")
				}
			}
			releases := h.Calls["key_store.release"]
			if err := reconcile(); err != nil || h.Calls["key_store.release"] != releases {
				t.Fatalf("repeated reconcile: %v", err)
			}
			deferred := handle(must(walletRef, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
			must(walletRef, "issuances.defer", map[string]any{"issuance": deferred, "interval_ns": int64(time.Nanosecond)})
			must(walletRef, "issuances.next_attempt_at", map[string]any{"issuance": deferred})
			must(walletRef, "issuances.resume", map[string]any{"issuance": deferred})
			must(walletRef, "issuances.fail_by_user", map[string]any{"issuance": deferred, "reason": abi.NewError(key.ErrCancelled)})
			request := presentation.Request{Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example", Nonce: "nonce", Query: presentation.Query{Credentials: []presentation.CredentialQuery{{ID: "identity", Format: "dc+sd-jwt", RequireKeyBinding: true, Claims: []presentation.ClaimsQuery{{ID: "name", Path: credential.ClaimPath{"name"}}}}}}}
			must(walletRef, "presentations.check_verifier_allowed", map[string]any{"request": request})
			badQuery := request
			badQuery.Query.Credentials = slices.Clone(request.Query.Credentials)
			badQuery.Query.Credentials[0].ID = "not.a.dcql.id"
			must(walletRef, "presentations.check_verifier_allowed", map[string]any{"request": badQuery})
			badClient := request
			badClient.Verifier.Authentications = []presentation.Authentication{{
				Prefix: presentation.PrefixX509Hash, ClientID: "unprefixed",
			}}
			if _, err := invoke(walletRef, "presentations.check_verifier_allowed", map[string]any{"request": badClient}); !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("verifier with unprefixed client ID: %v", err)
			}
			for _, req := range []presentation.Request{badQuery, badClient} {
				if _, err := invoke(walletRef, "presentations.begin_session", map[string]any{"request": req}); !errors.Is(err, presentation.ErrMalformed) {
					t.Fatalf("start session with invalid wire syntax: %v", err)
				}
				if _, err := invoke(walletRef, "presentations.restore_session", map[string]any{"request": req, "session_input": wallet.SessionInput{ID: "stable-session"}}); !errors.Is(err, presentation.ErrMalformed) {
					t.Fatalf("restore session with invalid wire syntax: %v", err)
				}
			}
			session := handle(must(walletRef, "presentations.restore_session", map[string]any{"request": request, "session_input": wallet.SessionInput{ID: "stable-session"}}))
			for _, op := range []string{"id", "request", "matches", "state", "outcome", "snapshot"} {
				must(session, "session."+op, empty)
			}
			h.Nested = func() error {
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
				h.Nested = func() error {
					current := h.Nested
					h.Nested = nil
					defer func() { h.Nested = current }()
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

			h.Nested = nil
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
			restoring := handle(must(walletRef, "presentations.begin_session", map[string]any{"request": request}))
			must(restoring, "session.restore", map[string]any{"snapshot": snap})
			must(session, "session.approve", map[string]any{"version": consent.Version})
			saved := wallet.SessionInput{ID: "stable-session", Selections: snap.Selections, Choices: snap.Choices, SnapshotVersion: snap.Version, ApprovedVersion: snap.Version, ConsentDigest: snap.ConsentDigest}
			resumed := handle(must(walletRef, "presentations.restore_session", map[string]any{"request": request, "session_input": saved}))
			must(resumed, "session.approved_selections", empty)
			must(resumed, "release", empty)
			changed := request
			changed.Nonce = "another nonce"
			if _, err := invoke(walletRef, "presentations.restore_session", map[string]any{"request": changed, "session_input": saved}); !errors.Is(err, presentation.ErrStale) {
				t.Fatalf("restored approval for a different nonce: %v", err)
			}
			must(walletRef, "presentations.create_tokens", map[string]any{"session": session})
			must(session, "session.approved_selections", empty)
			must(session, "session.complete", map[string]any{"outcome": presentation.OutcomeDelivered})
			decline := handle(must(walletRef, "presentations.begin_session", map[string]any{"request": request}))
			must(decline, "session.decline", map[string]any{"reason": presentation.DeclineReasonDenied})
			must(decline, "session.declined", empty)
			transaction := request
			transaction.TransactionData = []presentation.TransactionData{{Type: "payment", CredentialIDs: []string{"identity"}, Encoded: "e30", HashAlgorithms: []string{"sha-256"}}}
			_, err = invoke(walletRef, "presentations.begin_session", map[string]any{"request": transaction})
			if len(algorithms) == 0 && !errors.Is(err, presentation.ErrInvalidTransaction) {
				t.Fatalf("undeclared transaction algorithms: %v", err)
			}
			if len(algorithms) > 0 && err != nil {
				t.Fatalf("declared transaction algorithms: %v", err)
			}
			h.T = t
			jwk := jose.JSONWebKey{Key: h.Private.Public(), KeyID: "response", Algorithm: "ECDH-ES", Use: "enc"}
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
				h.Nested = func() error {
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
				h.Nested = func() error {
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
			h.Nested = nil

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
			if h.Calls["key_attester.attest"] == 0 {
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
			h.Nested = func() error { _, err := invoke(walletRef, "release", empty); return err }
			if _, err := invoke(late, "exchange.authenticate", empty); !errors.Is(err, abi.ErrReference) {
				t.Fatalf("late result survived wallet release: %v", err)
			}
			h.Nested = nil
			walletRef = handle(must(0, "open", open))

			if _, err := invoke(decline, "session.id", empty); !errors.Is(err, abi.ErrReference) {
				t.Fatalf("session survived wallet release: %v", err)
			}
			must(walletRef, "release", empty)
			preset := map[string]any{"repository_version": abi.RepositoryWireVersion, "ports": open["ports"]}
			walletRef = handle(must(0, "open", preset))
			must(walletRef, "credentials.import", map[string]any{"raw": h.SDJWT(), "format": "dc+sd-jwt"})
			if h.Calls["type_metadata.fetch"] == 0 || h.Calls["log.handle"] == 0 {
				t.Fatalf("registered optional ports not reached: %v", h.Calls)
			}
			matched := false
			for _, raw := range h.Logs {
				if strings.Contains(string(raw), "host metadata offline") {
					t.Error("metadata dependency text entered observation")
				}
				if strings.Contains(string(raw), `"level":"WARN"`) && strings.Contains(string(raw), "sdjwtvc: type metadata unavailable") && strings.Contains(string(raw), `"key":"cause","value":"unavailable"`) && strings.Contains(string(raw), `"key":"count","value":1`) {
					matched = true
				}
			}
			if !matched {
				t.Fatalf("missing metadata warning and cause: %s", h.Logs)
			}
		})
	}
}

// TestOpsOverHostTransport includes operation rows in an existing port binding kit.
func TestOpsOverHostTransport(t *testing.T, bind func(*testing.T, abi.HostFunc) abi.HostFunc) {
	TestOps(t, hostTransportOps(bind))
}

// hostTransportOps runs operations in process and sends every port callback through bind.
func hostTransportOps(bind func(*testing.T, abi.HostFunc) abi.HostFunc) OpBindingFunc {
	return func(t *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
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
	}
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
	if _, err := invoke(walletRef, "oid4vci.begin_refresh", map[string]any{"dataset": "missing"}); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatalf("missing refresh: %v", err)
	}
}
