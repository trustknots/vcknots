//go:build vcknots_admission_candidate

package abitest

import (
	"context"
	"crypto/ecdsa"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"reflect"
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
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

const admittedBatchOp = "issuances.receive_issued_batch_admitted"

func batchBinding(t *testing.T, bind OpBindingFunc, version string, capacity int, unbound bool) (scenario.OpClient, *batchIssuer, *mem.Repository, map[string]any) {
	t.Helper()
	h := &batchIssuer{Host: scenario.NewHost(t), capacity: capacity, unbound: unbound}
	repo := mem.New()
	h.Repository = repo
	repository, err := abi.CandidateRepositoryHost(repo, func(r storage.Repository) func(context.Context, string, []byte) (any, error) {
		return func(ctx context.Context, method string, data []byte) (any, error) {
			return scenario.RepositoryOutput(ctx, r, method, data)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
		switch {
		case version == abi.CandidateRevision && strings.HasPrefix(method, "repository."):
			h.Calls[method]++
			return repository(ctx, method, data)
		case method == "http.round_trip":
			h.Calls[method]++
			r, err := scenario.Decode[abi.Request](data)
			if err != nil {
				return nil, err
			}
			out, err := h.roundTrip(r.Input)
			if err != nil {
				return nil, err
			}
			raw, err := abi.Marshal(out)
			if err != nil {
				return nil, err
			}
			return abi.Marshal(abi.Response{Output: raw})
		default:
			return h.Serve(ctx, method, data)
		}
	}
	c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{"host": host})}
	ports := map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host", "wallet_attester": "host", "key_attester": "host"}
	open := map[string]any{"repository_version": version, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host"}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}
	return c, h, repo, open
}

func batchAdmission(t *testing.T, repo *mem.Repository, n byte) issuance.AdmissionRef {
	t.Helper()
	ns, err := repo.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	result, err := repo.AllocateAdmission(t.Context(), storage.CreationRequest{
		Namespace: ns, RetryID: repotest.RetryID(n), Kind: storage.AdmissionInitial, NotAfter: time.Now().Add(time.Hour).UTC(),
	}, storage.AdmissionPolicy{})
	if err != nil || result.Status != storage.AdmissionActive {
		t.Fatalf("admission = %+v, %v", result, err)
	}
	return result.Admission.Ref
}

func batchAdmissionInput(ref issuance.AdmissionRef) map[string]string {
	return map[string]string{"namespace": ref.Namespace, "id": ref.ID}
}

// TestOpAdmittedBatch exercises the candidate operation through the binding.
func TestOpAdmittedBatch(t *testing.T, bind OpBindingFunc) {
	t.Helper()
	t.Run("ordinary revision", func(t *testing.T) {
		c, h, repo, open := batchBinding(t, bind, abi.RepositoryWireVersion, 0, false)
		open["batch_size"] = 2
		if _, err := c.Invoke(t.Context(), 0, "open", open); !errors.Is(err, wallet.ErrConfig) || len(h.Calls) != 0 {
			t.Fatalf("ordinary open with batch_size = %v, calls %v", err, h.Calls)
		}
		delete(open, "batch_size")
		w := c.Handle(c.Must(0, "open", open))
		defer c.Must(w, "release", struct{}{})
		is := c.Handle(c.Must(w, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
		raw := h.Raw("ordinary", "")
		batch := wallet.Batch{Format: "dc+sd-jwt", Credentials: [][]byte{raw}, ConfigurationID: "degree"}
		in := map[string]any{"issuance": is, "batch": batch}
		before := maps.Clone(h.Calls)
		candidateIn := maps.Clone(in)
		candidateIn["admission"] = batchAdmissionInput(batchAdmission(t, repo, 1))
		if _, err := c.Invoke(t.Context(), w, admittedBatchOp, candidateIn); !errors.Is(err, credential.ErrMalformed) || !maps.Equal(before, h.Calls) {
			t.Fatalf("ordinary revision candidate receive = %v, calls %v -> %v", err, before, h.Calls)
		}
		rawBatch, err := abi.Marshal(batch)
		if err != nil {
			t.Fatal(err)
		}
		wireBatch, err := scenario.Decode[map[string]any](rawBatch)
		if err != nil {
			t.Fatal(err)
		}
		wireBatch["admission"] = candidateIn["admission"]
		if _, err := c.Invoke(t.Context(), w, "issuances.receive_issued_batch", map[string]any{"issuance": is, "batch": wireBatch}); !errors.Is(err, credential.ErrMalformed) || !maps.Equal(before, h.Calls) {
			t.Fatalf("ordinary Batch with admission = %v, calls %v -> %v", err, before, h.Calls)
		}
		result := batchOutput(t, c.Must(w, "issuances.receive_issued_batch", in))
		rows, err := repo.List(t.Context())
		if err != nil || len(rows) != 1 || !slices.Equal(result.Terminal.CredentialIDs, []credential.ID{credential.IDFromRaw(raw)}) {
			t.Fatalf("ordinary receive result %+v, rows %d, %v", result, len(rows), err)
		}
	})
	t.Run("candidate direct receive", func(t *testing.T) {
		c, h, repo, open := batchBinding(t, bind, abi.CandidateRevision, 0, false)
		w := c.Handle(c.Must(0, "open", open))
		defer c.Must(w, "release", struct{}{})
		ref, other := batchAdmission(t, repo, 1), batchAdmission(t, repo, 2)
		begin := map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}
		ordinary := c.Handle(c.Must(w, "issuances.begin", begin))
		begin["admission"] = batchAdmissionInput(ref)
		is := c.Handle(c.Must(w, "issuances.begin_admitted", begin))
		raw := h.Raw("direct", "")
		batch := wallet.Batch{Format: "dc+sd-jwt", Credentials: [][]byte{raw}, ConfigurationID: "degree"}
		check := func(op string, in map[string]any, want error) {
			t.Helper()
			before := maps.Clone(h.Calls)
			out, err := c.Invoke(t.Context(), w, op, in)
			if len(out) != 0 || !errors.Is(err, want) || !maps.Equal(before, h.Calls) {
				t.Fatalf("%s = %s, %v, want %v and no effects, calls %v -> %v", op, out, err, want, before, h.Calls)
			}
		}
		check(admittedBatchOp, map[string]any{"issuance": w, "batch": batch, "admission": batchAdmissionInput(ref)}, abi.ErrReference)
		check(admittedBatchOp, map[string]any{"issuance": ordinary, "batch": batch, "admission": batchAdmissionInput(ref)}, issuance.ErrMalformed)
		check(admittedBatchOp, map[string]any{"issuance": is, "batch": batch}, credential.ErrMalformed)
		check(admittedBatchOp, map[string]any{"issuance": is, "batch": batch, "admission": batchAdmissionInput(other)}, issuance.ErrMalformed)
		ordinaryIn := map[string]any{"issuance": is, "batch": batch}
		check("issuances.receive_issued_batch", ordinaryIn, issuance.ErrMalformed)

		in := map[string]any{"issuance": is, "batch": batch, "admission": batchAdmissionInput(ref)}
		result := batchOutput(t, c.Must(w, admittedBatchOp, in))
		end := result.Terminal
		id := credential.IDFromRaw(raw)
		if !end.NewDecision || end.State != issuance.StateCompleted || !slices.Equal(end.CredentialIDs, []credential.ID{id}) ||
			!slices.Equal(result.Events, []credential.StorageEvent{{ID: id, Dataset: end.Dataset}}) {
			t.Fatalf("receive = %+v, terminal %+v", result, end)
		}
		receipt, ok, err := repo.LookupAddReceipt(t.Context(), ref, end.ID)
		if err != nil || !ok || receipt.Dataset != end.Dataset || !slices.Equal(receipt.Credentials, []credential.ID{id}) {
			t.Fatalf("receipt = %+v, %t, %v", receipt, ok, err)
		}
		check("issuances.receive_issued_batch", ordinaryIn, issuance.ErrMalformed)
		check(admittedBatchOp, map[string]any{"issuance": is, "batch": batch, "admission": batchAdmissionInput(other)}, issuance.ErrMalformed)
		out, replayErr := c.Invoke(t.Context(), w, admittedBatchOp, in)
		if !errors.Is(replayErr, issuance.ErrTransition) {
			t.Fatalf("settled receive replay = %s, %v", out, replayErr)
		}
		replay := batchOutput(t, out)
		wantEnd := *end
		wantEnd.NewDecision = false
		rows, err := repo.List(t.Context())
		if len(replay.Events) != 0 || !reflect.DeepEqual(*replay.Terminal, wantEnd) ||
			err != nil || len(rows) != 1 || credential.IDFromRaw(rows[0].Raw) != id ||
			h.Calls["repository.add_admitted"] != 1 || h.Calls["format.verify_proof"] != 1 {
			t.Fatalf("replay = %+v, terminal %+v, rows %d, %v, calls %v", replay, replay.Terminal, len(rows), err, h.Calls)
		}
	})
}

func batchOutput(t *testing.T, out []jsontext.Value) wallet.BatchResult {
	t.Helper()
	var result wallet.BatchResult
	if len(out) != 1 {
		t.Fatalf("batch output = %s", out)
	}
	if err := abi.Unmarshal(out[0], &result); err != nil || result.Terminal == nil || result.Failed != nil || result.GrantVersion != 0 {
		t.Fatalf("batch output = %s, %v", out[0], err)
	}
	return result
}

type batchIssuer struct {
	*scenario.Host
	capacity int
	unbound  bool
	proved   []string
	requests int
}

func (h *batchIssuer) roundTrip(data []byte) (any, error) {
	request, err := scenario.Decode[struct {
		Method string              `json:"method"`
		URL    string              `json:"url"`
		Header map[string][]string `json:"header"`
		Body   []byte              `json:"body"`
	}](data)
	if err != nil {
		return nil, err
	}
	var response any
	switch request.URL {
	case "https://issuer.example/.well-known/openid-credential-issuer":
		config := map[string]any{"format": "dc+sd-jwt", "scope": "degree"}
		if !h.unbound {
			config["cryptographic_binding_methods_supported"] = []string{"jwk"}
			config["proof_types_supported"] = map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": []string{"ES256"}}}
		}
		metadata := map[string]any{"credential_issuer": "https://issuer.example", "credential_endpoint": "https://issuer.example/credential", "nonce_endpoint": "https://issuer.example/nonce", "credential_configurations_supported": map[string]any{"degree": config}}
		if h.capacity != 0 {
			metadata["batch_credential_issuance"] = map[string]int{"batch_size": h.capacity}
		}
		response = metadata
	case "https://issuer.example/credential":
		h.requests++
		body, err := scenario.Decode[struct {
			Identifier string              `json:"credential_identifier"`
			Proofs     map[string][]string `json:"proofs"`
		}](request.Body)
		if err != nil {
			return nil, fmt.Errorf("credential request %s: %w", request.Body, err)
		}
		if body.Identifier != "dataset" {
			return nil, fmt.Errorf("credential request: unexpected credential identifier %q", body.Identifier)
		}
		var credentials []map[string]string
		if h.unbound {
			if body.Proofs != nil {
				return nil, fmt.Errorf("proofs in unbound request")
			}
			credentials = append(credentials, map[string]string{"credential": string(h.Raw("unbound", ""))})
		} else {
			for _, raw := range body.Proofs["jwt"] {
				token, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
				if err != nil {
					return nil, err
				}
				jwk := token.Signatures[0].Header.JSONWebKey
				if jwk == nil {
					return nil, fmt.Errorf("proof without JWK")
				}
				if _, err := token.Verify(jwk.Key); err != nil {
					return nil, err
				}
				id := ""
				for candidate := range h.Holders {
					if public, ok := jwk.Key.(*ecdsa.PublicKey); ok && public.Equal(h.Holders[candidate].Public()) {
						id = candidate
						break
					}
				}
				if id == "" || slices.Contains(h.proved, id) {
					return nil, fmt.Errorf("proof did not use a separate holder key")
				}
				h.proved = append(h.proved, id)
				credentials = append(credentials, map[string]string{"credential": string(h.Raw("name-"+id, id))})
			}
		}
		response = map[string]any{"credentials": credentials}
	default:
		return h.HTTPOutput(data)
	}
	return abiHTTPResponse(response)
}

func abiHTTPResponse(value any) (any, error) {
	body, err := abi.Marshal(value)
	return struct {
		Status int                 `json:"status_code"`
		Header map[string][]string `json:"header"`
		Body   []byte              `json:"body"`
	}{200, map[string][]string{"Content-Type": {"application/json"}}, body}, err
}

// TestOpCandidateProofCount checks request proofs against the keys and records
// produced by the binding, then exercises each key's independent retirement.
func TestOpCandidateProofCount(t *testing.T, bind OpBindingFunc) {
	t.Helper()
	t.Run("invalid sizes and handles", func(t *testing.T) {
		c, h, _, open := batchBinding(t, bind, abi.CandidateRevision, 0, false)
		for _, invalid := range []any{nil, 0, -1, 1.5, "2", 1 << 30} {
			open["batch_size"] = invalid
			if _, err := c.Invoke(t.Context(), 0, "open", open); !errors.Is(err, wallet.ErrConfig) || len(h.Calls) != 0 {
				t.Fatalf("open with batch_size %v = %v, calls %v", invalid, err, h.Calls)
			}
		}
		open["batch_size"] = 2
		if _, err := c.Invoke(t.Context(), 1, "open", open); !errors.Is(err, abi.ErrReference) || len(h.Calls) != 0 {
			t.Fatalf("open with nonzero handle = %v, calls %v", err, h.Calls)
		}
		open["repository_version"] = "2.0.0-indexed.1"
		if _, err := c.Invoke(t.Context(), 0, "open", open); err == nil || len(h.Calls) != 0 {
			t.Fatalf("open with unsupported version = %v, calls %v", err, h.Calls)
		}
	})
	for _, tc := range []struct {
		name             string
		size, capacity   int
		proofs           int
		unbound, refused bool
	}{
		{name: "configured below capacity", size: 2, capacity: 3, proofs: 2},
		{name: "configured at capacity", size: 2, capacity: 2, proofs: 2},
		{name: "configured above capacity", size: 3, capacity: 2, refused: true},
		{name: "omitted", capacity: 3, proofs: 1},
		{name: "unbound", size: 3, unbound: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, h, repo, open := batchBinding(t, bind, abi.CandidateRevision, tc.capacity, tc.unbound)
			if tc.size != 0 {
				open["batch_size"] = tc.size
			}
			w := c.Handle(c.Must(0, "open", open))
			defer c.Must(w, "release", struct{}{})
			ref := batchAdmission(t, repo, 1)
			offer := `openid-credential-offer://?credential_offer={"credential_issuer":"https://issuer.example","credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"code"}}}`
			flow := c.Handle(c.Must(w, "oid4vci.receive_offer_admitted", map[string]any{"offer_url": offer, "admission": batchAdmissionInput(ref)}))
			c.Must(flow, "flow.request_token", map[string]any{"tx_code": ""})
			allocations := len(h.Allocations)
			_, err := c.Invoke(t.Context(), flow, "flow.request_credentials", struct{}{})
			rows, listErr := repo.List(t.Context())
			if listErr != nil {
				t.Fatal(listErr)
			}
			if tc.refused {
				if !errors.Is(err, oid4vci.ErrMalformed) || h.requests != 0 || len(rows) != 0 || len(h.Allocations) != allocations {
					t.Fatalf("capacity refusal = %v, requests %d, rows %d, calls %v", err, h.requests, len(rows), h.Calls)
				}
				return
			}
			if err != nil || h.requests != 1 || len(h.proved) != tc.proofs || len(rows) != max(1, tc.proofs) {
				t.Fatalf("issuance = %v, requests %d, proofs %v, rows %d", err, h.requests, h.proved, len(rows))
			}
			for _, row := range rows {
				if tc.unbound && row.BoundKey != "" || !tc.unbound && !slices.Contains(h.proved, row.BoundKey) {
					t.Fatalf("record key %q, verified proof keys %v", row.BoundKey, h.proved)
				}
			}
			if tc.proofs > 1 {
				assertBatchKeyRetirement(t, c, w, h, rows)
			}
		})
	}
}

func assertBatchKeyRetirement(t *testing.T, c scenario.OpClient, w uint64, h *batchIssuer, rows []credential.Record) {
	t.Helper()
	present := func(row credential.Record) {
		t.Helper()
		request := presentation.Request{Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example", Nonce: "nonce", Query: presentation.Query{Credentials: []presentation.CredentialQuery{{ID: "identity", Format: "dc+sd-jwt", RequireKeyBinding: true, Claims: []presentation.ClaimsQuery{{ID: "name", Path: credential.ClaimPath{"name"}}}}}}}
		session := c.Handle(c.Must(w, "presentations.begin_session", map[string]any{"request": request}))
		defer c.Must(session, "release", struct{}{})
		selection := presentation.Selection{QueryID: "identity", CredentialID: credential.IDFromRaw(row.Raw), Disclose: []credential.ClaimPath{{"name"}}}
		c.Must(session, "session.select", map[string]any{"selections": []presentation.Selection{selection}})
		c.Must(session, "session.approve", map[string]any{"version": 1})
		var got []presentation.Presentation
		before := h.Calls["key_store.sign"]
		out := c.Must(w, "presentations.create_tokens", map[string]any{"session": session})
		if err := abi.Unmarshal(out[0], &got); err != nil || len(got) != 1 || got[0].CredentialID != credential.IDFromRaw(row.Raw) || h.Calls["key_store.sign"] != before+1 {
			t.Fatalf("presentation = %s, %v", out, err)
		}
	}
	first, second := rows[0], rows[1]
	if first.BoundKey == second.BoundKey {
		t.Fatalf("batch reused holder key %q", first.BoundKey)
	}
	present(first)
	present(second)
	for _, row := range []credential.Record{first, second} {
		c.Must(w, "credentials.delete", map[string]any{"id": credential.IDFromRaw(row.Raw)})
		c.Must(w, "wallet.reconcile_key_cleanup", struct{}{})
		if _, ok := h.Keys[row.BoundKey]; ok {
			t.Fatalf("holder key %q was not retired", row.BoundKey)
		}
		if row.BoundKey == first.BoundKey {
			present(second)
		}
	}
}
