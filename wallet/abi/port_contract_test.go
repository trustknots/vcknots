package abi_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/formattest"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/key/keytest"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/repotest"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

type hostStores struct {
	repo  mem.Repository
	keys  soft.Store
	signs atomic.Int64
}

func decode[T any](data []byte) (T, error) {
	var value T
	err := abi.Unmarshal(data, &value)
	return value, err
}

func (h *hostStores) call(ctx context.Context, method string, data []byte) ([]byte, error) {
	var request abi.Request
	var err error
	if strings.HasPrefix(method, "repository.") {
		var r abi.RepositoryRequest
		err = abi.Unmarshal(data, &r)
		if err == nil {
			err = abi.ValidateRepositoryRequest(method, r)
		}
		request = r.Request
	} else {
		err = abi.Unmarshal(data, &request)
	}
	if err != nil {
		return nil, err
	}
	value, err := h.output(ctx, method, request.Input)
	if err != nil && errors.Is(err, ctx.Err()) {
		return nil, err
	}
	response := abi.Response{Error: abi.NewError(err)}
	if err == nil {
		response.Output, err = abi.Marshal(value)
		if err != nil {
			return nil, err
		}
	}
	return abi.Marshal(response)
}

func (h *hostStores) output(ctx context.Context, method string, data []byte) (any, error) {
	switch method {

	case "repository.capabilities":
		return struct {
			RepositoryVersion int  `json:"repository_version"`
			RetireHolderKey   bool `json:"retire_holder_key"`
		}{2, true}, nil
	case "repository.list":
		return h.repo.List(ctx)
	case "repository.get":
		r, err := decode[struct {
			ID credential.ID `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return h.repo.Get(ctx, r.ID)
	case "repository.add":
		r, err := decode[struct {
			Records    []credential.Record `json:"records"`
			Grant      wallet.GrantWrite   `json:"grant"`
			IssuanceID issuance.ID         `json:"issuance_id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return h.repo.Add(ctx, r.Records, r.Grant, r.IssuanceID)
	case "repository.put":
		r, err := decode[struct {
			Record credential.Record `json:"record"`
			Expect uint64            `json:"expect"`
		}](data)
		if err != nil {
			return nil, err
		}
		return h.repo.Put(ctx, r.Record, r.Expect)
	case "repository.delete":
		r, err := decode[struct {
			ID              credential.ID `json:"id"`
			AddedVersion    uint64        `json:"added_version"`
			RetireHolderKey bool          `json:"retire_holder_key,omitempty"`
		}](data)
		if err != nil {
			return nil, err
		}
		if r.RetireHolderKey {
			return struct{}{}, h.repo.RetireCredential(ctx, r.ID, r.AddedVersion)
		}
		return struct{}{}, h.repo.Delete(ctx, r.ID, r.AddedVersion)
	case "repository.put_grant":
		r, err := decode[wallet.GrantUpdate](data)
		if err != nil {
			return nil, err
		}
		return h.repo.PutGrant(ctx, r)
	case "repository.lookup_grant":
		r, err := decode[struct {
			Dataset credential.DatasetID `json:"dataset"`
		}](data)
		if err != nil {
			return nil, err
		}
		grant, ok, err := h.repo.LookupGrant(ctx, r.Dataset)
		return struct {
			Grant wallet.Grant `json:"grant"`
			OK    bool         `json:"ok"`
		}{grant, ok}, err
	case "repository.delete_grant":
		r, err := decode[struct {
			Dataset credential.DatasetID `json:"dataset"`
			Expect  uint64               `json:"expect"`
		}](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, h.repo.DeleteGrant(ctx, r.Dataset, r.Expect)
	case "repository.list_grant_keys":
		return h.repo.ListGrantKeys(ctx)
	case "repository.delete_grant_key":
		r, err := decode[struct {
			ID string `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, h.repo.DeleteGrantKey(ctx, r.ID)
	case "repository.put_issuance_end":
		r, err := decode[wallet.IssuanceEndRequest](data)
		if err != nil {
			return nil, err
		}
		end, err := h.repo.PutIssuanceEnd(ctx, r)
		transition := errors.Is(err, issuance.ErrTransition) && end.ID != ""
		if err != nil && !transition {
			return nil, err
		}
		return struct {
			End        wallet.IssuanceEnd `json:"end"`
			Transition bool               `json:"transition"`
		}{end, transition}, nil
	case "repository.lookup_issuance_end":
		r, err := decode[struct {
			ID issuance.ID `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		end, ok, err := h.repo.LookupIssuanceEnd(ctx, r.ID)
		var result *wallet.IssuanceEnd
		if ok {
			result = &end
		}
		return struct {
			End *wallet.IssuanceEnd `json:"end"`
			OK  bool                `json:"ok"`
		}{result, ok}, err
	case "repository.delete_issuance_keys":
		r, err := decode[wallet.IssuanceKeys](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, h.repo.DeleteIssuanceKeys(ctx, r)
	case "key_store.algorithms":
		return h.keys.Algorithms(ctx)
	case "key_store.generate":
		r, err := decode[key.Spec](data)
		if err != nil {
			return nil, err
		}
		return h.keys.Generate(ctx, r)
	case "key_store.sign":
		r, err := decode[struct {
			ID        string        `json:"id"`
			Algorithm key.Algorithm `json:"algorithm"`
			Message   []byte        `json:"message"`
		}](data)
		if err != nil {
			return nil, err
		}
		h.signs.Add(1)
		signature, err := h.keys.Sign(ctx, r.ID, r.Algorithm, r.Message)
		return struct {
			Signature []byte `json:"signature"`
			Encoding  string `json:"encoding"`
		}{signature, "raw"}, err
	case "key_store.delete":
		ids, err := decode[[]string](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, h.keys.Delete(ctx, ids...)
	case "format.parse", "format.verify_proof", "format.present", "format.finish":
		return formatOutput(method, data)
	default:
		return nil, fmt.Errorf("unknown host method %q", method)
	}
}

type signedCredential struct {
	Claims credential.Claims `json:"claims"`
	Proof  []byte            `json:"proof"`
}
type signState struct {
	Claims    credential.Claims      `json:"claims"`
	Disclosed []credential.ClaimPath `json:"disclosed"`
	Holder    *key.Ref               `json:"holder"`
}
type shownCredential struct {
	Claims    credential.Claims `json:"claims"`
	Signature []byte            `json:"signature"`
}

func parse(raw []byte) (credential.ParsedCredential, error) {
	signed, err := decode[signedCredential](raw)
	if err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	if signed.Claims == nil || len(signed.Proof) == 0 {
		return credential.ParsedCredential{}, credential.ErrRefused
	}
	return credential.NewParsedCredential(raw, credential.ParsedCredential{Format: "abi-fixture", Claims: signed.Claims, KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}, Disclosure: credential.Disclosure{Selectable: true, Items: []credential.DisclosableClaim{{Path: credential.ClaimPath{"name"}}, {Path: credential.ClaimPath{"age"}}}}})
}

func formatOutput(method string, data []byte) (any, error) {
	r, err := decode[struct {
		Format string         `json:"format"`
		Value  jsontext.Value `json:"value"`
	}](data)
	if err != nil {
		return nil, err
	}
	if r.Format != "abi-fixture" {
		return nil, credential.ErrFormat
	}
	switch method {
	case "format.parse":
		raw, err := decode[[]byte](r.Value)
		if err != nil {
			return nil, err
		}
		return parse(raw)
	case "format.verify_proof":
		request, err := decode[struct {
			Raw  []byte                 `json:"raw"`
			Keys []credential.IssuerKey `json:"keys"`
		}](r.Value)
		if err != nil {
			return nil, err
		}
		parsed, err := parse(request.Raw)
		if err != nil {
			return nil, err
		}
		signed, err := decode[signedCredential](request.Raw)
		if err != nil {
			return nil, err
		}
		payload, err := abi.Marshal(signed.Claims)
		if err != nil {
			return nil, err
		}
		if len(request.Keys) != 1 {
			return nil, credential.ErrRefused
		}
		for n, candidate := range request.Keys[0].Candidates {
			public, err := candidate.CryptoKey()
			if err != nil {
				return nil, err
			}
			if ed, ok := public.(ed25519.PublicKey); ok && ed25519.Verify(ed, payload, signed.Proof) {
				return credential.ProofVerification{Candidates: []int{n}, RawDigest: parsed.Digest()}, nil
			}
		}
		return nil, credential.ErrRefused
	case "format.present":
		in, err := decode[presentation.PresentInput](r.Value)
		if err != nil {
			return nil, err
		}
		parsed, err := parse(in.Raw)
		if err != nil {
			return nil, err
		}
		claims := credential.Claims{}
		for _, path := range in.Disclose {
			if len(path) != 1 {
				return nil, fmt.Errorf("fixture only has flat claims")
			}
			name, ok := path[0].(string)
			if !ok {
				return nil, fmt.Errorf("fixture claim name is not text")
			}
			claims[name] = parsed.Claims[name]
		}
		state, err := abi.Marshal(signState{Claims: claims, Disclosed: in.Disclose, Holder: in.Holder})
		if err != nil {
			return nil, err
		}
		message, err := abi.Marshal(claims)
		if err != nil {
			return nil, err
		}
		algorithm := key.Algorithm("")
		if in.Holder != nil {
			algorithm = in.Holder.Algorithm
		}
		return struct {
			State     jsontext.Value `json:"state"`
			Message   []byte         `json:"message"`
			Algorithm key.Algorithm  `json:"algorithm,omitempty"`
		}{state, message, algorithm}, nil
	case "format.finish":
		request, err := decode[struct {
			State     jsontext.Value `json:"state"`
			Signature []byte         `json:"signature"`
		}](r.Value)
		if err != nil {
			return nil, err
		}
		state, err := decode[signState](request.State)
		if err != nil {
			return nil, err
		}
		if state.Holder != nil {
			message, err := abi.Marshal(state.Claims)
			if err != nil {
				return nil, err
			}
			public, err := state.Holder.Public.CryptoKey()
			if err != nil {
				return nil, err
			}
			ed, ok := public.(ed25519.PublicKey)
			if !ok || !ed25519.Verify(ed, message, request.Signature) {
				return nil, fmt.Errorf("holder signature does not verify")
			}
		}
		token, err := abi.Marshal(shownCredential{Claims: state.Claims, Signature: request.Signature})
		if err != nil {
			return nil, err
		}
		return presentation.Presentation{Token: token, Disclosed: state.Disclosed, KeyBound: state.Holder != nil}, nil
	default:
		return nil, fmt.Errorf("unknown format method %s", method)
	}
}

func TestPortContracts(t *testing.T) {
	var host hostStores
	binding := abi.HostFunc(host.call)
	t.Run("key store", func(t *testing.T) { keytest.TestStore(t, abi.NewKeyStore(binding)) })
	t.Run("repository and grants", func(t *testing.T) { repotest.TestRepository(t, abi.NewRepository(binding)) })
	t.Run("format", func(t *testing.T) {
		private := fixture.Key(t, jose.EdDSA).(ed25519.PrivateKey) //nolint:errcheck // The EdDSA fixture supplies an Ed25519 private key.
		publicJSON, err := (&jose.JSONWebKey{Key: private.Public()}).MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		public, err := key.ParsePublicKey(publicJSON)
		if err != nil {
			t.Fatal(err)
		}
		claims := credential.Claims{"name": "Ada", "age": 37}
		message, err := abi.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := abi.Marshal(signedCredential{Claims: claims, Proof: ed25519.Sign(private, message)})
		if err != nil {
			t.Fatal(err)
		}
		keys := []credential.IssuerKey{{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}, Candidates: []key.PublicKey{public}}}
		wrongJSON, err := (&jose.JSONWebKey{Key: fixture.Key(t, jose.ES256).Public()}).MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		wrong, err := key.ParsePublicKey(wrongJSON)
		if err != nil {
			t.Fatal(err)
		}
		store := abi.NewKeyStore(binding)
		refs, err := store.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
		if err != nil {
			t.Fatal(err)
		}
		formattest.TestFormat(t, abi.NewFormat(binding, "abi-fixture"), formattest.Fixture{Raw: raw, Keys: keys, WrongKeys: []credential.IssuerKey{{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}, Candidates: []key.PublicKey{wrong}}}, PresentInput: presentation.PresentInput{Raw: raw, Disclose: []credential.ClaimPath{{"name"}}, Holder: &refs[0]}, Store: store, PortCalls: func() int { return int(host.signs.Load()) }, Disclosed: func(token []byte) ([]credential.ClaimPath, error) {
			shown, err := decode[shownCredential](token)
			if err != nil {
				return nil, err
			}
			var paths []credential.ClaimPath
			for name := range shown.Claims {
				paths = append(paths, credential.ClaimPath{name})
			}
			return paths, nil
		}})
	})
}

func TestTerminalGrantAcknowledgmentConflictCode(t *testing.T) {
	var host hostStores
	repo := abi.NewRepository(host.call)
	is, err := issuance.Begin("ack-conflict", "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: is.Record(), Mode: issuance.EndModeFail, HasCause: true}); err != nil {
		t.Fatal(err)
	}
	err = repo.DeleteIssuanceKeys(t.Context(), wallet.IssuanceKeys{ID: is.ID(), GrantKeys: []string{"foreign"}})
	var wire *abi.Error
	if !errors.Is(err, wallet.ErrConflict) || !errors.As(err, &wire) || !slices.Equal(wire.Codes, []string{"conflict"}) {
		t.Fatal("out-of-decision acknowledgment lost conflict wire code", err)
	}
	if err := repo.DeleteIssuanceKeys(t.Context(), wallet.IssuanceKeys{ID: is.ID(), HolderKeys: []string{"absent"}}); err != nil {
		t.Fatal("absent holder acknowledgment is not idempotent", err)
	}
}

func TestRepositoryInvalidRecordDoesNotCallHost(t *testing.T) {
	for _, kind := range []string{"claim path", "UTF-8"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			repo := abi.NewRepository(func(context.Context, string, []byte) ([]byte, error) {
				calls++
				return nil, fmt.Errorf("host called for invalid record")
			})
			r := credential.Record{Schema: credential.RecordSchema, Raw: []byte("r"), Dataset: "d", Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}
			if kind == "claim path" {
				r.Verification.ClaimDisplay = []credential.ClaimDisplay{{Path: credential.ClaimPath{1.5}}}
			} else {
				r.Verification.Display = []credential.Display{{Name: "bad\xff"}}
			}
			repotest.TestArgument(t, func() error {
				_, err := repo.Add(t.Context(), []credential.Record{r}, wallet.GrantWrite{}, "")
				return err
			}())
			_, err := repo.Put(t.Context(), r, 1)
			repotest.TestArgument(t, err)
			if calls != 0 {
				t.Fatalf("invalid record invoked host %d times", calls)
			}
		})
	}
}

func TestFormatProofRejectsIssuerFields(t *testing.T) {
	for field, value := range map[string]any{
		"issuer": credential.IssuerID{Kind: credential.IssuerKindX509Subject, Value: "CN=Forged"},
		"root":   "forged-root", "key_resolution": "host:forged", "key_thumbprint": "forged-thumbprint",
		"authorities": map[string][]string{"etsi_tl": {"forged-authority"}},
	} {
		t.Run(field, func(t *testing.T) {
			host := func(context.Context, string, []byte) ([]byte, error) {
				output, err := abi.Marshal(map[string]any{"candidates": []int{0}, field: value})
				if err != nil {
					return nil, err
				}
				return abi.Marshal(abi.Response{Output: output})
			}
			if _, err := abi.NewFormat(host, "forged").VerifyProof(t.Context(), nil, nil); err == nil {
				t.Fatal("accepted issuer field in a Format proof result")
			}
		})
	}
}

func TestMaintenanceRealBackendErrorBridge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	repo, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := repo.Close(); err != nil {
			t.Error(err)
		}
	}()
	record := credential.Record{Schema: credential.RecordSchema, Raw: []byte("synthetic-abi-maintenance"), Format: "opaque", Dataset: "sample", Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}
	if _, err := repo.Add(t.Context(), []credential.Record{record}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	needle := []byte(`"Raw":"` + base64.StdEncoding.EncodeToString(record.Raw))
	offset := bytes.Index(raw, needle)
	if offset < 0 {
		t.Fatal("payload fixture absent")
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteAt([]byte("x"), int64(offset))
	if err := errors.Join(err, file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
	proxy := abi.NewRepository(func(ctx context.Context, method string, data []byte) ([]byte, error) {
		var request abi.RepositoryRequest
		if err := abi.Unmarshal(data, &request); err != nil {
			return nil, err
		}
		if err := abi.ValidateRepositoryRequest(method, request); err != nil {
			return nil, err
		}
		var value any
		var cause error
		switch method {
		case "repository.capabilities":
			value = struct {
				Version         int  `json:"repository_version"`
				RetireHolderKey bool `json:"retire_holder_key"`
			}{2, true}
		case "repository.list":
			value, cause = repo.List(ctx)
		default:
			return nil, fmt.Errorf("unexpected method")
		}
		response := abi.Response{Error: abi.NewError(cause)}
		if cause == nil {
			var err error
			response.Output, err = abi.Marshal(value)
			if err != nil {
				return nil, err
			}
		}
		return abi.Marshal(response)
	})
	records, err := proxy.List(t.Context())
	if records != nil || !errors.Is(err, credential.ErrSchema) || !slices.Contains(abi.NewError(err).Codes, "schema") {
		t.Fatal(records, err)
	}
	if strings.Contains(err.Error(), "synthetic-abi-maintenance") {
		t.Fatal("ABI disclosed raw")
	}
	// Administrative failures preserve existing error codes without introducing a maintenance wire format.
	_, err = bolt.Repair("missing", "missing", "bad-id")
	if !slices.Contains(abi.NewError(err).Codes, "config") || strings.Contains(err.Error(), "bad-id") {
		t.Fatal(err, abi.NewError(err))
	}
}

func TestDIDPresentation(t *testing.T) {
	format, err := ldpvc.New(ldpvc.Options{Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	repotest.TestDIDPresentation(t, func(t *testing.T) wallet.Repository {
		host := &hostStores{}
		return abi.NewRepository(host.call)
	}, repotest.DIDPresentationAdapters{
		JWTVC: jwtvc.Format{}, LDPVC: format, Keys: func() key.Store { return &soft.Store{} },
		DID: func(method string, client *http.Client) (wallet.PublicKeyResolver, error) {
			return did.New(did.Options{Methods: []string{method}, Client: client})
		},
	})
}
