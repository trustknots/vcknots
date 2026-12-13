package abi

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi/internal/handles"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/trust"
)

var documents = map[string]any{
	"repository-request": RepositoryRequest{}, "repository-capabilities": repositoryCapabilities{},
	"issuance-end-request": wallet.IssuanceEndRequest{}, "issuance-end": wallet.IssuanceEnd{}, "issuance-end-result": issuanceEndResult{}, "issuance-end-lookup": issuanceEndLookup{}, "issuance-key-deletions": wallet.IssuanceKeyDeletions{}, "batch-result": wallet.BatchResult{},
	"credential-record": credential.Record{}, "grant": wallet.Grant{}, "grant-write": wallet.GrantWrite{}, "record-batch": recordBatch{}, "grant-update": wallet.GrantUpdate{}, "refresh-grant": wallet.RefreshGrant{}, "refresh-dataset": wallet.RefreshDataset{}, "grant-lookup": grantLookup{}, "grant-dataset": grantDataset{}, "grant-expect": grantExpect{}, "record-delete-request": recordDeleteRequest{}, "key-spec": key.Spec{}, "key-ref": key.Ref{},
	"sign-request": signRequest{}, "sign-response": signResponse{}, "key-attestation-request": oid4vci.KeyAttestationRequest{}, "key-attestation": keyAttestation{},
	"wallet-attestation-request": walletAttestationRequest{}, "wallet-attestation": walletAttestation{}, "parsed-credential": credential.ParsedCredential{},
	"verification": credential.Verification{}, "proof-verification": credential.ProofVerification{}, "presentation-token-input": presentation.TokenInput{}, "presentation": presentation.Presentation{},
	"issuer-key": credential.ResolvedKeys{}, "root-of-trust": trust.Root{},
	"type-metadata": []byte{}, "http-request": httpRequest{}, "http-response": httpResponse{}, "log-record": logRecord{},
	"request": Request{}, "response": Response{}, "error": Error{}, "record-version": recordVersion{}, "record-id": recordID{},
	"verify-request": verifyRequest{}, "signing-input": signingInput{}, "finish-presentation-request": finishPresentationRequest{},
	"format-parse-request": formatInput[[]byte]{}, "format-verify-request": formatInput[verifyRequest]{},
	"format-create-presentation-signing-input-request": formatInput[presentation.TokenInput]{}, "format-finish-presentation-request": formatInput[finishPresentationRequest]{},
	"credential-records": []credential.Record{}, "key-algorithms": []key.Algorithm{}, "key-refs": []key.Ref{}, "key-ids": []string{}, "key-id": keyID{},
	"roots-of-trust": []trust.Root{}, "version": uint64(0), "bytes": []byte{}, "empty": struct{}{},
	"key-allocation": wallet.KeyAllocation{}, "key-allocation-result": keyAllocationResult{}, "key-allocation-lookup": keyAllocationLookup{},
	"key-allocation-begin-request": keyAllocationBeginRequest{}, "key-allocation-keys": keyAllocationKeys{}, "key-allocation-owner": keyAllocationOwner{},
	"key-allocation-id": keyAllocationID{}, "allocated-key-id": allocatedKeyID{}, "key-reference-result": keyReferenceResult{}, "key-allocation-ids": []key.AllocationID{},
	"key-store-capabilities": keyStoreCapabilities{}, "key-allocation-request": keyAllocationRequest{}, "key-retirement": keyRetirement{},
}

func TestGoldenDocuments(t *testing.T) {
	for name, prototype := range documents {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			value := reflect.New(reflect.TypeOf(prototype)).Interface()
			if err := Unmarshal(data, value); err != nil {
				t.Fatal(err)
			}
			again, err := Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, again) {
				t.Fatalf("golden changed: got %s; want %s", again, data)
			}
		})
	}
}

func TestEnumEncoding(t *testing.T) {
	for _, row := range []struct {
		value any
		name  string
	}{
		{key.UseCredentialBinding, "credential_binding"},
		{key.UseDPoP, "dpop"},
		{key.UseClientInstance, "client_instance"},
		{credential.KeySubjectCredentialIssuer, "credential_issuer"},
		{credential.KeySubjectStatusIssuer, "status_issuer"},
		{credential.KeySubjectHolder, "holder"},
		{trust.PurposeIssuerKeys, "issuer_keys"},
		{trust.PurposeStatusLists, "status_lists"},
		{trust.PurposeVerifiers, "verifiers"},
	} {
		t.Run(row.name, func(t *testing.T) {
			data, err := Marshal(row.value)
			if err != nil || string(data) != `"`+row.name+`"` {
				t.Fatalf("Marshal = %s, %v; want %q", data, err, row.name)
			}
			got := reflect.New(reflect.TypeOf(row.value))
			if err := Unmarshal(data, got.Interface()); err != nil || got.Elem().Interface() != row.value {
				t.Fatalf("Unmarshal = %v, %v; want %v", got.Elem().Interface(), err, row.value)
			}
			for _, input := range []string{`"bogus"`, `""`, `1`, `null`} {
				if err := Unmarshal([]byte(input), got.Interface()); err == nil || got.Elem().Interface() != row.value {
					t.Errorf("Unmarshal(%s) = %v, %v; want refusal without changing the value", input, got.Elem().Interface(), err)
				}
			}
			if data, err := Marshal(reflect.Zero(reflect.TypeOf(row.value)).Interface()); err == nil {
				t.Errorf("Marshal(zero %T) = %s; want refusal", row.value, data)
			}
		})
	}
}

func enumInput[T any](data []byte) (any, error) { return opInput[T](data) }

func TestEnumNullAdmission(t *testing.T) {
	for _, row := range []struct {
		value any
		name  string
		input func([]byte) (any, error)
	}{
		{key.UseDPoP, "dpop", enumInput[key.Use]},
		{key.AlgorithmES256, "ES256", enumInput[key.Algorithm]},
		{credential.MeaningValid, "valid", enumInput[credential.Meaning]},
		{credential.KeyIdentityKindURL, "url", enumInput[credential.KeyIdentityKind]},
		{credential.BindingSAN, "san", enumInput[credential.Binding]},
		{credential.KeyBindingMethodJWK, "jwk", enumInput[credential.KeyBindingMethod]},
		{credential.KeySubjectCredentialIssuer, "credential_issuer", enumInput[credential.KeySubject]},
		{trust.PurposeIssuerKeys, "issuer_keys", enumInput[trust.Purpose]},
		{credential.KeyResolutionDID, "did", enumInput[credential.KeyResolution]},
		{credential.StatusMechanismTokenStatusList, "token-status-list", enumInput[credential.StatusMechanism]},
		{presentation.ChannelRedirect, "redirect", enumInput[presentation.Channel]},
		{presentation.StateOpen, "open", enumInput[presentation.State]},
		{presentation.OutcomeDelivered, "delivered", enumInput[presentation.Outcome]},
		{presentation.DeclineReasonDenied, "denied", enumInput[presentation.DeclineReason]},
		{presentation.PrefixRedirectURI, "redirect_uri", enumInput[presentation.Prefix]},
		{issuance.StateStarted, "started", enumInput[issuance.State]},
		{rawSignature, "raw", enumInput[signatureEncoding]},
	} {
		t.Run(fmt.Sprintf("%T", row.value), func(t *testing.T) {
			if got, err := row.input([]byte(`"` + row.name + `"`)); err != nil || got != row.value {
				t.Fatalf("valid enum = %v, %v; want %v", got, err, row.value)
			}
			_, err := row.input([]byte("null"))
			if !errors.Is(err, credential.ErrMalformed) {
				t.Fatalf("null = %v; want ABI malformed", err)
			}
			if got := NewError(err).Codes; !reflect.DeepEqual(got, []string{"credential_malformed"}) {
				t.Errorf("null codes = %v; want credential_malformed", got)
			}
			typ := reflect.StructOf([]reflect.StructField{{Name: "Value", Type: reflect.TypeOf(row.value), Tag: `json:"value"`}})
			value := reflect.New(typ)
			value.Elem().Field(0).Set(reflect.ValueOf(row.value))
			if err := Unmarshal([]byte(`{"value":null}`), value.Interface()); err == nil {
				t.Fatal("accepted null in an enum field")
			}
			if got := value.Elem().Field(0).Interface(); got != row.value {
				t.Errorf("null changed enum to %v; want %v", got, row.value)
			}
		})
	}
}

func TestStrictDecode(t *testing.T) {
	for name, prototype := range documents {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			value := func() any { return reflect.New(reflect.TypeOf(prototype)).Interface() }
			if err := Unmarshal(data, value()); err != nil {
				t.Fatal(err)
			}
			bad := [][]byte{append(append([]byte{}, data...), []byte(` {}`)...)}
			if len(data) > 0 && data[0] == '{' {
				if bytes.Equal(data, []byte(`{}`)) {
					bad = append(bad, []byte(`{"unknown":0}`))
				} else {
					bad = append(bad, append([]byte(`{"unknown":0,`), data[1:]...))
				}
				var members map[string]jsonRaw
				if err := Unmarshal(data, &members); err != nil {
					t.Fatal(err)
				}
				for key, raw := range members {
					prefix := []byte(fmt.Sprintf("{%q:%s,", key, raw))
					bad = append(bad, append(prefix, data[1:]...))
					if upper := strings.ToUpper(key); upper != key {
						bad = append(bad, bytes.Replace(data, []byte(fmt.Sprintf("%q:", key)), []byte(fmt.Sprintf("%q:", upper)), 1))
					}
					break
				}
			}
			for _, input := range bad {
				if err := Unmarshal(input, value()); err == nil {
					t.Errorf("accepted malformed schema document %s", input)
				}
			}
		})
	}
	for _, row := range []struct {
		value any
		data  string
	}{
		{&credential.Record{}, `{"verification":{"issuer":{"kind":"url","value":"https://issuer.example","unknown":1}}}`},
		{&key.Spec{}, `{"algorithm":"ES256","count":1,"use":1}`},
	} {
		if err := Unmarshal([]byte(row.data), row.value); err == nil {
			t.Errorf("accepted %s", row.data)
		}
	}
}

type jsonRaw = jsontext.Value

func TestPortCallbackDoesNotDeadlock(t *testing.T) {
	var table handles.Table
	ref, err := table.Open("wallet")
	if err != nil {
		t.Fatal(err)
	}
	var proxy wallet.Repository
	calls := make(chan struct{}, 1)
	host := HostFunc(func(_ context.Context, method string, data []byte) ([]byte, error) {
		if _, err := table.Resolve(ref); err != nil {
			return nil, err
		}
		if method == "repository.capabilities" {
			return Marshal(Response{Output: []byte(`{"contract":"vcknots.wallet.repository","repository_version":"1.0.0"}`)})
		}
		if method == "repository.add" {
			if err := proxy.DeleteGrant(context.Background(), "callback", 0); err != nil {
				return nil, err
			}
			calls <- struct{}{}
			return Marshal(Response{Output: []byte(`0`)})
		}
		return Marshal(Response{Output: []byte(`{}`)})
	})
	proxy = NewRepository(host)
	done := make(chan error, 1)
	go func() {
		done <- func() error { _, err := proxy.Add(context.Background(), nil, wallet.GrantWrite{}, ""); return err }()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("port callback deadlocked")
	}
	select {
	case <-calls:
	default:
		t.Fatal("callback never completed")
	}
}

func TestFormatRefusesWrongHolderBeforeFinish(t *testing.T) {
	ctx := t.Context()
	store := &soft.Store{}
	refs, err := store.Generate(ctx, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("presentation proof")
	finishes := 0
	host := HostFunc(func(_ context.Context, method string, _ []byte) ([]byte, error) {
		var output []byte
		var err error
		switch method {
		case "format.create_presentation_signing_input":
			output, err = Marshal(signingInput{State: []byte(`{}`), Message: message, Algorithm: key.AlgorithmEdDSA})
		case "format.finish_presentation":
			finishes++
			output, err = Marshal(presentation.Presentation{Token: []byte(`"token"`), KeyBound: true})
		default:
			t.Fatalf("unexpected host method %q", method)
		}
		if err != nil {
			return nil, err
		}
		return Marshal(Response{Output: output})
	})
	adapter := NewFormat(host, "signed-format")
	in := presentation.TokenInput{Holder: &refs[0]}

	out, err := adapter.CreatePresentation(ctx, in, refs[1].Signer(store))
	if !errors.Is(err, presentation.ErrRefused) || finishes != 0 || len(out.Token) != 0 {
		t.Fatalf("wrong-holder presentation = %+v, %v, finish calls = %d", out, err, finishes)
	}
	out, err = adapter.CreatePresentation(ctx, in, refs[0].Signer(store))
	if err != nil || !out.KeyBound || finishes != 1 {
		t.Fatalf("approved-holder presentation = %+v, %v, finish calls = %d", out, err, finishes)
	}
}

func TestClaimPathIndexes(t *testing.T) {
	want := credential.ClaimPath{"names", 1, nil}
	host := HostFunc(func(_ context.Context, method string, _ []byte) ([]byte, error) {
		if method == "format.create_presentation_signing_input" {
			output, err := Marshal(signingInput{State: []byte(`{}`)})
			if err != nil {
				return nil, err
			}
			return Marshal(Response{Output: output})
		}
		output, err := Marshal(presentation.Presentation{Disclosed: []credential.ClaimPath{want}, Token: []byte(`"token"`)})
		if err != nil {
			return nil, err
		}
		return Marshal(Response{Output: output})
	})
	got, err := NewFormat(host, "array-format").CreatePresentation(t.Context(), presentation.TokenInput{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Disclosed) != 1 || !got.Disclosed[0].Equal(want) {
		t.Fatalf("format.finish_presentation changed path element types: %#v, want %#v", got.Disclosed, want)
	}
	for _, data := range []string{`[true]`, `[{}]`, `[1.5]`, `[-1]`, `[9223372036854775808]`} {
		var path credential.ClaimPath
		if err := Unmarshal([]byte(data), &path); err == nil {
			t.Errorf("accepted invalid claim path %s", data)
		}
	}
}

func TestBSLStatusValueGolden(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "credential-record.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record credential.Record
	if err := Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	if len(record.StatusChecks) != 1 || record.StatusChecks[0].Value != 257 || record.StatusChecks[0].Reference.Size != 9 {
		t.Fatalf("9-bit status = %+v", record.StatusChecks)
	}
	encoded, err := Marshal(record)
	if err != nil || !bytes.Equal(encoded, raw) {
		t.Fatalf("ABI round trip = %s, %v", encoded, err)
	}
}

func TestRepositoryRequiredMembers(t *testing.T) {
	for _, name := range []string{"grant-write", "grant-update", "record-batch", "issuance-end-request", "issuance-end", "issuance-end-result", "issuance-end-lookup", "issuance-key-deletions", "batch-result", "repository-capabilities"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			prototype := documents[name]
			if err := Unmarshal(raw, reflect.New(reflect.TypeOf(prototype)).Interface()); err != nil {
				t.Fatal("valid counterpart", err)
			}
			var members map[string]jsontext.Value
			if err := Unmarshal(raw, &members); err != nil {
				t.Fatal(err)
			}
			for field := range members {
				t.Run(field, func(t *testing.T) {
					missing := make(map[string]jsontext.Value, len(members))
					for key, value := range members {
						if key != field {
							missing[key] = value
						}
					}
					invalid, err := Marshal(missing)
					if err != nil {
						t.Fatal(err)
					}
					if err := Unmarshal(invalid, reflect.New(reflect.TypeOf(prototype)).Interface()); err == nil {
						t.Fatalf("omitted required %s accepted", field)
					}
					nullable := name == "grant-write" && field == "value" || name == "batch-result" && (field == "failed" || field == "terminal") || name == "issuance-end-lookup" && field == "end"
					if !nullable {
						missing[field] = []byte("null")
						invalid, err = Marshal(missing)
						if err != nil {
							t.Fatal(err)
						}
						if err := Unmarshal(invalid, reflect.New(reflect.TypeOf(prototype)).Interface()); err == nil {
							t.Fatalf("null required %s accepted", field)
						}
					}
				})
			}
		})
	}
}

func TestRepositoryCredentialRemovalRequest(t *testing.T) {
	for _, method := range []string{"repository.delete", "repository.retire_credential"} {
		request := RepositoryRequest{RepositoryVersion: RepositoryWireVersion, Input: []byte(`{"id":"digest","added_version":1}`)}
		if err := ValidateRepositoryRequest(method, request); err != nil {
			t.Fatalf("%s valid request: %v", method, err)
		}
		for _, input := range []string{`{"id":"digest"}`, `{"id":"digest","added_version":null}`, `{"id":"digest","added_version":1,"retire_holder_key":true}`} {
			request.Input = []byte(input)
			if err := ValidateRepositoryRequest(method, request); !errors.Is(err, credential.ErrMalformed) {
				t.Errorf("%s accepted malformed input %s: %v", method, input, err)
			}
		}
	}
}

func TestRepositoryProbePrecedesEffects(t *testing.T) {
	for _, reply := range []string{
		`{}`, `{"repository_version":"1.0.0"}`, `{"contract":"another.repository","repository_version":"1.0.0"}`,
		`{"contract":"vcknots.wallet.repository","repository_version":0}`, `{"contract":"vcknots.wallet.repository","repository_version":2}`,
		`{"contract":"vcknots.wallet.repository","repository_version":6}`, `{"contract":"vcknots.wallet.repository","repository_version":"1.0.0","retire_holder_key":true}`,
		`{"contract":"vcknots.wallet.repository","repository_version":null}`, `{"contract":"vcknots.wallet.repository","repository_version":true}`,
		`{"contract":"vcknots.wallet.repository","repository_version":2.5}`, `{"contract":"vcknots.wallet.repository","repository_version":"1"}`,
	} {
		t.Run(reply, func(t *testing.T) {
			probes, writes := 0, 0
			capabilities := `{"contract":"vcknots.wallet.repository","repository_version":"1.0.0"}`
			host := HostFunc(func(ctx context.Context, method string, data []byte) ([]byte, error) {
				var request RepositoryRequest
				if err := Unmarshal(data, &request); err != nil {
					return nil, err
				}
				if err := ValidateRepositoryRequest(method, request); err != nil {
					return nil, err
				}
				if method == "repository.capabilities" {
					probes++
					return Marshal(Response{Output: []byte(capabilities)})
				}
				writes++
				return Marshal(Response{Output: []byte(`0`)})
			})
			repository := NewRepository(host)
			if _, err := repository.Add(t.Context(), nil, wallet.GrantWrite{}, ""); err != nil || probes != 1 || writes != 1 {
				t.Fatal("current host did not reach Add", probes, writes, err)
			}
			capabilities = reply
			if _, err := repository.Add(t.Context(), nil, wallet.GrantWrite{}, ""); err == nil || probes != 2 || writes != 1 {
				t.Fatal("incompatible host reached Add", probes, writes, err)
			}
		})
	}
}

func TestRecordWireSchemaAndHolderPublic(t *testing.T) {
	raw, err := os.ReadFile("testdata/credential-record.json")
	if err != nil {
		t.Fatal(err)
	}
	var value credential.Record
	if err := Unmarshal(raw, &value); err != nil || value.HolderPublic != nil {
		t.Fatal("explicit null refused", err)
	}
	draft := bytes.Replace(raw, []byte(`"schema_version":"1.0.0"`), []byte(`"schema_version":"3.0.0"`), 1)
	if bytes.Equal(draft, raw) {
		t.Fatal("missing record schema in fixture")
	}
	if err := Unmarshal(draft, &value); !errors.Is(err, credential.ErrSchema) {
		t.Fatal("development record schema was not refused", err)
	}
	var fields map[string]jsontext.Value
	if err := Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "holder_public")
	missing, err := Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := Unmarshal(missing, &value); err == nil {
		t.Fatal("missing holder_public accepted")
	}
	fields["holder_public"] = jsontext.Value(`{"kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","d":"private"}`)
	private, err := Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := Unmarshal(private, &value); err == nil {
		t.Fatal("private holder_public accepted")
	}
}
