package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	json "encoding/json/v2"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/formattest"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
)

type countingStore struct {
	key.AllocatingStore
	calls atomic.Int64
}

func (s *countingStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	s.calls.Add(1)
	return s.AllocatingStore.Sign(ctx, id, alg, message)
}

func newFixture(t *testing.T) formattest.Fixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signedCredential(private)
	if err != nil {
		t.Fatal(err)
	}
	var signed envelope
	if err := json.Unmarshal(raw, &signed); err != nil {
		t.Fatal(err)
	}
	signed.Signature[ed25519.SignatureSize-1] ^= 0x80
	invalidProofRaw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := publicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	wrong, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := publicKey(wrong)
	if err != nil {
		t.Fatal(err)
	}
	store := &countingStore{AllocatingStore: &soft.Store{}}
	refs, err := store.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	return formattest.Fixture{
		VerificationTime: credential.VerificationTime{Now: time.Unix(0, 0)},
		Raw:              raw, InvalidProofRaw: invalidProofRaw, Keys: []credential.ResolvedKeys{{
			KeyResolution: "host:employee", Root: "directory",
			Identity:   credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://trusted.example"},
			Candidates: []key.PublicKey{wrongKey, candidate},
		}},
		WrongKeys:  []credential.ResolvedKeys{{Candidates: []key.PublicKey{wrongKey}}},
		TokenInput: presentation.TokenInput{Raw: raw, Holder: &refs[0], Audience: "https://verifier.example", Nonce: "nonce-123"},
		Store:      store, PortCalls: func() int { return int(store.calls.Load()) }, Disclosed: tokenPaths,
	}
}

func tokenPaths(token []byte) ([]credential.ClaimPath, error) {
	var signed envelope
	if err := json.Unmarshal(token, &signed); err != nil {
		return nil, err
	}
	var payload presentationPayload
	if err := json.Unmarshal(signed.Payload, &payload); err != nil {
		return nil, err
	}
	var source envelope
	if err := json.Unmarshal(payload.Credential, &source); err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(source.Payload, &claims); err != nil {
		return nil, err
	}
	if claims["name"] != "Alice" {
		return nil, errors.New("presentation lost the employee name")
	}
	return []credential.ClaimPath{{"name"}}, nil
}

func TestFormat(t *testing.T) {
	fixture := newFixture(t)
	format := customFormat{}
	formattest.TestFormat(t, format, fixture)
	parsed, err := format.Parse(t.Context(), fixture.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed.KeyLocators, []credential.KeyLocator{{KeyID: "employee-key"}}) ||
		!reflect.DeepEqual(parsed.Meta, map[string][][]string{"type_values": {{"EmployeeCredential"}}}) ||
		parsed.Claims["name"] != "Alice" || parsed.ClaimedIssuer != "https://issuer.example" {
		t.Fatalf("parsed employee = %+v", parsed)
	}
	verified, err := format.VerifyProof(t.Context(), fixture.Raw, fixture.Keys, fixture.VerificationTime)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(verified.Candidates, []int{1}) {
		t.Fatalf("proof candidate selection: %+v", verified)
	}
}

func TestPresentationSignsContext(t *testing.T) {
	fixture := newFixture(t)
	presented, err := (customFormat{}).CreatePresentation(t.Context(), fixture.TokenInput, fixture.TokenInput.Holder.Signer(fixture.Store))
	if err != nil {
		t.Fatal(err)
	}
	var signed envelope
	if err := json.Unmarshal(presented.Token, &signed); err != nil {
		t.Fatal(err)
	}
	var payload presentationPayload
	if err := json.Unmarshal(signed.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload.Credential, fixture.Raw) || payload.Audience != "https://verifier.example" || payload.Nonce != "nonce-123" || payload.Holder == nil {
		t.Fatalf("presentation context = %+v", payload)
	}
	public, err := fixture.TokenInput.Holder.Public.CryptoKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, ok := public.(ed25519.PublicKey)
	if !ok || !ed25519.Verify(publicKey, signed.Payload, signed.Signature) {
		t.Fatal("holder signature does not cover credential, audience, nonce and holder key")
	}
	if !reflect.DeepEqual(payload.Holder.JWK(), fixture.TokenInput.Holder.Public.JWK()) {
		t.Fatal("wrong holder public key")
	}
}

type failingStore struct{ key.Store }

var errSign = errors.New("host signing cancelled")

func (failingStore) sign(context.Context, []byte) ([]byte, error) {
	return nil, errSign
}

func TestPresentationRefusals(t *testing.T) {
	fixture := newFixture(t)
	if _, err := (customFormat{}).CreatePresentation(t.Context(), fixture.TokenInput, (failingStore{}).sign); !errors.Is(err, errSign) {
		t.Fatalf("signing cause lost: %v", err)
	}
	for _, change := range []func(*presentation.TokenInput){
		func(in *presentation.TokenInput) { in.Audience = "" },
		func(in *presentation.TokenInput) { in.Nonce = "" },
		func(in *presentation.TokenInput) { in.Algorithms = []string{"ES256"} },
		func(in *presentation.TokenInput) { in.TransactionData = []presentation.TransactionData{{}} },
	} {
		in := fixture.TokenInput
		change(&in)
		if _, err := (customFormat{}).CreatePresentation(t.Context(), in, fixture.TokenInput.Holder.Signer(fixture.Store)); !errors.Is(err, credential.ErrRefused) {
			t.Errorf("unsupported presentation = %v", err)
		}
	}
}

func TestPresentationPreservesSignedBytes(t *testing.T) {
	fixture := newFixture(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"issuer": "https://issuer.example", "kid": "employee-key", "name": "Alice"}`)
	signature, err := json.Marshal(ed25519.Sign(private, payload))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(` {"payload": ` + string(payload) + `, "signature": ` + string(signature) + `} `)
	candidate, err := publicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	keys := []credential.ResolvedKeys{{Candidates: []key.PublicKey{candidate}}}
	format := customFormat{}
	if _, err := format.VerifyProof(t.Context(), raw, keys, fixture.VerificationTime); err != nil {
		t.Fatal(err)
	}
	fixture.TokenInput.Raw = raw
	presented, err := format.CreatePresentation(t.Context(), fixture.TokenInput, fixture.TokenInput.Holder.Signer(fixture.Store))
	if err != nil {
		t.Fatal(err)
	}
	var signed envelope
	if err := json.Unmarshal(presented.Token, &signed); err != nil {
		t.Fatal(err)
	}
	var presentation presentationPayload
	if err := json.Unmarshal(signed.Payload, &presentation); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(presentation.Credential, raw) {
		t.Fatal("presentation changed the exact credential bytes")
	}
	if _, err := format.VerifyProof(t.Context(), presentation.Credential, keys, fixture.VerificationTime); err != nil {
		t.Fatalf("presented credential no longer verifies: %v", err)
	}
}

func TestImportCustomFormat(t *testing.T) {
	fixture := newFixture(t)
	for i, candidate := range fixture.Keys[0].Candidates {
		w, err := newWallet(candidate)
		if err != nil {
			t.Fatal(err)
		}
		event, err := w.Credentials().Import(t.Context(), fixture.Raw, (customFormat{}).ID())
		if i == 0 {
			if !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("wrong issuer key import = %v", err)
			}
			stored, err := w.Credentials().List(t.Context())
			if err != nil || len(stored) != 0 {
				t.Fatalf("refused import stored data: %+v, %v", stored, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		stored, err := w.Credentials().Get(t.Context(), event.ID)
		if err != nil || stored.ParsedCredential().Claims["name"] != "Alice" || stored.Verification().KeyResolution != "host:employee" {
			t.Fatalf("custom format import = %+v, %v", stored, err)
		}
	}
}
