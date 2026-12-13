// Package scenario supplies host fixtures for ABI contract tests.
package scenario

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json/jsontext"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
)

// Host serves the callbacks used by the ABI operation fixtures.
type Host struct {
	Root        []byte
	T           *testing.T
	Private     *ecdsa.PrivateKey
	Public      key.PublicKey
	Certificate []byte
	Repository  wallet.Repository
	Keys        map[string]key.Ref
	Allocations map[key.AllocationID][]string
	Holders     map[string]*ecdsa.PrivateKey
	next        int
	Calls       map[string]int
	Nested      func() error
	Logs        [][]byte
	DeleteError error
	Refused     map[string]bool // removal of these key IDs is unavailable
}

// refuse reports whether the host refuses to remove any of ids.
func (h *Host) refuse(ids ...string) error {
	if h.DeleteError != nil {
		return h.DeleteError
	}
	if slices.ContainsFunc(ids, func(id string) bool { return h.Refused[id] }) {
		return fmt.Errorf("%w: key removal refused", wallet.ErrUnavailable)
	}
	return nil
}

// NewHost creates a host with an in-memory Repository and test issuer keys.
func NewHost(t *testing.T) *Host {
	t.Helper()
	private := fixture.Key(t, jose.ES256).(*ecdsa.PrivateKey) //nolint:errcheck // The ES256 fixture supplies an ECDSA private key.
	raw, err := (jose.JSONWebKey{Key: private.Public()}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ABI issuer"}, NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	root := cert
	template.SerialNumber = big.NewInt(2)
	template.Subject = pkix.Name{CommonName: "Issuer leaf"}
	template.IsCA = false
	template.KeyUsage = x509.KeyUsageDigitalSignature
	rootCert, err := x509.ParseCertificate(root)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.CreateCertificate(rand.Reader, template, rootCert, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	return &Host{T: t, Private: private, Public: public, Certificate: cert, Root: root, Repository: mem.New(), Keys: map[string]key.Ref{}, Allocations: map[key.AllocationID][]string{}, Holders: map[string]*ecdsa.PrivateKey{}, Calls: map[string]int{}}
}

func (h *Host) JWT(claims any, typ string) string {
	h.T.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: h.Private}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		h.T.Fatal(err)
	}
	data, err := abi.Marshal(claims)
	if err != nil {
		h.T.Fatal(err)
	}
	signed, err := signer.Sign(data)
	if err != nil {
		h.T.Fatal(err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		h.T.Fatal(err)
	}
	return raw
}

func (h *Host) SDJWT() []byte {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: h.Private}, (&jose.SignerOptions{}).WithType("dc+sd-jwt").WithHeader("x5c", []string{base64.StdEncoding.EncodeToString(h.Certificate)}))
	if err != nil {
		h.T.Fatal(err)
	}
	signed, err := signer.Sign([]byte(`{"vct":"https://type.example/id","name":"Ada"}`))
	if err != nil {
		h.T.Fatal(err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		h.T.Fatal(err)
	}
	return []byte(raw + "~")
}

func (h *Host) Raw(name, bound string) []byte {
	return []byte(h.JWT(map[string]any{"name": name, "bound_key": bound}, "abi-fixture"))
}

// Serve validates the callback envelope and dispatches it to the fixture.
func (h *Host) Serve(ctx context.Context, method string, data []byte) ([]byte, error) {
	var req abi.Request
	if strings.HasPrefix(method, "repository.") {
		var request abi.RepositoryRequest
		if err := abi.Unmarshal(data, &request); err != nil {
			return nil, err
		}
		if err := abi.ValidateRepositoryRequest(method, request); err != nil {
			return nil, err
		}
		req = request.Request
	} else if err := abi.Unmarshal(data, &req); err != nil {
		return nil, err
	}
	h.Calls[method]++
	out, err := h.output(ctx, method, req.Input)
	response := abi.Response{Error: abi.NewError(err)}
	if err == nil {
		response.Output, err = abi.Marshal(out)
		if err != nil {
			return nil, err
		}
	}
	return abi.Marshal(response)
}

func (h *Host) output(ctx context.Context, method string, data []byte) (any, error) {
	if strings.HasPrefix(method, "repository.") {
		if method == "repository.list" && h.Nested != nil {
			if err := h.Nested(); err != nil {
				return nil, err
			}
		}
		return RepositoryOutput(ctx, h.Repository, method, data)
	}
	switch method {
	case "key_store.algorithms":
		return []key.Algorithm{key.AlgorithmES256}, nil
	case "key_store.generate":
		spec, err := Decode[key.Spec](data)
		if err != nil {
			return nil, err
		}
		return h.NewKeys("", spec)
	case "key_store.capabilities":
		return struct {
			KeyStoreVersion string `json:"key_store_version"`
		}{abi.KeyStoreWireVersion}, nil
	case "key_store.allocate":
		r, err := Decode[struct {
			ID   key.AllocationID `json:"id"`
			Spec key.Spec         `json:"spec"`
		}](data)
		if err != nil {
			return nil, err
		}
		if members, ok := h.Allocations[r.ID]; ok {
			out := make([]key.Ref, len(members))
			for n, id := range members {
				if out[n], ok = h.Keys[id]; !ok {
					return nil, key.ErrInvalidated
				}
			}
			return out, nil
		}
		return h.NewKeys(r.ID, r.Spec)
	case "key_store.release":
		r, err := Decode[struct {
			ID key.AllocationID `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		if err := h.refuse(h.Allocations[r.ID]...); err != nil {
			return nil, err
		}
		for _, id := range h.Allocations[r.ID] {
			delete(h.Keys, id)
		}
		return struct{}{}, nil
	case "key_store.retire":
		r, err := Decode[struct {
			ID    key.AllocationID `json:"id"`
			KeyID string           `json:"key_id"`
		}](data)
		if err != nil {
			return nil, err
		}
		if err := h.refuse(r.KeyID); err != nil {
			return nil, err
		}
		if !slices.Contains(h.Allocations[r.ID], r.KeyID) {
			return nil, fmt.Errorf("%w: key outside allocation", wallet.ErrConfig)
		}
		delete(h.Keys, r.KeyID)
		return struct{}{}, nil
	case "key_store.sign":
		r, err := Decode[struct {
			ID        string        `json:"id"`
			Algorithm key.Algorithm `json:"algorithm"`
			Message   []byte        `json:"message"`
		}](data)
		if err != nil {
			return nil, err
		}
		if _, ok := h.Keys[r.ID]; !ok {
			return nil, key.ErrInvalidated
		}
		digest := sha256.Sum256(r.Message)
		private := h.Holders[r.ID]
		if private == nil {
			private = h.Private // keys other fixtures seed share the issuer key
		}
		signature, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
		return struct {
			Signature []byte `json:"signature"`
			Encoding  string `json:"encoding"`
		}{signature, "der"}, err
	case "key_store.delete":
		ids, err := Decode[[]string](data)
		if err != nil {
			return nil, err
		}
		if err := h.refuse(ids...); err != nil {
			return nil, err
		}
		for _, id := range ids {
			delete(h.Keys, id)
			delete(h.Holders, id)
		}
		return struct{}{}, nil
	case "roots_of_trust.roots":
		return []trust.Root{{Certificate: h.Root}}, nil

	case "type_metadata.fetch":
		return nil, fmt.Errorf("%w: host metadata offline", wallet.ErrUnavailable)
	case "log.handle":
		h.Logs = append(h.Logs, append([]byte(nil), data...))
		return struct{}{}, nil
	case "key_attester.attest":
		r, err := Decode[oid4vci.KeyAttestationRequest](data)
		if err != nil {
			return nil, err
		}
		token := h.JWT(map[string]any{"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "aud": r.Audience, "nonce": r.Nonce, "attested_keys": r.Keys}, "key-attestation+jwt")
		return struct {
			JWT string `json:"jwt"`
		}{token}, nil
	case "wallet_attester.attest":
		r, err := Decode[struct {
			InstanceKey         key.PublicKey `json:"instance_key"`
			AuthorizationServer string        `json:"authorization_server"`
		}](data)
		if err != nil {
			return nil, err
		}
		jwt := h.JWT(map[string]any{"iss": "https://attester.example", "sub": "client", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "cnf": map[string]any{"jwk": r.InstanceKey}}, "oauth-client-attestation+jwt")
		return struct {
			JWT      string `json:"jwt"`
			ClientID string `json:"client_id"`
		}{jwt, "client"}, nil
	case "http.round_trip":
		return h.HTTPOutput(data)
	case "format.parse", "format.verify_proof", "format.create_presentation_signing_input", "format.finish_presentation":
		return h.formatOutput(method, data)
	default:
		return nil, fmt.Errorf("unexpected op host call %q", method)
	}
}
func hashBytes(data []byte) []byte { sum := sha256.Sum256(data); return sum[:] }
func (h *Host) formatOutput(method string, data []byte) (any, error) {
	r, err := Decode[struct {
		Format string         `json:"format"`
		Value  jsontext.Value `json:"value"`
	}](data)
	if err != nil {
		return nil, err
	}
	switch method {
	case "format.parse":
		raw, err := Decode[[]byte](r.Value)
		if err != nil {
			return nil, err
		}
		token, err := jose.ParseSignedCompact(string(raw), []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			return nil, credential.ErrRefused
		}
		claims, err := Decode[map[string]string](token.UnsafePayloadWithoutVerification())
		if err != nil {
			return nil, err
		}
		parsed := credential.ParsedCredential{Format: r.Format, ClaimedIssuer: "https://issuer.example", Types: []string{"degree"}, Claims: credential.Claims{"name": claims["name"]}, KeyLocators: []credential.KeyLocator{{X5C: [][]byte{h.Certificate}}}, Disclosure: credential.Disclosure{Selectable: true, Items: []credential.DisclosableClaim{{Path: credential.ClaimPath{"name"}}}}}
		if bound := claims["bound_key"]; bound != "" {
			parsed.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: h.Keys[bound].Public}
		}
		return credential.NewParsedCredential(raw, parsed)
	case "format.verify_proof":
		v, err := Decode[struct {
			Raw         []byte                    `json:"raw"`
			Keys        []credential.ResolvedKeys `json:"keys"`
			Now         time.Time                 `json:"now"`
			ClockSkewNS int64                     `json:"clock_skew_ns"`
		}](r.Value)
		if err != nil {
			return nil, err
		}
		token, err := jose.ParseSignedCompact(string(v.Raw), []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			return nil, err
		}
		if len(v.Keys) != 1 || len(v.Keys[0].Candidates) != 1 {
			return nil, credential.ErrRefused
		}
		public, err := v.Keys[0].Candidates[0].CryptoKey()
		if err != nil {
			return nil, err
		}
		if _, err = token.Verify(public); err != nil {
			return nil, fmt.Errorf("%w: %w", credential.ErrRefused, err)
		}
		return credential.ProofVerification{Candidates: []int{0}, Algorithm: "ES256", RawDigest: base64.RawURLEncoding.EncodeToString(hashBytes(v.Raw)), At: v.Now}, nil
	case "format.create_presentation_signing_input":
		return struct {
			Message   []byte        `json:"message"`
			Algorithm key.Algorithm `json:"algorithm"`
			State     any           `json:"state"`
		}{[]byte("consent"), key.AlgorithmES256, "consent"}, nil
	case "format.finish_presentation":
		return presentation.Presentation{Token: []byte(`"proof"`)}, nil
	}
	return nil, fmt.Errorf("unknown format method")
}

func (h *Host) HTTPOutput(data []byte) (any, error) {
	r, err := Decode[struct {
		Method string              `json:"method"`
		URL    string              `json:"url"`
		Header map[string][]string `json:"header"`
		Body   []byte              `json:"body"`
	}](data)
	if err != nil {
		return nil, err
	}
	var value any
	switch {
	case strings.Contains(r.URL, ".well-known/openid-credential-issuer"):
		value = map[string]any{"credential_issuer": "https://issuer.example", "credential_endpoint": "https://issuer.example/credential", "nonce_endpoint": "https://issuer.example/nonce", "credential_configurations_supported": map[string]any{"degree": map[string]any{"format": "dc+sd-jwt", "scope": "degree", "cryptographic_binding_methods_supported": []string{"jwk"}, "proof_types_supported": map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": []string{"ES256"}, "key_attestations_required": map[string]any{}}}}}}
	case strings.Contains(r.URL, ".well-known/oauth-authorization-server"):
		value = map[string]any{"issuer": "https://issuer.example", "token_endpoint": "https://issuer.example/token", "authorization_endpoint": "https://issuer.example/authorize", "pushed_authorization_request_endpoint": "https://issuer.example/par", "code_challenge_methods_supported": []string{"S256"}, "dpop_signing_alg_values_supported": []string{"ES256"}, "token_endpoint_auth_methods_supported": []string{"attest_jwt_client_auth"}, "grant_types_supported": []string{"urn:ietf:params:oauth:grant-type:pre-authorized_code", "authorization_code", "refresh_token"}, "scopes_supported": []string{"degree"}}
	case strings.HasSuffix(r.URL, "/token"):
		value = map[string]any{"access_token": "secret", "token_type": "DPoP", "authorization_details": []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"dataset"}}}}
	case strings.HasSuffix(r.URL, "/credential"):
		return nil, fmt.Errorf("%w: host credential endpoint offline", wallet.ErrUnavailable)
	case strings.HasSuffix(r.URL, "/nonce"):
		value = map[string]any{"c_nonce": "nonce"}
	default:
		return nil, fmt.Errorf("unexpected HTTP %s %s", r.Method, r.URL)
	}
	body, err := abi.Marshal(value)
	return struct {
		Status int                 `json:"status_code"`
		Header map[string][]string `json:"header"`
		Body   []byte              `json:"body"`
	}{200, map[string][]string{"Content-Type": {"application/json"}}, body}, err
}

// NewKeys gives every holder key its own private key.
func (h *Host) NewKeys(allocation key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	out := make([]key.Ref, spec.Count)
	for n := range out {
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		raw, err := (jose.JSONWebKey{Key: private.Public()}).MarshalJSON()
		if err != nil {
			return nil, err
		}
		public, err := key.ParsePublicKey(raw)
		if err != nil {
			return nil, err
		}
		h.next++
		id := fmt.Sprintf("key-%d", h.next)
		out[n] = key.Ref{ID: id, Algorithm: spec.Algorithm, Public: public}
		h.Keys[id], h.Holders[id] = out[n], private
		if allocation != "" {
			h.Allocations[allocation] = append(h.Allocations[allocation], id)
		}
	}
	return out, nil
}
