package abitest

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json/jsontext"
	"fmt"
	"math/big"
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
)

type opHost struct {
	root        []byte
	t           *testing.T
	private     *ecdsa.PrivateKey
	public      key.PublicKey
	certificate []byte
	repository  wallet.Repository
	keys        map[string]key.Ref
	calls       map[string]int
	nested      func() error
	logs        [][]byte
	deleteError error
}

func newOpHost(t *testing.T) *opHost {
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
	return &opHost{t: t, private: private, public: public, certificate: cert, root: root, repository: mem.New(), keys: map[string]key.Ref{}, calls: map[string]int{}}
}

func (h *opHost) jwt(claims any, typ string) string {
	h.t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: h.private}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		h.t.Fatal(err)
	}
	data, err := abi.Marshal(claims)
	if err != nil {
		h.t.Fatal(err)
	}
	signed, err := signer.Sign(data)
	if err != nil {
		h.t.Fatal(err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		h.t.Fatal(err)
	}
	return raw
}

func (h *opHost) sdjwt() []byte {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: h.private}, (&jose.SignerOptions{}).WithType("dc+sd-jwt").WithHeader("x5c", []string{base64.StdEncoding.EncodeToString(h.certificate)}))
	if err != nil {
		h.t.Fatal(err)
	}
	signed, err := signer.Sign([]byte(`{"vct":"https://type.example/id","name":"Ada"}`))
	if err != nil {
		h.t.Fatal(err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		h.t.Fatal(err)
	}
	return []byte(raw + "~")
}

func (h *opHost) raw(name, bound string) []byte {
	return []byte(h.jwt(map[string]any{"name": name, "bound_key": bound}, "abi-fixture"))
}

func (h *opHost) host(ctx context.Context, method string, data []byte) ([]byte, error) {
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
	h.calls[method]++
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

func (h *opHost) output(ctx context.Context, method string, data []byte) (any, error) {
	if strings.HasPrefix(method, "repository.") {
		if method == "repository.list" && h.nested != nil {
			if err := h.nested(); err != nil {
				return nil, err
			}
		}
		return repositoryOutput(ctx, h.repository, method, data)
	}
	switch method {
	case "key_store.algorithms":
		return []key.Algorithm{key.AlgorithmES256}, nil
	case "key_store.generate":
		spec, err := input[key.Spec](data)
		if err != nil {
			return nil, err
		}
		out := make([]key.Ref, spec.Count)
		for n := range out {
			id := fmt.Sprintf("key-%d", len(h.keys)+1)
			out[n] = key.Ref{ID: id, Algorithm: spec.Algorithm, Public: h.public}
			h.keys[id] = out[n]
		}
		return out, nil
	case "key_store.sign":
		r, err := input[struct {
			ID        string        `json:"id"`
			Algorithm key.Algorithm `json:"algorithm"`
			Message   []byte        `json:"message"`
		}](data)
		if err != nil {
			return nil, err
		}
		if _, ok := h.keys[r.ID]; !ok {
			return nil, key.ErrInvalidated
		}
		digest := sha256.Sum256(r.Message)
		signature, err := ecdsa.SignASN1(rand.Reader, h.private, digest[:])
		return struct {
			Signature []byte `json:"signature"`
			Encoding  string `json:"encoding"`
		}{signature, "der"}, err
	case "key_store.delete":
		if h.deleteError != nil {
			return nil, h.deleteError
		}
		ids, err := input[[]string](data)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			delete(h.keys, id)
		}
		return struct{}{}, nil
	case "roots_of_trust.roots":
		return []credential.RootOfTrust{{Certificate: h.root}}, nil

	case "type_metadata.fetch":
		return nil, fmt.Errorf("%w: host metadata offline", wallet.ErrUnavailable)
	case "log.handle":
		h.logs = append(h.logs, append([]byte(nil), data...))
		return struct{}{}, nil
	case "key_attester.attest":
		r, err := input[oid4vci.KeyAttestationRequest](data)
		if err != nil {
			return nil, err
		}
		token := h.jwt(map[string]any{"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "aud": r.Audience, "nonce": r.Nonce, "attested_keys": r.Keys}, "key-attestation+jwt")
		return struct {
			JWT string `json:"jwt"`
		}{token}, nil
	case "wallet_attester.attest":
		r, err := input[struct {
			InstanceKey         key.PublicKey `json:"instance_key"`
			AuthorizationServer string        `json:"authorization_server"`
		}](data)
		if err != nil {
			return nil, err
		}
		jwt := h.jwt(map[string]any{"iss": "https://attester.example", "sub": "client", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "cnf": map[string]any{"jwk": r.InstanceKey}}, "oauth-client-attestation+jwt")
		return struct {
			JWT      string `json:"jwt"`
			ClientID string `json:"client_id"`
		}{jwt, "client"}, nil
	case "http.round_trip":
		return h.httpOutput(data)
	case "format.parse", "format.verify_proof", "format.present", "format.finish":
		return h.formatOutput(method, data)
	default:
		return nil, fmt.Errorf("unexpected op host call %q", method)
	}
}
func hashBytes(data []byte) []byte { sum := sha256.Sum256(data); return sum[:] }
func (h *opHost) formatOutput(method string, data []byte) (any, error) {
	r, err := input[struct {
		Format string         `json:"format"`
		Value  jsontext.Value `json:"value"`
	}](data)
	if err != nil {
		return nil, err
	}
	switch method {
	case "format.parse":
		raw, err := input[[]byte](r.Value)
		if err != nil {
			return nil, err
		}
		token, err := jose.ParseSignedCompact(string(raw), []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			return nil, credential.ErrRefused
		}
		claims, err := input[map[string]string](token.UnsafePayloadWithoutVerification())
		if err != nil {
			return nil, err
		}
		parsed := credential.ParsedCredential{Format: r.Format, ClaimedIssuer: "https://issuer.example", Types: []string{"degree"}, Claims: credential.Claims{"name": claims["name"]}, KeyLocators: []credential.KeyLocator{{X5C: [][]byte{h.certificate}}}, Disclosure: credential.Disclosure{Selectable: true, Items: []credential.DisclosableClaim{{Path: credential.ClaimPath{"name"}}}}}
		if bound := claims["bound_key"]; bound != "" {
			parsed.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: h.keys[bound].Public}
		}
		return credential.NewParsedCredential(raw, parsed)
	case "format.verify_proof":
		v, err := input[struct {
			Raw  []byte                 `json:"raw"`
			Keys []credential.IssuerKey `json:"keys"`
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
		return credential.ProofVerification{Candidates: []int{0}, Algorithm: "ES256", RawDigest: base64.RawURLEncoding.EncodeToString(hashBytes(v.Raw)), At: time.Now()}, nil
	case "format.present":
		return struct {
			Message   []byte        `json:"message"`
			Algorithm key.Algorithm `json:"algorithm"`
			State     any           `json:"state"`
		}{[]byte("consent"), key.AlgorithmES256, "consent"}, nil
	case "format.finish":
		return presentation.Presentation{Token: []byte(`"proof"`)}, nil
	}
	return nil, fmt.Errorf("unknown format method")
}

func (h *opHost) httpOutput(data []byte) (any, error) {
	r, err := input[struct {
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
