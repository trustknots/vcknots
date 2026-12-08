package main

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

const childModeEnv = "CONFORMANCE_SDJWT_TEST_CHILD"

// TestChildCommand is the subprocess body of TestReceiveAndPresentInSeparateProcesses.
func TestChildCommand(t *testing.T) {
	mode := os.Getenv(childModeEnv)
	if mode == "" {
		return
	}
	f := tlsFixture{certPath: os.Getenv("CONFORMANCE_SDJWT_TEST_ROOTS")}
	r := newProfileWallet(t, f, os.Getenv("CONFORMANCE_SDJWT_TEST_STORE"), "standard")
	defer func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	}()
	r.logger = slog.New(slog.NewTextHandler(os.Stdout, nil))
	uri := os.Getenv("CONFORMANCE_SDJWT_TEST_URI")
	switch mode {
	case "receive":
		require.NoError(t, r.receive(t.Context(), uri, ""))
	case "present":
		require.NoError(t, r.presentAndReport(t.Context(), uri))
	default:
		t.Fatalf("unknown child mode %q", mode)
	}
}

func TestReceiveAndPresentInSeparateProcesses(t *testing.T) {
	cleanEnvironment(t)
	var mu sync.Mutex
	var holder *jose.JSONWebKey
	var dpopThumb []byte
	var credentials, callbacks atomic.Int32
	var f tlsFixture
	f = newTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/.well-known/openid-credential-issuer":
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"credential_issuer": f.server.URL, "credential_endpoint": f.server.URL + "/credential", "credential_configurations_supported": map[string]any{"degree": map[string]any{"format": "dc+sd-jwt", "vct": "urn:example:degree", "cryptographic_binding_methods_supported": []string{"jwk"}, "proof_types_supported": map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": []string{"ES256"}}}}}}))
		case "/.well-known/oauth-authorization-server":
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"grant_types_supported": []string{"urn:ietf:params:oauth:grant-type:pre-authorized_code"}, "issuer": f.server.URL, "token_endpoint": f.server.URL + "/token", "token_endpoint_auth_methods_supported": []string{"private_key_jwt"}, "token_endpoint_auth_signing_alg_values_supported": []string{"ES256"}, "dpop_signing_alg_values_supported": []string{"ES256"}}))
		case "/token":
			require.NoError(t, r.ParseForm())
			require.NotEmpty(t, r.Form.Get("client_assertion"))
			proof, err := jose.ParseSignedCompact(r.Header.Get("DPoP"), []jose.SignatureAlgorithm{jose.ES256})
			require.NoError(t, err)
			dpopThumb, err = proof.Signatures[0].Header.JSONWebKey.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "DPoP", "expires_in": 300}))
		case "/credential":
			credentials.Add(1)
			checkSenderProof(t, r, f.server.URL+"/credential", base64.RawURLEncoding.EncodeToString(dpopThumb))
			var body struct {
				Proofs struct {
					JWT []string `json:"jwt"`
				} `json:"proofs"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			require.Len(t, body.Proofs.JWT, 1)
			proof, err := jose.ParseSignedCompact(body.Proofs.JWT[0], []jose.SignatureAlgorithm{jose.ES256})
			require.NoError(t, err)
			holder = proof.Signatures[0].Header.JSONWebKey
			_, err = proof.Verify(holder.Key)
			require.NoError(t, err)
			holderThumb, err := holder.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			require.NotEqual(t, dpopThumb, holderThumb)
			raw := boundCredential(t, f, publicMap(t, *holder))
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"credentials": []any{map[string]any{"credential": string(raw)}}}))
		case "/callback":
			callbacks.Add(1)
			require.NoError(t, r.ParseForm())
			var tokens map[string][]string
			require.NoError(t, json.Unmarshal([]byte(r.Form.Get("vp_token")), &tokens))
			require.Len(t, tokens["identity"], 1)
			parts := strings.Split(tokens["identity"][0], "~")
			require.Len(t, parts, 3, "only the requested disclosure is sent")
			disclosure, err := base64.RawURLEncoding.DecodeString(parts[1])
			require.NoError(t, err)
			require.JSONEq(t, `["salt","given_name","Alice"]`, string(disclosure))
			require.NotNil(t, holder, "presentation must use the holder key issued to the first process")
			kb, err := jose.ParseSignedCompact(parts[2], []jose.SignatureAlgorithm{jose.ES256})
			require.NoError(t, err)
			payload, err := kb.Verify(holder.Key)
			require.NoError(t, err)
			var claims map[string]any
			require.NoError(t, json.Unmarshal(payload, &claims))
			require.Equal(t, "process-nonce", claims["nonce"])
			require.Equal(t, "x509_san_dns:localhost", claims["aud"])
			digest := sha256.Sum256([]byte(strings.Join(parts[:2], "~") + "~"))
			require.Equal(t, base64.RawURLEncoding.EncodeToString(digest[:]), claims["sd_hash"])
			_, err = w.Write([]byte(`{"redirect_uri":"` + f.server.URL + `/done"}`))
			require.NoError(t, err)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	configureClient(t, f.server.URL, "https://independent.example/audience")
	t.Setenv("OID4VCI_DPOP", "1")
	store := privateTempDir(t)
	child := func(mode, uri string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestChildCommand$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), childModeEnv+"="+mode, "CONFORMANCE_SDJWT_TEST_URI="+uri, "CONFORMANCE_SDJWT_TEST_ROOTS="+f.certPath, "CONFORMANCE_SDJWT_TEST_STORE="+store)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		require.Contains(t, string(out), "--- PASS: TestChildCommand")
		return string(out)
	}
	offer, err := json.Marshal(map[string]any{"credential_issuer": f.server.URL, "credential_configuration_ids": []string{"degree"}, "grants": map[string]any{"urn:ietf:params:oauth:grant-type:pre-authorized_code": map[string]any{"pre-authorized_code": "code"}}})
	require.NoError(t, err)
	child("receive", "openid-credential-offer://?"+url.Values{"credential_offer": {string(offer)}}.Encode())
	require.EqualValues(t, 1, credentials.Load())
	request := signJWT(t, f.key, f.cert, "oauth-authz-req+jwt", map[string]any{
		"aud": "https://self-issued.me/v2", "client_id": "x509_san_dns:localhost", "response_type": "vp_token", "response_mode": "direct_post", "response_uri": f.server.URL + "/callback", "nonce": "process-nonce",
		"dcql_query": map[string]any{"credentials": []any{map[string]any{"id": "identity", "format": "dc+sd-jwt", "meta": map[string]any{"vct_values": []string{"urn:example:degree"}}, "claims": []any{map[string]any{"path": []string{"given_name"}}}}}},
	})
	out := child("present", "openid4vp://?"+url.Values{"client_id": {"x509_san_dns:localhost"}, "request": {request}}.Encode())
	require.EqualValues(t, 1, callbacks.Load())
	require.Contains(t, out, "redirect_uri="+f.server.URL+"/done")
}

func TestMainObservationSecrets(t *testing.T) {
	if os.Getenv("WALLET_OBSERVATION_CHILD") == "1" {
		os.Args = []string{"example", "credential-input"}
		main()
		return
	}
	const marker = "example-private-marker"
	command := exec.Command(os.Args[0], "-test.run=^TestMainObservationSecrets$")
	command.Env = []string{"WALLET_OBSERVATION_CHILD=1", "VCKNOTS_SERVER_URL=https://unused.example", "VCKNOTS_CERT_PATH=" + filepath.Join(t.TempDir(), marker), "OID4VC_PROFILE=standard", "OID4VC_STORE=" + filepath.Join(t.TempDir(), marker, "child"), "OID4VC_TLS_ROOTS=" + filepath.Join(t.TempDir(), marker)}
	output, err := command.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("example failure exit=%v output=%s", err, output)
	}
	if strings.Contains(string(output), marker) {
		t.Error("automatic example error output contains protected marker")
	}
	if !strings.Contains(string(output), "level=ERROR") || !strings.Contains(string(output), "failed") {
		t.Fatalf("example operation diagnostic missing: %s", output)
	}
}
