package serverexample

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func TestServerExamples(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips the external Node/TypeScript server")
	}
	if _, err := os.Stat("../../../server/core/lib/app.js"); err != nil {
		t.Skip("actual routers require pnpm install --frozen-lockfile and pnpm --filter @trustknots/server-core... build")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("actual routers require Node")
	}
	root, err := filepath.Abs(DefaultRootsPath)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "node", "testdata/server.mjs")
	cmd.Env = append(os.Environ(), "NODE_EXTRA_CA_CERTS="+root)
	cmd.Stderr = &stderr
	input, err := cmd.StdinPipe()
	require.NoError(t, err)
	output, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Logf("actual HTTPS server pid=%d argv=%q", cmd.Process.Pid, cmd.Args)
	t.Cleanup(func() {
		require.NoError(t, input.Close())
		err := cmd.Wait()
		cancel()
		if stderr.Len() > 0 {
			t.Logf("server stderr: %s", stderr.String())
		}
		if err != nil {
			t.Errorf("server exit=%v", err)
		}
	})
	var ready struct {
		BaseURL string
		Leaf    string
		Root    string
	}
	if err := json.NewDecoder(output).Decode(&ready); err != nil {
		t.Fatalf("server readiness: %v", err)
	}
	require.NotEmpty(t, ready.BaseURL)
	assert.NotEqual(t, ready.Leaf, ready.Root)
	client, err := NewHTTPClient(root)
	require.NoError(t, err)
	for _, directory := range []string{"server_integration_sdjwt", "server_integration_sdjwt+kbjwt", "server_integration_jwtvc"} {
		t.Run(directory, func(t *testing.T) {
			example := exec.CommandContext(ctx, "go", "run", ".")
			example.Dir = filepath.Join("..", directory)
			example.Env = append(os.Environ(), "VCKNOTS_SERVER_URL="+ready.BaseURL, "VCKNOTS_TLS_CA_PATH="+root, "VCKNOTS_CERT_PATH="+root)
			raw, err := example.CombinedOutput()
			require.NoError(t, err, "actual example: %s", raw)
			assert.Contains(t, string(raw), "Credential presented successfully")
			t.Logf("actual CLI %s: %s", directory, strings.TrimSpace(string(raw)))
		})
	}
	t.Run("positional URI", func(t *testing.T) {
		invocation, err := FetchPresentationRequest(ctx, client, ready.BaseURL, "/callback", map[string]any{"credentials": []map[string]any{{"id": "identity", "format": "dc+sd-jwt", "claims": []map[string]any{{"path": []string{"given_name"}}}}}})
		require.NoError(t, err)
		example := exec.CommandContext(ctx, "go", "run", ".", invocation)
		example.Dir = "../server_integration_sdjwt"
		example.Env = append(os.Environ(), "VCKNOTS_SERVER_URL="+ready.BaseURL, "VCKNOTS_TLS_CA_PATH="+root, "VCKNOTS_CERT_PATH="+root)
		raw, err := example.CombinedOutput()
		require.NoError(t, err, "positional CLI: %s", raw)
		assert.Contains(t, string(raw), "Credential presented successfully")
	})
	t.Run("authenticated wrong type", func(t *testing.T) {
		response, err := client.Post(ready.BaseURL+"/__wrong-type", "application/json", nil)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		require.Equal(t, 204, response.StatusCode)
		example := exec.CommandContext(ctx, "go", "run", ".")
		example.Dir = "../server_integration_jwtvc"
		example.Env = append(os.Environ(), "VCKNOTS_SERVER_URL="+ready.BaseURL, "VCKNOTS_TLS_CA_PATH="+root, "VCKNOTS_CERT_PATH="+root)
		raw, err := example.CombinedOutput()
		require.Error(t, err, "wrong-type CLI: %s", raw)
		assert.Contains(t, string(raw), "Integration failed")
		assert.Contains(t, string(raw), "error=failed")
		assert.NotContains(t, string(raw), presentation.ErrUnsatisfied.Error())
		assert.NotContains(t, string(raw), wallet.ErrUnavailable.Error())
		assert.NotContains(t, string(raw), "Credential presented successfully")
		t.Logf("wrong-type CLI refusal: %s", strings.TrimSpace(string(raw)))
	})
	response, err := client.Get(ready.BaseURL + "/__stats")
	require.NoError(t, err)
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Error(err)
		}
	}()
	raw, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	var stats struct {
		Requests []struct {
			Path   string
			Status int
		}
		TokenAttempts []struct {
			Status                                                                            int
			ClientID, Kid, Algorithm, Audience, AssertionJTI, DpopJTI, DpopKey, RegisteredKey string
		}
		Credentials []struct{ Issuer, Kid, Algorithm, Digest string }
		KeyBindings []struct {
			Audience, Nonce, Digest string
			SignatureVerified       bool
		}
		RequestCertificates []struct {
			Count      int
			Leaf, Root string
			State      string
			TypeValues [][]string
		}
		CallbackResponses []struct {
			Path, Error, State, ContentType, ResponseBody, FormBody string
			Status                                                  int
			HasVPToken                                              bool
			Fields                                                  []string
		}
	}
	require.NoError(t, json.Unmarshal(raw, &stats))
	t.Logf("actual server observations: %s", raw)
	require.Len(t, stats.KeyBindings, 2)
	for _, binding := range stats.KeyBindings {
		assert.Equal(t, "x509_san_dns:localhost", binding.Audience)
		assert.NotEmpty(t, binding.Nonce)
		assert.NotEmpty(t, binding.Digest)
		assert.True(t, binding.SignatureVerified)
	}
	require.Len(t, stats.Credentials, 4)
	for _, credential := range stats.Credentials {
		assert.Equal(t, ready.BaseURL, credential.Issuer)
		assert.NotEmpty(t, credential.Kid)
		assert.Equal(t, "ES256", credential.Algorithm)
		assert.NotEmpty(t, credential.Digest)
	}
	successes := 0
	assertionJTIs, dpopJTIs := map[string]bool{}, map[string]bool{}
	for _, attempt := range stats.TokenAttempts {
		assert.Equal(t, "test-client-id", attempt.ClientID)
		assert.Equal(t, "client-key-1", attempt.Kid)
		assert.Equal(t, "ES256", attempt.Algorithm)
		assert.Equal(t, "https://authz.example.com", attempt.Audience)
		assert.NotEmpty(t, attempt.DpopKey)
		assert.NotEqual(t, attempt.RegisteredKey, attempt.DpopKey)
		assert.NotEmpty(t, attempt.AssertionJTI)
		assert.NotEmpty(t, attempt.DpopJTI)
		assert.False(t, assertionJTIs[attempt.AssertionJTI])
		assert.False(t, dpopJTIs[attempt.DpopJTI])
		assertionJTIs[attempt.AssertionJTI], dpopJTIs[attempt.DpopJTI] = true, true
		if attempt.Status == 200 {
			successes++
		}
	}
	assert.Equal(t, 4, successes)
	require.Len(t, stats.RequestCertificates, 5)
	normalTypes, wrongTypes := 0, 0
	wrongState := ""
	states := map[string]bool{}
	for _, chain := range stats.RequestCertificates {
		assert.Equal(t, 1, chain.Count)
		assert.Equal(t, ready.Leaf, chain.Leaf)
		assert.Equal(t, ready.Root, chain.Root)
		assert.NotEqual(t, chain.Leaf, chain.Root)
		assert.NotEmpty(t, chain.State)
		assert.False(t, states[chain.State], "separate presentation requests must not reuse active state")
		states[chain.State] = true
		if len(chain.TypeValues) != 0 {
			require.Len(t, chain.TypeValues, 1)
			degree := "UniversityDegreeCredential"
			if slices.Contains(chain.TypeValues[0], "DifferentDegreeCredential") {
				degree = "DifferentDegreeCredential"
				wrongTypes++
				wrongState = chain.State
			} else {
				normalTypes++
			}
			assert.ElementsMatch(t, []string{"https://www.w3.org/2018/credentials#VerifiableCredential", degree}, chain.TypeValues[0])
		}
	}
	assert.Equal(t, 1, normalTypes)
	assert.Equal(t, 1, wrongTypes)
	assert.Len(t, stats.CallbackResponses, 5)
	denied := 0
	verified := map[string]int{}
	for _, response := range stats.CallbackResponses {
		if response.Error != "" {
			denied++
			assert.Equal(t, "access_denied", response.Error)
			assert.False(t, response.HasVPToken)
			assert.ElementsMatch(t, []string{"error", "state"}, response.Fields)
			assert.Equal(t, "/callback", response.Path)
			assert.Equal(t, wrongState, response.State)
			assert.Equal(t, 200, response.Status)
			assert.Equal(t, "application/json", response.ContentType)
			assert.JSONEq(t, `{}`, response.ResponseBody)
			assert.Equal(t, url.Values{"error": {"access_denied"}, "state": {wrongState}}.Encode(), response.FormBody)
			for _, state := range []string{response.State + "-unknown", response.State} {
				replay, err := client.PostForm(ready.BaseURL+response.Path, url.Values{"error": {"access_denied"}, "state": {state}})
				require.NoError(t, err)
				body, err := io.ReadAll(replay.Body)
				require.NoError(t, replay.Body.Close())
				require.NoError(t, err)
				assert.Equal(t, 400, replay.StatusCode)
				t.Logf("unknown/replayed denial state=%q status=%d body=%s", state, replay.StatusCode, body)
			}
		} else {
			assert.True(t, response.HasVPToken)
			assert.Equal(t, 200, response.Status)
			verified[response.Path]++
		}
	}
	assert.Equal(t, 1, denied)
	counts := map[string]int{}
	for _, request := range stats.Requests {
		if request.Status == 200 {
			counts[request.Path]++
		}
	}
	assert.GreaterOrEqual(t, counts["/.well-known/jwt-vc-issuer"], 3)
	assert.Equal(t, 3, verified["/callback"])
	assert.Equal(t, 1, verified["/callback-kbjwt"])
}
