package oid4vp

import (
	"encoding/hex"
	json "encoding/json/v2"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/trustknots/vcknots/wallet/presentation"
)

func TestMdocSessionTranscript(t *testing.T) {
	// OpenID4VP 1.0 Appendix B.2.6 test vectors.
	const jwk = `{"kty":"EC","crv":"P-256","x":"DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0","y":"XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc"}`
	const nonce = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA"
	var recipient jose.JSONWebKey
	require.NoError(t, json.Unmarshal([]byte(jwk), &recipient))
	redirect := request{
		Request:  presentation.Request{Channel: presentation.ChannelRedirect, Nonce: nonce},
		ClientID: "x509_san_dns:example.com", ResponseURI: "https://example.com/response",
		Encryption: &responseEncryption{Key: recipient},
	}
	dcapi := request{
		Request: presentation.Request{
			Channel: presentation.ChannelDCAPI, Nonce: nonce,
			Origin: "https://example.com", ProofAudience: "origin:https://example.com",
		},
		Encryption: &responseEncryption{Key: recipient},
	}
	for _, tc := range []struct {
		name    string
		request request
		want    string
	}{
		{"redirect", redirect, "83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"},
		{"dc_api", dcapi, "83f6f682764f70656e4944345650444341504948616e646f7665725820fbece366f4212f9762c74cfdbf83b8c69e371d5d68cea09cb4c48ca6daab761a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := mdocTranscript(tc.request)
			require.NoError(t, err)
			require.Equal(t, tc.want, hex.EncodeToString(raw))
			tc.request.Encryption = nil
			unencrypted, err := mdocTranscript(tc.request)
			require.NoError(t, err)
			require.NotEqual(t, raw, unencrypted)
		})
	}
}
