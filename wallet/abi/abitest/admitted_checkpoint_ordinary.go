package abitest

import (
	"encoding/json/jsontext"
	"errors"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
)

// requireOrdinaryRefusal requires that restore refuses raw, an admitted
// checkpoint, as an unsupported revision in the result shape every restore
// refusal has: one null Flow and no handle. A malformed and an unknown
// revision checkpoint keep that shape and their own codes.
func requireOrdinaryRefusal(t *testing.T, restore func([]byte) ([]jsontext.Value, error), raw []byte) {
	t.Helper()
	for _, c := range []struct {
		name   string
		raw    []byte
		want   error
		reason string
	}{
		{"admitted checkpoint", raw, credential.ErrSchema, "candidate revision"},
		{"malformed checkpoint", []byte(`{"Version":7}`), oid4vci.ErrMalformed, "missing checkpoint"},
		{"unknown revision", []byte(`{"Version":9}`), credential.ErrSchema, "checkpoint version 9"},
	} {
		out, err := restore(c.raw)
		var refusal *abi.Error
		if !errors.Is(err, c.want) || !errors.As(err, &refusal) || len(out) != 1 || string(out[0]) != "null" {
			t.Fatalf("%s: restore = %s, %v", c.name, out, err)
		}
		if !strings.Contains(err.Error(), c.reason) {
			t.Fatalf("%s: refused for another reason: %v", c.name, err)
		}
	}
}

// admittedCheckpoint is a version 8 checkpoint that flow.checkpoint wrote for
// an authorized admitted Flow of TestOpAdmittedCheckpoint's host. A build
// without the candidate tag cannot write one, so its refusal test reads it.
const admittedCheckpoint = `{"GrantID":"","Attestation":{"AuthorizationServer":"https://issuer.example","JWT":"eyJhbGciOiJFUzI1NiIsInR5cCI6Im9hdXRoLWNsaWVudC1hdHRlc3RhdGlvbitqd3QifQ.eyJjbmYiOnsiandrIjp7Imt0eSI6IkVDIiwiY3J2IjoiUC0yNTYiLCJ4IjoicGtGc1pnQlZHSE1KUWU3UWxEYkp2aXpxb3FyS0QtLWUxNFpnQzNYZ1EzZyIsInkiOiJqYVFkcHhCZGhhY3JqdzhrOWdMWFZ5cmU4SDNVcFB2ODZwSy1jdE9KQ0hjIn19LCJleHAiOjE3OTY2NzcyMjIsImlhdCI6MTc5NjY3MzYyMiwiaXNzIjoiaHR0cHM6Ly9hdHRlc3Rlci5leGFtcGxlIiwic3ViIjoiY2xpZW50In0.UOatyC-2ttg2IYqAvxirU5nQATqeqUrqUf6TOh_AN1n0qNerDTyVpWkDL6Sk3e6KxV55DlrpN3714ad8oBBqDw","ClientID":"client","Instance":{"ID":"refresh-key-1","Public":{"JWK":{"kty":"EC","crv":"P-256","x":"pkFsZgBVGHMJQe7QlDbJvizqoqrKD--e14ZgC3XgQ3g","y":"jaQdpxBdhacrjw8k9gLXVyre8H3UpPv86pK-ctOJCHc"}},"Algorithm":"ES256"},"Challenge":"","Generated":true,"WalletManaged":true},"AuthorizationState":{"State":"","CodeVerifier":"","RedirectURI":"","ClientID":""},"ClientID":"client","TokenExpiresAt":"0001-01-01T00:00:00Z","Version":8,"Stage":3,"Issuance":null,"View":{"CredentialIssuer":"https://issuer.example","IssuerDisplay":[],"Configurations":[{"ID":"degree","Format":"dc+sd-jwt","Display":null}],"Grant":"urn:ietf:params:oauth:grant-type:pre-authorized_code","TxCode":null},"Grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"issuer_state":"","authorization_server":"","pre-authorized_code":"code","tx_code":null}},"Metadata":{"credential_issuer":"https://issuer.example","authorization_servers":null,"credential_endpoint":"https://issuer.example/credential","nonce_endpoint":"https://issuer.example/nonce","deferred_credential_endpoint":"","notification_endpoint":"","credential_configurations_supported":{"degree":{"cryptographic_binding_methods_supported":["jwk"],"proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ES256"],"key_attestations_required":{"key_storage":null,"user_authentication":null}}},"format":"dc+sd-jwt","scope":"degree","credential_metadata":{"display":null,"claims":null}}},"display":null,"batch_credential_issuance":null},"Authorization":{"challenge_endpoint":"","client_attestation_pop_signing_alg_values_supported":null,"require_pushed_authorization_requests":false,"code_challenge_methods_supported":["S256"],"dpop_signing_alg_values_supported":["ES256"],"pre-authorized_grant_anonymous_access_supported":false,"token_endpoint_auth_methods_supported":["attest_jwt_client_auth"],"authorization_response_iss_parameter_supported":false,"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/authorize","token_endpoint":"https://issuer.example/token","pushed_authorization_request_endpoint":"https://issuer.example/par","grant_types_supported":["urn:ietf:params:oauth:grant-type:pre-authorized_code","authorization_code","refresh_token"]},"Snapshots":{"degree":{"CredentialIssuer":"https://issuer.example","ConfigurationID":"degree","Display":null,"ClaimDisplay":null}},"Token":{"access_token":"access-1","token_type":"DPoP","refresh_token":"original","authorization_details":[{"type":"openid_credential","credential_configuration_id":"degree","credential_identifiers":["dataset"]}]},"DPoP":{"ID":"refresh-key-2","Public":{"JWK":{"kty":"EC","crv":"P-256","x":"70eC8EcIRmWzWrqRKZVER33KWsylgG1acaQ9sq_EQaU","y":"w97qM6vjg4u0PtYfqcL64351PDWMUf2lokKqOCkpfOQ"}},"Algorithm":"ES256"},"Nonces":null,"Targets":[{"ConfigurationID":"degree","Identifier":"dataset"}],"TargetIndex":0,"PendingToken":{"Origin":"initial","StatusCode":200,"Header":{"Content-Type":["application/json"]},"Body":"eyJhY2Nlc3NfdG9rZW4iOiJhY2Nlc3MtMSIsImF1dGhvcml6YXRpb25fZGV0YWlscyI6W3siY3JlZGVudGlhbF9jb25maWd1cmF0aW9uX2lkIjoiZGVncmVlIiwiY3JlZGVudGlhbF9pZGVudGlmaWVycyI6WyJkYXRhc2V0Il0sInR5cGUiOiJvcGVuaWRfY3JlZGVudGlhbCJ9XSwicmVmcmVzaF90b2tlbiI6Im9yaWdpbmFsIiwidG9rZW5fdHlwZSI6IkRQb1AifQ==","RequestStartedAt":"2026-12-07T20:00:22.295811189Z","ReceivedAt":"2026-12-07T20:00:22.296208477Z","RequestContext":{"AuthorizationDetailsUsed":false,"TokenDetailsUsed":false,"ScopeConfigurations":null,"PreAuthorizedConfigurations":["degree"],"Known":true},"Original":null,"Mapping":null,"Candidate":null,"Version":0,"Disposition":"initial_authorized"},"RequestContext":{"AuthorizationDetailsUsed":false,"TokenDetailsUsed":false,"ScopeConfigurations":null,"PreAuthorizedConfigurations":["degree"],"Known":true},"TokenExpiry":"unknown","GrantVersion":0,"TerminalRecovery":null,"FlowID":"RQRFX5HBWYWE77AFIIRPR5SHXI","Admission":{"Ref":{"Namespace":"173793c1fa1580fa6114eb2d27d93c88","ID":"a/1"},"Deadline":"2027-01-06T20:00:22.286285585Z"},"ReservedGrant":"173793c1fa1580fa6114eb2d27d93c88/g/1","TargetAttempt":0,"TargetDispatch":""}`
