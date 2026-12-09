package abi

import (
	"encoding"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/formatwire"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/trust"
)

var wireTypes = map[reflect.Type]reflect.Type{
	reflect.TypeFor[wallet.IssuanceEnd]():                   reflect.TypeFor[wireIssuanceEnd](),
	reflect.TypeFor[wallet.IssuanceEndRequest]():            reflect.TypeFor[wireIssuanceEndRequest](),
	reflect.TypeFor[wallet.IssuanceKeyDeletions]():          reflect.TypeFor[wireIssuanceKeyDeletions](),
	reflect.TypeFor[wallet.KeyAllocation]():                 reflect.TypeFor[wireKeyAllocation](),
	reflect.TypeFor[wallet.BatchResult]():                   reflect.TypeFor[wireBatchResult](),
	reflect.TypeFor[wallet.GrantUpdate]():                   reflect.TypeFor[wireGrantUpdate](),
	reflect.TypeFor[wallet.RefreshGrant]():                  reflect.TypeFor[wireRefreshGrant](),
	reflect.TypeFor[wallet.RefreshDataset]():                reflect.TypeFor[wireRefreshDataset](),
	reflect.TypeFor[credential.StatusMessage]():             reflect.TypeFor[formatwire.StatusMessage](),
	reflect.TypeFor[credential.DeletionEvent]():             reflect.TypeFor[opWirecredentialDeletionEvent](),
	reflect.TypeFor[credential.StorageEvent]():              reflect.TypeFor[opWirecredentialStorageEvent](),
	reflect.TypeFor[credential.Expectation]():               reflect.TypeFor[opWirecredentialExpectation](),
	reflect.TypeFor[credential.StatusChangeEvent]():         reflect.TypeFor[opWirecredentialStatusChangeEvent](),
	reflect.TypeFor[wallet.RegistryEntry]():                 reflect.TypeFor[opWirewalletRegistryEntry](),
	reflect.TypeFor[presentation.IdentityClaim]():           reflect.TypeFor[opWirepresentationIdentityClaim](),
	reflect.TypeFor[presentation.Authentication]():          reflect.TypeFor[opWirepresentationAuthentication](),
	reflect.TypeFor[presentation.Verifier]():                reflect.TypeFor[opWirepresentationVerifier](),
	reflect.TypeFor[presentation.ClaimsQuery]():             reflect.TypeFor[opWirepresentationClaimsQuery](),
	reflect.TypeFor[presentation.TrustedAuthoritiesQuery](): reflect.TypeFor[opWirepresentationTrustedAuthoritiesQuery](),
	reflect.TypeFor[presentation.CredentialQuery]():         reflect.TypeFor[opWirepresentationCredentialQuery](),
	reflect.TypeFor[presentation.CredentialSetQuery]():      reflect.TypeFor[opWirepresentationCredentialSetQuery](),
	reflect.TypeFor[presentation.Query]():                   reflect.TypeFor[opWirepresentationQuery](),
	reflect.TypeFor[presentation.Request]():                 reflect.TypeFor[opWirepresentationRequest](),
	reflect.TypeFor[presentation.Selection]():               reflect.TypeFor[opWirepresentationSelection](),
	reflect.TypeFor[wallet.SessionInput]():                  reflect.TypeFor[opWirewalletSessionInput](),
	reflect.TypeFor[issuance.Completed]():                   reflect.TypeFor[opWireissuanceCompleted](),
	reflect.TypeFor[issuance.Failed]():                      reflect.TypeFor[opWireissuanceFailed](),
	reflect.TypeFor[wallet.Batch]():                         reflect.TypeFor[opWirewalletBatch](),
	reflect.TypeFor[issuance.Record]():                      reflect.TypeFor[requiredIssuanceRecord](),
	reflect.TypeFor[oid4vci.ConfigurationView]():            reflect.TypeFor[opWireoid4vciConfigurationView](),
	reflect.TypeFor[oid4vci.TxCodeView]():                   reflect.TypeFor[opWireoid4vciTxCodeView](),
	reflect.TypeFor[oid4vci.OfferView]():                    reflect.TypeFor[opWireoid4vciOfferView](),
	reflect.TypeFor[oid4vp.DCAPIResponse]():                 reflect.TypeFor[opWireoid4vpDCAPIResponse](),
	reflect.TypeFor[oid4vp.Delivery]():                      reflect.TypeFor[opWireoid4vpDelivery](),
	reflect.TypeFor[oid4vci.IssuanceRequest]():              reflect.TypeFor[opWireoid4vciIssuanceRequest](),
	reflect.TypeFor[oid4vp.DCAPIInvocation]():               reflect.TypeFor[opWireoid4vpDCAPIInvocation](),
	reflect.TypeFor[presentation.Presented]():               reflect.TypeFor[opWirepresentationPresented](),
	reflect.TypeFor[presentation.Declined]():                reflect.TypeFor[opWirepresentationDeclined](),
	reflect.TypeFor[presentation.Answer]():                  reflect.TypeFor[opWirepresentationAnswer](),
	reflect.TypeFor[presentation.QueryMatch]():              reflect.TypeFor[opWirepresentationQueryMatch](),
	reflect.TypeFor[presentation.SetMatch]():                reflect.TypeFor[opWirepresentationSetMatch](),
	reflect.TypeFor[presentation.UnsupportedAuthority]():    reflect.TypeFor[opWirepresentationUnsupportedAuthority](),
	reflect.TypeFor[presentation.Matches]():                 reflect.TypeFor[opWirepresentationMatches](),
	reflect.TypeFor[presentation.Snapshot]():                reflect.TypeFor[opWirepresentationSnapshot](),
	reflect.TypeFor[presentation.ViewItem]():                reflect.TypeFor[opWirepresentationViewItem](),
	reflect.TypeFor[presentation.View]():                    reflect.TypeFor[opWirepresentationView](),
	reflect.TypeFor[credential.ProofVerification]():         reflect.TypeFor[formatwire.ProofVerification](),
	reflect.TypeFor[wallet.Grant]():                         reflect.TypeFor[wireGrant](),
	reflect.TypeFor[wallet.GrantWrite]():                    reflect.TypeFor[wireGrantWrite](),
	reflect.TypeFor[trust.VerifierAttester]():               reflect.TypeFor[wireVerifierAttester](),
	reflect.TypeFor[credential.Record]():                    reflect.TypeFor[wireRecord](),
	reflect.TypeFor[credential.Verification]():              reflect.TypeFor[wireVerification](),
	reflect.TypeFor[credential.ParsedCredential]():          reflect.TypeFor[wireParsedCredential](),
	reflect.TypeFor[credential.Display]():                   reflect.TypeFor[wireDisplay](),
	reflect.TypeFor[credential.ClaimDisplay]():              reflect.TypeFor[wireClaimDisplay](),
	reflect.TypeFor[credential.IssuanceSnapshot]():          reflect.TypeFor[wireIssuanceSnapshot](),
	reflect.TypeFor[credential.StatusReference]():           reflect.TypeFor[wireStatusReference](),
	reflect.TypeFor[credential.StatusCheck]():               reflect.TypeFor[wireStatusCheck](),
	reflect.TypeFor[credential.KeyIdentity]():               reflect.TypeFor[wireIssuerID](),
	reflect.TypeFor[credential.ResolvedKeys]():              reflect.TypeFor[wireIssuerKey](),
	reflect.TypeFor[credential.KeyLocator]():                reflect.TypeFor[wireKeyLocator](),
	reflect.TypeFor[credential.KeyBinding]():                reflect.TypeFor[wireKeyBinding](),
	reflect.TypeFor[credential.Disclosure]():                reflect.TypeFor[wireDisclosure](),
	reflect.TypeFor[credential.DisclosableClaim]():          reflect.TypeFor[wireDisclosableClaim](),
	reflect.TypeFor[credential.Validity]():                  reflect.TypeFor[wireValidity](),
	reflect.TypeFor[trust.Root]():                           reflect.TypeFor[wireRootOfTrust](),
	reflect.TypeFor[trust.FederationAnchor]():               reflect.TypeFor[wireFederationTrustAnchor](),
	reflect.TypeFor[key.Spec]():                             reflect.TypeFor[wireSpec](),
	reflect.TypeFor[key.Ref]():                              reflect.TypeFor[wireRef](),
	reflect.TypeFor[key.Protection]():                       reflect.TypeFor[wireProtection](),
	reflect.TypeFor[presentation.TokenInput]():              reflect.TypeFor[wireTokenInput](),
	reflect.TypeFor[presentation.Presentation]():            reflect.TypeFor[wirePresentation](),
	reflect.TypeFor[presentation.TransactionData]():         reflect.TypeFor[formatwire.TransactionData](),
	reflect.TypeFor[oid4vci.KeyAttestationRequest]():        reflect.TypeFor[wireKeyAttestationRequest](),
}

func schemaObject(value any) map[string]any {
	object, ok := value.(map[string]any)
	if !ok {
		panic(fmt.Sprintf("expected schema object, got %T", value))
	}
	return object
}

func portSchema(typ reflect.Type) map[string]any {
	switch typ {
	case reflect.TypeFor[issuance.EndMode]():
		return map[string]any{"type": "string", "enum": []string{"reconcile", "fail", "fail_by_user"}}
	case reflect.TypeFor[issuance.EndFailure]():
		return map[string]any{"type": "string", "enum": []string{"none", "missing_batch", "different_record", "observed_failure"}}
	case reflect.TypeFor[wallet.KeyAllocationState]():
		return map[string]any{"type": "string", "enum": []string{"aborted", "adopted", "pending", "released"}}
	case reflect.TypeFor[issuance.State]():
		return map[string]any{"type": "string", "enum": []string{"started", "deferred", "completed", "failed"}}
	case reflect.TypeFor[presentation.Channel]():
		return map[string]any{"type": "string", "enum": []string{"none", "redirect", "dc_api"}}
	case reflect.TypeFor[presentation.State]():
		return map[string]any{"type": "string", "enum": []string{"none", "open", "selected", "approved", "closed", "refused"}}
	case reflect.TypeFor[presentation.Outcome]():
		return map[string]any{"type": "string", "enum": []string{"none", "delivered", "declined", "undelivered", "unknown"}}
	case reflect.TypeFor[presentation.DeclineReason]():
		return map[string]any{"type": "string", "enum": []string{"none", "denied", "invalid_request", "unknown_query", "unsupported_response", "invalid_transaction"}}
	}
	if typ == reflect.TypeFor[signatureEncoding]() {
		return map[string]any{"type": "string", "enum": []string{string(rawSignature), string(derSignature)}}
	}
	if typ == reflect.TypeFor[credential.ClaimPath]() {
		return map[string]any{"type": []string{"array", "null"}, "items": map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer", "minimum": 0}, map[string]any{"type": "null"}}}}
	}
	if typ == reflect.TypeFor[logAttribute]() {
		return map[string]any{"$ref": "#/$defs/log-attribute"}
	}
	if mirror, ok := wireTypes[typ]; ok {
		typ = mirror
	}
	if typ == reflect.TypeFor[key.PublicKey]() {
		return map[string]any{"type": "object", "description": "Public JWK (RFC 7517); extension members are preserved.", "additionalProperties": true}
	}
	if typ == reflect.TypeFor[time.Time]() {
		return map[string]any{"type": "string", "format": "date-time"}
	}
	if typ == reflect.TypeFor[jsontext.Value]() {
		return map[string]any{}
	}
	var values []encoding.TextMarshaler
	switch typ {
	case reflect.TypeFor[key.Use]():
		values = []encoding.TextMarshaler{key.UseCredentialBinding, key.UseDPoP, key.UseClientInstance}
	case reflect.TypeFor[credential.KeySubject]():
		values = []encoding.TextMarshaler{credential.KeySubjectCredentialIssuer, credential.KeySubjectStatusIssuer, credential.KeySubjectHolder}
	case reflect.TypeFor[trust.Purpose]():
		values = []encoding.TextMarshaler{trust.PurposeIssuerKeys, trust.PurposeStatusLists, trust.PurposeVerifiers}
	}
	if len(values) > 0 {
		var enums []string
		for _, v := range values {
			name, err := v.MarshalText()
			if err != nil {
				panic(err)
			}
			enums = append(enums, string(name))
		}
		slices.Sort(enums)
		return map[string]any{"type": "string", "enum": enums}
	}
	if typ.Implements(reflect.TypeFor[encoding.TextMarshaler]()) {
		return map[string]any{"type": "string"}
	}
	switch typ.Kind() {
	case reflect.Pointer:
		return map[string]any{"anyOf": []any{portSchema(typ.Elem()), map[string]any{"type": "null"}}}
	case reflect.Struct:
		properties := map[string]any{}
		optional := make(map[string]bool)
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if !f.IsExported() {
				continue
			}
			tags := strings.Split(f.Tag.Get("json"), ",")
			tag := tags[0]
			if tag == "-" {
				continue
			}
			if f.Anonymous {
				for k, v := range schemaObject(portSchema(f.Type)["properties"]) {
					properties[k] = v
				}
				continue
			}
			if tag == "" {
				tag = f.Name
			}
			properties[tag] = portSchema(f.Type)
			optional[tag] = slices.Contains(tags[1:], "omitempty")
		}
		schema := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}

		switch typ {
		case reflect.TypeFor[verifyRequest](), reflect.TypeFor[credential.Policy](), reflect.TypeFor[credential.StatusRule](), reflect.TypeFor[credential.IssuerRule](), reflect.TypeFor[issuance.IssuedCredential](), reflect.TypeFor[wireGrantWrite](), reflect.TypeFor[wireGrantUpdate](), reflect.TypeFor[recordBatch](), reflect.TypeFor[recordDeleteRequest](), reflect.TypeFor[wireIssuanceEnd](), reflect.TypeFor[wireIssuanceEndRequest](), reflect.TypeFor[wireIssuanceKeyDeletions](), reflect.TypeFor[wireBatchResult](), reflect.TypeFor[issuanceEndResult](), reflect.TypeFor[issuanceEndLookup](), reflect.TypeFor[issuanceID](), reflect.TypeFor[repositoryCapabilities](), reflect.TypeFor[wireRecord](), reflect.TypeFor[wireKeyAllocation](), reflect.TypeFor[keyAllocationResult](), reflect.TypeFor[keyAllocationLookup](), reflect.TypeFor[keyAllocationBeginRequest](), reflect.TypeFor[keyAllocationKeys](), reflect.TypeFor[keyAllocationOwner](), reflect.TypeFor[keyAllocationID](), reflect.TypeFor[allocatedKeyID](), reflect.TypeFor[keyReferenceResult](), reflect.TypeFor[keyStoreCapabilities](), reflect.TypeFor[keyAllocationRequest](), reflect.TypeFor[keyRetirement]():
			schema["required"] = slices.Sorted(func(yield func(string) bool) {
				for name := range properties {
					if !optional[name] && !yield(name) {
						return
					}
				}
			})
		}
		switch typ {
		case reflect.TypeFor[issuance.RefreshContext]():
			schema["required"] = []string{"ConfigurationID", "Dataset", "GrantID", "Version"}
		case reflect.TypeFor[verifyRequest]():
			schemaObject(properties["clock_skew_ns"])["minimum"] = 0
		case reflect.TypeFor[recordBatch]():
			schemaObject(properties["records"])["type"] = "array"
		case reflect.TypeFor[wireRecord]():
			schemaObject(properties["schema_version"])["const"] = credential.RecordSchema
		case reflect.TypeFor[wireIssuanceEndRequest]():
			candidates := schemaObject(properties["candidate_grant_keys"])
			candidates["type"] = "array"
			candidates["maxItems"] = 2
			candidates["uniqueItems"] = true
		case reflect.TypeFor[wireIssuanceEnd]():
			schemaObject(properties["state"])["enum"] = []string{"completed", "failed"}
			for _, name := range []string{"credential_ids", "holder_keys", "grant_keys"} {
				schemaObject(properties[name])["type"] = "array"
			}
		case reflect.TypeFor[wireIssuanceKeyDeletions]():
			for _, name := range []string{"holder_keys", "grant_keys"} {
				schemaObject(properties[name])["type"] = "array"
			}
		case reflect.TypeFor[wireBatchResult]():
			schemaObject(properties["events"])["type"] = "array"
		case reflect.TypeFor[requiredIssuanceRecord]():
			schemaObject(properties["version"])["const"] = issuance.RecordSchema
			schema["required"] = []string{"version", "ID", "State", "CredentialIssuer", "Policy", "Types", "BoundKeys", "NotBefore", "CredentialIdentifier", "Issued"}
			schemaObject(schemaObject(properties["BoundKeys"])["items"])["required"] = []string{"id", "public", "algorithm"}
		case reflect.TypeFor[RepositoryRequest]():
			schema["required"] = []string{"input", "repository_version"}
			schemaObject(properties["repository_version"])["const"] = RepositoryWireVersion
		case reflect.TypeFor[repositoryCapabilities]():
			schemaObject(properties["contract"])["const"] = RepositoryWireContract
			schemaObject(properties["repository_version"])["const"] = RepositoryWireVersion
		case reflect.TypeFor[keyStoreCapabilities]():
			schemaObject(properties["key_store_version"])["const"] = KeyStoreWireVersion
		case reflect.TypeFor[keyAllocationKeys]():
			schemaObject(properties["keys"])["type"] = "array"
		case reflect.TypeFor[opOpenInput]():
			schema["required"] = []string{"repository_version"}
			schemaObject(properties["repository_version"])["const"] = RepositoryWireVersion
		}
		if typ == reflect.TypeFor[signResponse]() {
			schema["required"] = []string{"signature", "encoding"}
			properties["signature"] = map[string]any{"type": "string", "contentEncoding": "base64", "minLength": 1}
		}
		if typ == reflect.TypeFor[httpRequest]() || typ == reflect.TypeFor[httpResponse]() {
			schemaObject(properties["header"])["description"] = "Header names are case-insensitive."
		}
		if typ == reflect.TypeFor[Request]() {
			schema["required"] = []string{"input"}
		}
		if typ == reflect.TypeFor[Response]() {
			schema["oneOf"] = []any{
				map[string]any{"required": []string{"output"}, "properties": map[string]any{"error": map[string]any{"type": "null"}}},
				map[string]any{"required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"type": "object"}}, "not": map[string]any{"required": []string{"output"}}},
			}
		}
		return schema
	case reflect.Slice:
		if typ.Elem().Kind() == reflect.Uint8 {
			return map[string]any{"type": []string{"string", "null"}, "contentEncoding": "base64"}
		}
		return map[string]any{"type": []string{"array", "null"}, "items": portSchema(typ.Elem())}
	case reflect.Map:
		return map[string]any{"type": []string{"object", "null"}, "additionalProperties": portSchema(typ.Elem())}
	case reflect.Interface:
		// Claims, plugin state and log values carry their owner's JSON, including extension members.
		return map[string]any{}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	default:
		panic(fmt.Sprintf("schema for %s", typ))
	}
}

func TestSchemaDocuments(t *testing.T) {
	for name, prototype := range documents {
		t.Run(name, func(t *testing.T) {
			want := portSchema(reflect.TypeOf(prototype))
			want["$schema"] = "https://json-schema.org/draft/2020-12/schema"
			want["title"] = name
			if name == "log-record" {
				want["$defs"] = logDefinitions()
			}
			expected, err := json.Marshal(want, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join("schema", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			canonical, err := json.Marshal(got, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			if string(canonical) != string(expected) {
				t.Errorf("schema differs from the tagged representation")
			}
		})
	}
}

func logDefinitions() map[string]any {
	return map[string]any{"log-attribute": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"key": map[string]any{"type": "string"}, "value": map[string]any{"type": []string{"string", "number", "boolean"}}, "group": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/$defs/log-attribute"}}}}}
}
