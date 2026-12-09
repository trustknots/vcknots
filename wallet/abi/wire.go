// Package abi defines the wallet's synchronous JSON boundary and host port proxies.
// Object handles allow at most 2^32-1 successful acquisitions per process.
package abi

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/formatwire"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

// HostFunc handles one synchronous port call. The request is a JSON [Request]
// or, for repository methods, a [RepositoryRequest]. Return a JSON [Response]
// for successful output or a port refusal. Use the Go error for cancellation
// or binding faults.
//
// Calls may overlap. Honor ctx for cancellation and deadlines. If ctx is
// canceled before the callback returns, the binding discards the response;
// committed host effects still stand.
type HostFunc func(ctx context.Context, method string, request []byte) (response []byte, err error)

// Request carries a method input and an optional absolute Unix deadline in milliseconds.
type Request struct {
	DeadlineMS int64          `json:"deadline_ms,omitzero"`
	Input      jsontext.Value `json:"input"`
}

// Response carries exactly one output or port error.
type Response struct {
	Output jsontext.Value `json:"output,omitzero"`
	Error  *Error         `json:"error,omitempty"`
}

// Marshal marshals a port value using the ABI's tagged representations.
func Marshal(v any) ([]byte, error) { return formatwire.Marshal(v, marshalers) }

// Unmarshal unmarshals a port value, refusing unknown, duplicate and case-variant members and trailing data.
func Unmarshal(data []byte, v any) error { return formatwire.Unmarshal(data, v, unmarshalers) }

func marshalAs[T, W any](convert func(T) W) *json.Marshalers {
	return json.MarshalToFunc(func(out *jsontext.Encoder, v T) error { return json.MarshalEncode(out, convert(v)) })
}

func unmarshalAs[T, W any](convert func(W) T) *json.Unmarshalers {
	return json.UnmarshalFromFunc(func(in *jsontext.Decoder, v *T) error {
		var w W
		if err := json.UnmarshalDecode(in, &w); err != nil {
			return err
		}
		*v = convert(w)
		return nil
	})
}

func (h HostFunc) invoke(ctx context.Context, method string, input, output any) error {
	version := ""
	if strings.HasPrefix(method, "repository.") {
		version = RepositoryWireVersion
	}
	return h.call(ctx, method, version, input, func(data []byte) error { return Unmarshal(data, output) }, func(refusal *Error) error { return refusal })
}

// stopped reports whether ctx no longer permits a host call. A guest without
// preemption, such as wasip1, may not have run the timer that cancels ctx,
// so a deadline already passed stops the call too.
func stopped(ctx context.Context, method string) error {
	if err := ctx.Err(); err != nil {
		return &cancellationError{method: method, cause: err}
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return &cancellationError{method: method, cause: context.DeadlineExceeded}
	}
	return nil
}

// call sends one port request and checks its response. A nonempty
// repositoryVersion wraps the request as a [RepositoryRequest] at that
// revision. decode reads a successful output; refusal maps a port error.
func (h HostFunc) call(ctx context.Context, method string, repositoryVersion string, input any, decode func([]byte) error, refusal func(*Error) error) error {
	if err := stopped(ctx, method); err != nil {
		return err
	}
	if h == nil {
		return fmt.Errorf("abi: nil host for %s", method)
	}
	data, err := Marshal(input)
	if err != nil {
		return fmt.Errorf("abi: encode %s input: %w", method, err)
	}
	request := Request{Input: data}
	if deadline, ok := ctx.Deadline(); ok {
		request.DeadlineMS = deadline.UnixMilli()
	}
	if repositoryVersion != "" {
		data, err = Marshal(RepositoryRequest{Request: request, RepositoryVersion: repositoryVersion})
	} else {
		data, err = Marshal(request)
	}
	if err != nil {
		return fmt.Errorf("abi: encode %s request: %w", method, err)
	}
	// Encoding takes time too; the host is called only while ctx permits.
	if err := stopped(ctx, method); err != nil {
		return err
	}
	data, err = h(ctx, method, data)
	if cause := ctx.Err(); cause != nil {
		if errors.Is(err, cause) {
			cause = err
		}
		return &cancellationError{method: method, cause: cause}
	}
	if err != nil {
		return &transportError{method: method, cause: err}
	}
	var response Response
	if err := Unmarshal(data, &response); err != nil {
		return fmt.Errorf("abi: decode %s response: %w", method, err)
	}
	if (response.Error == nil) == (len(response.Output) == 0) {
		return fmt.Errorf("abi: %s response must have exactly one output or error", method)
	}
	if response.Error != nil {
		if slices.Contains(response.Error.Codes, "config") || slices.Contains(response.Error.Codes, "invalid_handle") {
			return &Error{Codes: []string{"internal"}, Message: fmt.Sprintf("%s (invalid host codes %v)", response.Error.Message, response.Error.Codes)}
		}
		return refusal(response.Error)
	}
	if err := decode(response.Output); err != nil {
		return fmt.Errorf("abi: decode %s output: %w", method, err)
	}
	return nil
}

type signRequest struct {
	ID        string        `json:"id"`
	Algorithm key.Algorithm `json:"algorithm"`
	Message   []byte        `json:"message"`
}
type signatureEncoding string

const (
	rawSignature signatureEncoding = "raw"
	derSignature signatureEncoding = "der"
)

type signResponse struct {
	Signature []byte            `json:"signature"`
	Encoding  signatureEncoding `json:"encoding"`
}
type walletAttestationRequest struct {
	InstanceKey         key.PublicKey `json:"instance_key"`
	AuthorizationServer string        `json:"authorization_server"`
}
type walletAttestation struct {
	JWT      string `json:"jwt"`
	ClientID string `json:"client_id"`
}
type keyAttestation struct {
	JWT string `json:"jwt"`
}
type recordBatch struct {
	IssuanceID issuance.ID         `json:"issuance_id"`
	Records    []credential.Record `json:"records"`
	Grant      wallet.GrantWrite   `json:"grant"`
}
type grantDataset struct {
	Dataset credential.DatasetID `json:"dataset"`
}
type grantExpect struct {
	Dataset credential.DatasetID `json:"dataset"`
	Expect  uint64               `json:"expect"`
}

type grantLookup struct {
	Grant wallet.Grant `json:"grant"`
	OK    bool         `json:"ok"`
}
type recordVersion struct {
	Record credential.Record `json:"record"`
	Expect uint64            `json:"expect"`
}
type keyID struct {
	ID string `json:"id"`
}

type recordID struct {
	ID credential.ID `json:"id"`
}
type recordDeleteRequest struct {
	ID           credential.ID `json:"id"`
	AddedVersion uint64        `json:"added_version"`
}
type (
	verifyRequest             = formatwire.VerifyRequest
	formatInput[T any]        = formatwire.FormatInput[T]
	signingInput              = formatwire.SigningInput
	finishPresentationRequest = formatwire.FinishPresentationRequest
)

// ValidateRepositoryRequest validates the semantic version and required method input before host dispatch.
func ValidateRepositoryRequest(method string, request RepositoryRequest) error {
	if request.RepositoryVersion != RepositoryWireVersion {
		return fmt.Errorf("%w: repository_version %s required", credential.ErrSchema, RepositoryWireVersion)
	}
	var target any
	var fields []string
	switch method {
	case "repository.capabilities", "repository.list", "repository.list_pending_key_deletions", "repository.list_key_releases":
		target = &struct{}{}
	case "repository.get":
		target = &recordID{}
		fields = []string{"id"}
	case "repository.add":
		target = &recordBatch{}
		fields = []string{"records", "grant", "issuance_id"}
	case "repository.put":
		target = &recordVersion{}
		fields = []string{"record", "expect"}
	case "repository.delete", "repository.retire_credential":
		target = &recordDeleteRequest{}
		fields = []string{"id", "added_version"}
	case "repository.lookup_grant":
		target = &grantDataset{}
		fields = []string{"dataset"}
	case "repository.put_grant":
		target = &wallet.GrantUpdate{}
		fields = []string{"id", "expect", "expect_datasets", "value"}
	case "repository.delete_grant":
		target = &grantExpect{}
		fields = []string{"dataset", "expect"}
	case "repository.acknowledge_key_deletion":
		target = &keyID{}
		fields = []string{"id"}
	case "repository.put_issuance_end":
		target = &wallet.IssuanceEndRequest{}
		fields = []string{"record", "mode", "has_cause"}
	case "repository.lookup_issuance_end":
		target = &issuanceID{}
		fields = []string{"id"}
	case "repository.acknowledge_issuance_key_deletions":
		target = &wallet.IssuanceKeyDeletions{}
		fields = []string{"id", "holder_keys", "grant_keys"}
	case "repository.begin_key_allocation":
		target = &keyAllocationBeginRequest{}
		fields = []string{"id", "owner", "spec"}
	case "repository.record_allocated_keys":
		target = &keyAllocationKeys{}
		fields = []string{"id", "keys"}
	case "repository.abort_key_allocation":
		target = &keyAllocationOwner{}
		fields = []string{"id", "owner"}
	case "repository.lookup_key_allocation":
		target = &keyAllocationID{}
		fields = []string{"id"}
	case "repository.key_allocation_of", "repository.key_referenced", "repository.retire_unallocated_key":
		target = &allocatedKeyID{}
		fields = []string{"key_id"}
	case "repository.acknowledge_key_release":
		target = &keyAllocationID{}
		fields = []string{"id"}
	default:
		return fmt.Errorf("abi: unknown repository method %q", method)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(request.Input)), "{") {
		return fmt.Errorf("%w: repository input requires an object", credential.ErrMalformed)
	}
	var members map[string]jsontext.Value
	if err := Unmarshal(request.Input, &members); err != nil {
		return fmt.Errorf("%w: repository input: %w", credential.ErrMalformed, err)
	}
	for _, field := range fields {
		value, ok := members[field]
		if !ok || strings.TrimSpace(string(value)) == "null" {
			return fmt.Errorf("%w: required repository member %s", credential.ErrMalformed, field)
		}
	}
	if method == "repository.put_issuance_end" && strings.TrimSpace(string(members["candidate_grant_keys"])) == "null" {
		return fmt.Errorf("%w: candidate grant keys cannot be null", credential.ErrMalformed)
	}
	if err := Unmarshal(request.Input, target); err != nil {
		return fmt.Errorf("%w: repository input: %w", credential.ErrMalformed, err)
	}
	return nil
}

func requiredMembers(raw jsontext.Value, fields ...string) (map[string]jsontext.Value, error) {
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	for _, field := range fields {
		nullable := strings.HasSuffix(field, "?")
		name := strings.TrimSuffix(field, "?")
		value, ok := members[name]
		if !ok || !nullable && strings.TrimSpace(string(value)) == "null" {
			return nil, fmt.Errorf("abi: required member %s", name)
		}
	}
	return members, nil
}

func unmarshalRequired[T, W any](convert func(W) T, fields ...string) *json.Unmarshalers {
	return json.UnmarshalFromFunc(func(in *jsontext.Decoder, v *T) error {
		var raw jsontext.Value
		if err := json.UnmarshalDecode(in, &raw); err != nil {
			return err
		}
		if _, err := requiredMembers(raw, fields...); err != nil {
			return err
		}
		var w W
		if err := json.Unmarshal(raw, &w, in.Options()); err != nil {
			return err
		}
		*v = convert(w)
		return nil
	})
}

func unmarshalIssuanceRecord(in *jsontext.Decoder, v *issuance.Record) error {
	var raw jsontext.Value
	if err := json.UnmarshalDecode(in, &raw); err != nil {
		return err
	}
	members, err := requiredMembers(raw, "version", "ID", "State", "CredentialIssuer", "Policy", "Types?", "BoundKeys?", "NotBefore", "CredentialIdentifier", "Issued?")
	if err != nil {
		return err
	}
	policy, err := requiredMembers(members["Policy"], "Formats?", "Issuers?", "DIDMethods?", "SigningAlgorithms?", "RequireKeyBinding", "Status", "ClockSkew")
	if err != nil {
		return err
	}
	if _, err := requiredMembers(policy["Status"], "RequireReference", "RefuseUnchecked"); err != nil {
		return err
	}
	for _, row := range []struct {
		raw    jsontext.Value
		fields []string
	}{
		{policy["Issuers"], []string{"CredentialIssuer", "KeyResolution", "Binding", "Mapped?"}},
		{members["BoundKeys"], []string{"id", "public", "algorithm"}},
		{members["Issued"], []string{"ID", "BoundKey", "PolicyDigest"}},
	} {
		var items []jsontext.Value
		if err := json.Unmarshal(row.raw, &items); err != nil {
			return err
		}
		for _, item := range items {
			if _, err := requiredMembers(item, row.fields...); err != nil {
				return err
			}
		}
	}
	if refresh, ok := members["Refresh"]; ok && strings.TrimSpace(string(refresh)) != "null" {
		if _, err := requiredMembers(refresh, "GrantID", "ConfigurationID", "Dataset", "Version"); err != nil {
			return err
		}
	}
	var record requiredIssuanceRecord
	if err := json.Unmarshal(raw, &record, in.Options()); err != nil {
		return err
	}
	if record.Schema != issuance.RecordSchema {
		return fmt.Errorf("%w: issuance record version %q, want %q", credential.ErrSchema, record.Schema, issuance.RecordSchema)
	}
	*v = recordFromWire(record)
	return nil
}

// RepositoryWireVersion identifies the Repository callback contract, including
// atomic holder-key retirement, issuance reconciliation with candidate grant keys,
// key allocation intents adopted by the writes that attach their keys, and the
// atomic retirement of a key no allocation records.
const RepositoryWireVersion = "1.0.0"

// RepositoryWireContract names the contract a host returns in repository.capabilities.
const RepositoryWireContract = "vcknots.wallet.repository"

// RepositoryRequest carries the mandatory wire revision for Repository callbacks.
type RepositoryRequest struct {
	Request
	RepositoryVersion string `json:"repository_version"`
}

func normalizeWireRecord(record credential.Record) (credential.Record, error) {
	public, err := credential.NormalizeHolderPublic(record.HolderPublic)
	if err != nil {
		return credential.Record{}, err
	}
	record.HolderPublic = public
	return record, nil
}

func marshalRecord(out *jsontext.Encoder, record credential.Record) error {
	normalized, err := normalizeWireRecord(record)
	if err != nil {
		return err
	}
	return json.MarshalEncode(out, wireRecord(normalized))
}

func unmarshalRecord(in *jsontext.Decoder, record *credential.Record) error {
	var raw jsontext.Value
	if err := json.UnmarshalDecode(in, &raw); err != nil {
		return err
	}
	if _, err := requiredMembers(raw, "schema_version", "version", "added_version", "raw?", "format", "verification", "status?", "dataset", "bound_key", "holder_public?", "issuance", "last_presentation_prepared_at", "policy_digest"); err != nil {
		return err
	}
	var wire wireRecord
	if err := json.Unmarshal(raw, &wire, in.Options()); err != nil {
		return err
	}
	if wire.Schema != credential.RecordSchema {
		return fmt.Errorf("%w: record schema %q, want %q", credential.ErrSchema, wire.Schema, credential.RecordSchema)
	}
	normalized, err := normalizeWireRecord(credential.Record(wire))
	if err != nil {
		return err
	}
	*record = normalized
	return nil
}
