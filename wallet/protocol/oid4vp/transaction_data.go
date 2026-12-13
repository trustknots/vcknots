package oid4vp

import (
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/strictjson"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// TransactionDataType registers a validator for the original decoded transaction JSON.
// Validate owns unknown and case-variant type-specific members; its errors remain local.
type TransactionDataType struct {
	Type     string
	Validate func(entry json.RawMessage) error
}

type transactionDataWire struct {
	Type          string         `json:"type"`
	CredentialIDs []string       `json:"credential_ids"`
	HashesAlg     jsontext.Value `json:"transaction_data_hashes_alg"`
	// Type-specific members belong to the registered validator's schema.
	Additional map[string]jsontext.Value `json:",embed"`
}

func validateTransactionDataTypes(types []TransactionDataType) error {
	seen := map[string]bool{}
	for _, typ := range types {
		if typ.Type == "" || typ.Validate == nil || seen[typ.Type] {
			return fmt.Errorf("%w: oid4vp: empty or duplicate transaction data type or nil validator", errconfig.ErrConfig)
		}
		seen[typ.Type] = true
	}
	return nil
}

func parseTransactionEntries(raw []byte, types []TransactionDataType) ([]presentation.TransactionData, error) {
	var encoded []string
	if err := strictjson.Unmarshal(raw, &encoded); err != nil {
		return nil, transactionDataRefusal(err)
	}
	if len(encoded) == 0 {
		return nil, transactionDataRefusal(fmt.Errorf("must be a non-empty array of strings"))
	}
	entries := make([]presentation.TransactionData, 0, len(encoded))
	for i, value := range encoded {
		entry, err := parseTransactionEntry(value, types)
		if err != nil {
			return nil, transactionDataRefusal(fmt.Errorf("entry %d: %w", i, err))
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func parseTransactionEntry(encoded string, types []TransactionDataType) (presentation.TransactionData, error) {
	if strings.ContainsAny(encoded, "\r\n") {
		return presentation.TransactionData{}, fmt.Errorf("base64url contains line breaks")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return presentation.TransactionData{}, fmt.Errorf("base64url: %w", err)
	}
	var wire transactionDataWire
	if err := strictjson.Unmarshal(raw, &wire); err != nil {
		return presentation.TransactionData{}, fmt.Errorf("object: %w", err)
	}
	for name := range wire.Additional {
		for _, shared := range []string{"type", "credential_ids", "transaction_data_hashes_alg"} {
			if strings.EqualFold(name, shared) {
				return presentation.TransactionData{}, fmt.Errorf("case-variant member %q", name)
			}
		}
	}
	validator := slices.IndexFunc(types, func(typ TransactionDataType) bool { return typ.Type == wire.Type })
	if wire.Type == "" || validator < 0 {
		return presentation.TransactionData{}, fmt.Errorf("unsupported type %q", wire.Type)
	}
	if len(wire.CredentialIDs) == 0 {
		return presentation.TransactionData{}, fmt.Errorf("credential_ids must be a non-empty array")
	}
	algorithms := []string{"sha-256"}
	if len(wire.HashesAlg) > 0 {
		if err := strictjson.Unmarshal(wire.HashesAlg, &algorithms); err != nil {
			return presentation.TransactionData{}, fmt.Errorf("transaction_data_hashes_alg: %w", err)
		}
		if len(algorithms) == 0 || slices.Contains(algorithms, "") {
			return presentation.TransactionData{}, fmt.Errorf("transaction_data_hashes_alg must be a non-empty array of algorithm identifiers")
		}
	}
	if err := types[validator].Validate(raw); err != nil {
		return presentation.TransactionData{}, fmt.Errorf("type %q: %w", wire.Type, err)
	}
	return presentation.TransactionData{Type: wire.Type, CredentialIDs: wire.CredentialIDs, Encoded: encoded, HashAlgorithms: algorithms}, nil
}

func transactionDataRefusal(err error) error {
	return &AuthorizationError{
		Reason: presentation.DeclineReasonInvalidTransaction,
		Err:    fmt.Errorf("%w: oid4vp: transaction_data: %w", presentation.ErrInvalidTransaction, err),
	}
}
