// Package bslentry decodes Bitstring Status List entries shared by credential formats.
package bslentry

import (
	"cmp"
	jsonv1 "encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/vcdm"
)

// DecodeEntry decodes one entry already selected by its declared type, ordering its status messages.
func DecodeEntry(object map[string]any) (credential.StatusReference, error) {
	purpose, ok := object["statusPurpose"].(string)
	if !ok {
		return credential.StatusReference{}, errors.New("bslentry: statusPurpose must be a nonempty string")
	}
	uri, ok := object["statusListCredential"].(string)
	if !ok {
		return credential.StatusReference{}, errors.New("bslentry: statusListCredential must be an absolute URI")
	}
	if value, exists := object["id"]; exists {
		id, ok := value.(string)
		if !ok || !vcdm.IsAbsoluteURI(id) || id == uri {
			return credential.StatusReference{}, errors.New("bslentry: status entry id must be an absolute URI distinct from the list")
		}
	}
	if value, exists := object["statusReference"]; exists {
		urls, err := vcdm.Strings(value)
		if err != nil {
			return credential.StatusReference{}, fmt.Errorf("bslentry: statusReference: %w", err)
		}
		for _, uri := range urls {
			if !vcdm.IsAbsoluteURI(uri) {
				return credential.StatusReference{}, errors.New("bslentry: statusReference must contain absolute URIs")
			}
		}
	}
	index, ok := object["statusListIndex"].(string)
	if !ok || index == "" || strings.ContainsFunc(index, func(r rune) bool { return r < '0' || r > '9' }) {
		return credential.StatusReference{}, errors.New("bslentry: statusListIndex must be a nonnegative decimal integer string")
	}
	i, err := strconv.ParseUint(index, 10, strconv.IntSize-1)
	if err != nil {
		return credential.StatusReference{}, fmt.Errorf("bslentry: statusListIndex: %w", err)
	}
	size := 1
	if value, exists := object["statusSize"]; exists {
		var text string
		switch value := value.(type) {
		case jsonv1.Number:
			text = string(value)
		case float64:
			text = strconv.FormatFloat(value, 'g', -1, 64)
		default:
			return credential.StatusReference{}, errors.New("bslentry: statusSize must be a positive integer")
		}
		number, ok := new(big.Rat).SetString(text)
		if !ok || !number.IsInt() || !number.Num().IsInt64() {
			return credential.StatusReference{}, errors.New("bslentry: statusSize must be a representable positive integer")
		}
		n := number.Num().Int64()
		size = int(n)
		if int64(size) != n {
			return credential.StatusReference{}, errors.New("bslentry: statusSize must be a representable positive integer")
		}
	}
	var mapping []credential.StatusMessage
	if messages, exists := object["statusMessage"]; exists {
		array, ok := messages.([]any)
		if !ok || len(array) == 0 {
			return credential.StatusReference{}, errors.New("bslentry: statusMessage must be a nonempty array")
		}
		mapping = make([]credential.StatusMessage, len(array))
		for i, message := range array {
			fields, ok := message.(map[string]any)
			if !ok {
				return credential.StatusReference{}, errors.New("bslentry: statusMessage must contain objects")
			}
			status, ok := fields["status"].(string)
			if !ok || !strings.HasPrefix(status, "0x") {
				return credential.StatusReference{}, errors.New("bslentry: statusMessage status must be a hexadecimal string prefixed with 0x")
			}
			value, err := strconv.ParseUint(strings.TrimPrefix(status, "0x"), 16, strconv.IntSize-1)
			if err != nil {
				return credential.StatusReference{}, fmt.Errorf("bslentry: statusMessage status: %w", err)
			}
			text, ok := fields["message"].(string)
			if !ok {
				return credential.StatusReference{}, errors.New("bslentry: statusMessage message must be a string")
			}
			mapping[i] = credential.StatusMessage{Value: int(value), Message: text}
		}
	}
	slices.SortFunc(mapping, func(a, b credential.StatusMessage) int { return cmp.Compare(a.Value, b.Value) })
	ref := credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: uri, Index: int(i), Purpose: purpose, Size: size, Messages: mapping}
	if err := ValidateReference(ref); err != nil {
		return credential.StatusReference{}, fmt.Errorf("bslentry: %w", err)
	}
	return ref, nil
}

// ValidateIfBitstring checks normalized entries for this mechanism.
func ValidateIfBitstring(r credential.StatusReference) error {
	if r.Mechanism == credential.StatusMechanismBitstringStatusList {
		return ValidateReference(r)
	}
	return nil
}

// ValidateReference checks the location and entry parameters for a Bitstring Status List.
func ValidateReference(r credential.StatusReference) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if r.Purpose == "" {
		return fmt.Errorf("status purpose is required")
	}
	if r.Size < 1 {
		return fmt.Errorf("status size must be positive")
	}
	if len(r.Messages) > 0 || r.Size > 1 {
		if r.Size >= strconv.IntSize-1 || len(r.Messages) != 1<<uint(r.Size) {
			return fmt.Errorf("status messages must contain one message per value")
		}
		for i, message := range r.Messages {
			if message.Value != i {
				return fmt.Errorf("status messages must be ordered by value")
			}
		}
	}
	return nil
}
