package wire

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
)

// CredentialResponse carries the issued batch or a deferred transaction.
type CredentialResponse struct {
	Credentials []struct {
		Credential jsontext.Value `json:"credential"`
	} `json:"credentials"`
	TransactionID  *string        `json:"transaction_id"`
	Interval       jsontext.Value `json:"interval"`
	NotificationID string         `json:"notification_id"`
}

func (r *CredentialResponse) UnmarshalJSON(raw []byte) error {
	type wireResponse CredentialResponse
	if err := UnmarshalObject(raw, (*wireResponse)(r)); err != nil {
		return err
	}
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		return fmt.Errorf("%w: credential response: %w", ErrMalformed, err)
	}
	for _, name := range []string{"credentials", "transaction_id", "interval", "notification_id"} {
		if bytes.Equal(bytes.TrimSpace(members[name]), []byte("null")) {
			return fmt.Errorf("%w: %s is null", ErrMalformed, name)
		}
	}
	return nil
}
