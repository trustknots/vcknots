package oid4vci

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

type credentialResponse struct {
	Credentials []struct {
		Credential jsontext.Value `json:"credential"`
	} `json:"credentials"`
	TransactionID  *string `json:"transaction_id"`
	Interval       *int64  `json:"interval"`
	NotificationID string  `json:"notification_id"`
}

func (r *credentialResponse) UnmarshalJSON(raw []byte) error {
	type wireResponse credentialResponse
	if err := unmarshalObject(raw, (*wireResponse)(r)); err != nil {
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

func (f *Flow) receiveCredentialResponse(ctx context.Context, resp *httpfetch.Response, target credentialTarget, config configuration, encryption *responseEncryption, transactionID string) (recovered bool, err error) {
	var response credentialResponse
	if err := decodeCredentialResponse(resp, encryption, &response); err != nil {
		return false, f.refuse(ctx, err)
	}
	if response.TransactionID != nil {
		if !f.isDeferredResponseValid(response, resp.StatusCode, transactionID) {
			return false, f.refuse(ctx, fmt.Errorf("%w: invalid deferred response", ErrMalformed))
		}
		if err := f.client.issuances.Defer(f.issuance, time.Duration(*response.Interval)*time.Second); err != nil {
			return false, f.refuse(ctx, err)
		}
		f.transactionID, f.stage = *response.TransactionID, authorized
		f.notificationID = ""
		return false, nil
	}
	if len(response.Credentials) == 0 || response.Interval != nil || resp.StatusCode != http.StatusOK {
		return false, f.refuse(ctx, fmt.Errorf("%w: invalid credential response", ErrMalformed))
	}
	grant, err := f.encodeRefreshGrant()
	if err != nil {
		return false, f.refuse(ctx, err)
	}
	batch := wallet.Batch{Format: config.Format, CredentialIdentifier: target.Identifier, Grant: grant, GrantID: f.grantID, ConfigurationID: target.ConfigurationID, GrantJoinVersion: f.grantVersion}
	if grant != nil && f.dpop != nil {
		batch.GrantKeyID = f.dpop.ID
	}
	for _, entry := range response.Credentials {
		var encoded string
		if len(entry.Credential) == 0 {
			return false, f.refuse(ctx, fmt.Errorf("%w: response has no credential", ErrMalformed))
		}
		if entry.Credential[0] == '"' {
			if err := json.Unmarshal(entry.Credential, &encoded); err != nil {
				return false, f.refuse(ctx, fmt.Errorf("%w: credential string: %w", ErrMalformed, err))
			}
			if encoded == "" {
				return false, f.refuse(ctx, fmt.Errorf("%w: empty credential", ErrMalformed))
			}
			batch.Credentials = append(batch.Credentials, []byte(encoded))
		} else if entry.Credential[0] == '{' {
			batch.Credentials = append(batch.Credentials, []byte(entry.Credential))
		} else {
			return false, f.refuse(ctx, fmt.Errorf("%w: credential must be a string or object", ErrMalformed))
		}
	}
	f.notificationID, f.transactionID = response.NotificationID, ""
	f.pendingBatch = &batch
	return f.receiveBatch(ctx)
}

func (f *Flow) isDeferredResponseValid(response credentialResponse, status int, transactionID string) bool {
	validTransaction := response.TransactionID != nil && *response.TransactionID != "" && (transactionID == "" || *response.TransactionID == transactionID)
	validInterval := response.Interval != nil && *response.Interval > 0 && *response.Interval <= math.MaxInt64/int64(time.Second)
	return validTransaction && validInterval && response.Credentials == nil && status == http.StatusAccepted && f.metadata.DeferredEndpoint != ""
}

func (f *Flow) batchSize() (count, capacity int, err error) {
	capacity = 1
	if f.metadata.Batch != nil {
		capacity = f.metadata.Batch.Size
	}
	capacity = min(capacity, f.client.options.MaxBatchSize)
	count = max(1, f.client.options.BatchSize)
	if count > capacity {
		return 0, capacity, fmt.Errorf("%w: requested batch exceeds issuer or wallet limit", ErrMalformed)
	}
	return count, capacity, nil
}
