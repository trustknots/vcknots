package scenario

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/key"
)

// GrantFault describes the point at which a refresh grant write fails.
type GrantFault string

const (
	GrantWritten        GrantFault = "written"
	GrantUncommitted    GrantFault = "uncommitted"
	GrantUnacknowledged GrantFault = "committed reply lost"
	GrantCallCancelled  GrantFault = "committed then call cancelled"
)

// RefreshHost serves an OID4VCI issuer that rotates refresh tokens and can lose the next Repository grant write acknowledgement.
type RefreshHost struct {
	*Host
	Fault                  GrantFault
	Armed                  bool
	Cancel                 context.CancelFunc
	Signers                map[string]*ecdsa.PrivateKey
	RefreshToken, holder   string
	Identifiers            []string
	Tokens, Credentials    int
	GrantWrites, Committed int
}

func (h *RefreshHost) Call(ctx context.Context, method string, data []byte) ([]byte, error) {
	switch method {
	case "repository.put_grant":
		return h.putGrant(ctx, data)
	case "http.round_trip":
		r, err := Decode[abi.Request](data)
		if err != nil {
			return nil, err
		}
		in, err := Decode[struct {
			Method string              `json:"method"`
			URL    string              `json:"url"`
			Header map[string][]string `json:"header"`
			Body   []byte              `json:"body"`
		}](r.Input)
		if err != nil {
			return nil, err
		}
		var value any
		switch {
		case strings.HasSuffix(in.URL, "/token"):
			h.Tokens++
			value = map[string]any{"access_token": fmt.Sprint("access-", h.Tokens), "token_type": "DPoP", "refresh_token": h.RefreshToken, "authorization_details": []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": h.Identifiers}}}
		case strings.HasSuffix(in.URL, "/credential"):
			h.Credentials++
			value = map[string]any{"credentials": []any{map[string]any{"credential": string(h.Raw(fmt.Sprint("Holder ", h.Credentials), h.holder))}}}
		default:
			return h.Serve(ctx, method, data)
		}
		body, err := abi.Marshal(value)
		if err != nil {
			return nil, err
		}
		return Respond(struct {
			Status int                 `json:"status_code"`
			Header map[string][]string `json:"header"`
			Body   []byte              `json:"body"`
		}{200, map[string][]string{"Content-Type": {"application/json"}}, body}, nil)
	case "key_store.generate", "key_store.allocate", "key_store.release", "key_store.retire", "key_store.sign":
		r, err := Decode[abi.Request](data)
		if err != nil {
			return nil, err
		}
		return Respond(h.holderKey(method, r.Input))
	}
	return h.Serve(ctx, method, data)
}

// holderKey gives every generated key its own private key so that the wallet can keep its
// client instance, DPoP and holder keys independent.
func (h *RefreshHost) holderKey(method string, data []byte) (any, error) {
	if method == "key_store.sign" {
		r, err := Decode[struct {
			ID        string        `json:"id"`
			Algorithm key.Algorithm `json:"algorithm"`
			Message   []byte        `json:"message"`
		}](data)
		if err != nil {
			return nil, err
		}
		private, ok := h.Signers[r.ID]
		if _, live := h.Keys[r.ID]; !ok || !live {
			return nil, key.ErrInvalidated
		}
		digest := sha256.Sum256(r.Message)
		signature, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
		return struct {
			Signature []byte `json:"signature"`
			Encoding  string `json:"encoding"`
		}{signature, "der"}, err
	}
	var allocation struct {
		ID    key.AllocationID `json:"id"`
		Spec  key.Spec         `json:"spec"`
		KeyID string           `json:"key_id"`
	}
	switch method {
	case "key_store.release", "key_store.retire":
		if err := abi.Unmarshal(data, &allocation); err != nil {
			return nil, err
		}
		for _, id := range h.Allocations[allocation.ID] {
			if method == "key_store.release" || id == allocation.KeyID {
				delete(h.Keys, id)
			}
		}
		return struct{}{}, nil
	case "key_store.allocate":
		if err := abi.Unmarshal(data, &allocation); err != nil {
			return nil, err
		}
		if members, ok := h.Allocations[allocation.ID]; ok {
			out := make([]key.Ref, len(members))
			for n, id := range members {
				if out[n], ok = h.Keys[id]; !ok {
					return nil, key.ErrInvalidated
				}
			}
			return out, nil
		}
	default:
		var err error
		if allocation.Spec, err = Decode[key.Spec](data); err != nil {
			return nil, err
		}
	}
	spec := allocation.Spec
	out := make([]key.Ref, spec.Count)
	for n := range out {
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		raw, err := (jose.JSONWebKey{Key: private.Public()}).MarshalJSON()
		if err != nil {
			return nil, err
		}
		public, err := key.ParsePublicKey(raw)
		if err != nil {
			return nil, err
		}
		h.holder = fmt.Sprintf("refresh-key-%d", len(h.Signers)+1)
		h.Signers[h.holder] = private
		out[n] = key.Ref{ID: h.holder, Algorithm: spec.Algorithm, Public: public}
		h.Keys[h.holder] = out[n]
		if allocation.ID != "" {
			h.Allocations[allocation.ID] = append(h.Allocations[allocation.ID], h.holder)
		}
	}
	return out, nil
}

func (h *RefreshHost) putGrant(ctx context.Context, data []byte) ([]byte, error) {
	var request abi.RepositoryRequest
	if err := abi.Unmarshal(data, &request); err != nil {
		return nil, err
	}
	if err := abi.ValidateRepositoryRequest("repository.put_grant", request); err != nil {
		return nil, err
	}
	h.GrantWrites++
	fault := GrantWritten
	if h.Armed {
		fault, h.Armed = h.Fault, false
	}
	if fault == GrantUncommitted {
		return Respond(nil, fmt.Errorf("%w: storage reply did not arrive", wallet.ErrUnavailable))
	}
	out, err := RepositoryOutput(ctx, h.Repository, "repository.put_grant", request.Input)
	if err == nil {
		h.Committed++
	}
	switch fault {
	case GrantUnacknowledged:
		return Respond(nil, fmt.Errorf("%w: storage reply did not arrive", wallet.ErrUnavailable))
	case GrantCallCancelled:
		h.Cancel()
	}
	return Respond(out, err)
}

// Respond encodes a host callback result or refusal.
func Respond(output any, err error) ([]byte, error) {
	response := abi.Response{Error: abi.NewError(err)}
	if err == nil {
		var encodeErr error
		if response.Output, encodeErr = abi.Marshal(output); encodeErr != nil {
			return nil, encodeErr
		}
	}
	return abi.Marshal(response)
}
