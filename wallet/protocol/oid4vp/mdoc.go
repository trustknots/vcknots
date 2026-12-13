package oid4vp

import (
	"crypto"
	"crypto/sha256"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"github.com/trustknots/vcknots/wallet/presentation"
)

// mdocTranscript binds device authentication to the same recipient we use for the response.
func mdocTranscript(r request) ([]byte, error) {
	var thumbprint []byte
	if r.Encryption != nil {
		var err error
		thumbprint, err = r.Encryption.Key.Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("%w: oid4vp: mdoc response key thumbprint: %w", presentation.ErrMalformed, err)
		}
	}
	label := "OpenID4VPHandover"
	info := []any{r.ClientID, r.Request.Nonce, thumbprint, r.ResponseURI}
	if r.Request.Channel == presentation.ChannelDCAPI {
		label = "OpenID4VPDCAPIHandover"
		info = []any{r.Request.Origin, r.Request.Nonce, thumbprint}
	}
	raw, err := cbor.Marshal(info)
	if err != nil {
		return nil, fmt.Errorf("oid4vp: encode mdoc handover: %w", err)
	}
	digest := sha256.Sum256(raw)
	return cbor.Marshal([]any{nil, nil, []any{label, digest[:]}})
}
