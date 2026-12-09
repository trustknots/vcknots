// Package mdocalg relates the COSE identifiers used in mdoc to Wallet proof names.
package mdocalg

import "strconv"

const (
	ESP256  = -9
	ESP384  = -51
	ESP512  = -52
	Ed25519 = -19
)

var algorithms = map[int64]string{
	-7: "ES256", -35: "ES384", -36: "ES512", -8: "EdDSA",
	ESP256: "ESP256", ESP384: "ESP384", ESP512: "ESP512", Ed25519: "Ed25519",
}

// Name returns the stable proof name for a COSE identifier.
func Name(id int64) string {
	if name, ok := algorithms[id]; ok {
		return name
	}
	return strconv.FormatInt(id, 10)
}

// IssuerNames returns the proof names accepted by an OpenID4VP issuer algorithm list.
// For a verified mdoc, each legacy ECDSA algorithm is already bound to its supported curve.
func IssuerNames(ids []int64) []string {
	accepted := make([]string, 0, len(ids))
	for _, id := range ids {
		accepted = append(accepted, Name(id))
		switch id {
		case ESP256:
			accepted = append(accepted, "ES256")
		case ESP384:
			accepted = append(accepted, "ES384")
		case ESP512:
			accepted = append(accepted, "ES512")
		case Ed25519:
			accepted = append(accepted, "EdDSA")
		}
	}
	return accepted
}
