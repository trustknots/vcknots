package oid4vci

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

func newAuthorizationState(o Options) authorizationState {
	return authorizationState{State: o.NewToken(), CodeVerifier: o.NewToken() + o.NewToken(), ClientID: o.ClientID, RedirectURI: o.RedirectURI}
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func isCodeVerifier(verifier string) bool {
	return len(verifier) >= 43 && len(verifier) <= 128 && strings.IndexFunc(verifier, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r))
	}) == -1
}
