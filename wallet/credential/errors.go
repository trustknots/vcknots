package credential

import "errors"

// Expected refusals match these sentinels with errors.Is.
var (
	ErrRefused       = errors.New("credential: refused")
	ErrMalformed     = errors.New("credential: malformed input")
	ErrListRefused   = errors.New("credential: status list refused")
	ErrNoRule        = errors.New("credential: no issuer rule")
	ErrFormat        = errors.New("credential: format not allowed by policy")
	ErrAlgorithm     = errors.New("credential: signing algorithm not allowed by policy")
	ErrDIDMethod     = errors.New("credential: DID method not allowed by policy")
	ErrKeyResolution = errors.New("credential: issuer key resolved by a mechanism the rule does not name")
	ErrBinding       = errors.New("credential: issuer not bound to the Credential Issuer")
	ErrTypes         = errors.New("credential: expected types missing")
	ErrNotYetValid   = errors.New("credential: not yet valid")
	ErrExpired       = errors.New("credential: expired")
	ErrKeyBinding    = errors.New("credential: not bound to an expected key")
	ErrRevoked       = errors.New("credential: revoked")
	ErrSuspended     = errors.New("credential: suspended")
	ErrUnchecked     = errors.New("credential: status reference without a fresh check")
	ErrNoReference   = errors.New("credential: no status reference")
	ErrRawDigest     = errors.New("credential: verification is for other bytes")
	ErrSchema        = errors.New("credential: unknown stored schema")
)
