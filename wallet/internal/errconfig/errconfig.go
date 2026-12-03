// Package errconfig declares the one sentinel for configuration the host supplied.
package errconfig

import "errors"

// ErrConfig reports configuration under which no call can succeed, found at construction or at the top of a call.
var ErrConfig = errors.New("wallet: invalid configuration")
