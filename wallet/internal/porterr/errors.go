// Package porterr declares errors shared by Wallet ports.
package porterr

import "errors"

// ErrUnavailable reports that a port could not complete a request.
var ErrUnavailable = errors.New("wallet: unavailable")
