//go:build !vcknots_admission_candidate

package wasmapi

// enterWallet admits every Wallet call: an ordinary guest has no reference.
func enterWallet() error { return nil }
