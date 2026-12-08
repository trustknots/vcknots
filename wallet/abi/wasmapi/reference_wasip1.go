//go:build vcknots_admission_candidate

package wasmapi

import (
	"bytes"
	"context"
	"fmt"
	"sync"

	"github.com/trustknots/vcknots/wallet/abi"
)

// A guest instance serves a Wallet or reference Repositories, never both: a
// Wallet's Repository callback must reach another instance, so serving it
// never re-enters the instance that waits on it.
var role struct {
	sync.Mutex
	name string
}

func enter(name string) error {
	role.Lock()
	defer role.Unlock()
	if role.name != "" && role.name != name {
		return fmt.Errorf("%w: this instance serves a %s", abi.ErrReference, role.name)
	}
	role.name = name
	return nil
}

func enterWallet() error { return enter("Wallet") }

// ReferenceCall answers one reference call from two [Alloc] buffers and
// returns the response packed as address<<32|size. The caller frees the
// input and response buffers.
func ReferenceCall(call abi.OpCallFunc, ref uint64, methodPtr, methodSize, requestPtr, requestSize uint32) uint64 {
	if err := enter("reference Repository"); err != nil {
		return referenceError(err)
	}
	method, err := Bytes(methodPtr, methodSize)
	if err != nil {
		return referenceError(err)
	}
	request, err := Bytes(requestPtr, requestSize)
	if err != nil {
		return referenceError(err)
	}
	response, err := call(context.Background(), ref, string(bytes.Clone(method)), bytes.Clone(request))
	if err != nil {
		return referenceError(err)
	}
	return opBytes(response)
}

// referenceError answers an entry failure in the reference's response shape:
// one error and no output, as every reference answer has.
func referenceError(err error) uint64 {
	response, marshalErr := abi.Marshal(abi.Response{Error: abi.NewError(err)})
	if marshalErr != nil {
		panic(marshalErr)
	}
	return opBytes(response)
}
