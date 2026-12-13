//go:build vcknots_admission_candidate

package main

/*
#include "wallet.h"
*/
import "C"

import (
	"context"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/reference"
)

// references is the library's reference table. It shares nothing with the
// Wallet operation table, so a host's Repository callback can call it while
// a Wallet waits on that callback.
var references = reference.NewTable(nil)

//export walletReferenceCall
func walletReferenceCall(ref C.uint64_t, method, request C.wallet_slice) C.wallet_buffer {
	name, err := copyBytes(method.data, method.len)
	if err != nil {
		return referenceErrorBuffer(err)
	}
	data, err := copyBytes(request.data, request.len)
	if err != nil {
		return referenceErrorBuffer(err)
	}
	response, err := references.Call(context.Background(), uint64(ref), string(name), data)
	if err != nil {
		return referenceErrorBuffer(err)
	}
	return ownedBuffer(response)
}

// referenceErrorBuffer answers an entry failure in the reference's response
// shape: one error and no output, as every reference answer has.
func referenceErrorBuffer(err error) C.wallet_buffer {
	data, marshalErr := abi.Marshal(abi.Response{Error: abi.NewError(err)})
	if marshalErr != nil {
		panic(marshalErr)
	}
	return ownedBuffer(data)
}
