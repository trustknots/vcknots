//go:build capi_test

package main

/*
#include "wallet.h"
*/
import "C"

import "context"

func testCallOp(_ context.Context, ref uint64, op string, request []byte) ([]byte, error) {
	name := ownedBuffer([]byte(op))
	defer C.wallet_free(name)
	input := ownedBuffer(request)
	defer C.wallet_free(input)
	output := C.wallet_call(C.uint64_t(ref), C.wallet_slice(name), C.wallet_slice(input))
	defer C.wallet_free(output)
	return copyBytes(output.data, output.len)
}
