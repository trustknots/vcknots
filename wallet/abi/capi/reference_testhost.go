//go:build capi_test && vcknots_admission_candidate

package main

/*
#include "wallet_reference.h"
*/
import "C"

import (
	"context"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
)

func testReferenceCall(_ context.Context, ref uint64, method string, request []byte) ([]byte, error) {
	name := ownedBuffer([]byte(method))
	defer C.wallet_free(name)
	input := ownedBuffer(request)
	defer C.wallet_free(input)
	output := C.wallet_reference_call(C.uint64_t(ref), C.wallet_slice(name), C.wallet_slice(input))
	defer C.wallet_free(output)
	return copyBytes(output.data, output.len)
}

func referenceEntry(*testing.T) reftest.ReferenceCallFunc { return testReferenceCall }

// testReferenceInvalidSlice calls the entry with a method slice that has a
// length but no data, which the entry refuses before the table.
func testReferenceInvalidSlice() []byte {
	request := ownedBuffer([]byte(`{"input":{}}`))
	defer C.wallet_free(request)
	output := C.wallet_reference_call(0, C.wallet_slice{data: nil, len: 4}, C.wallet_slice(request))
	defer C.wallet_free(output)
	data, err := copyBytes(output.data, output.len)
	if err != nil {
		panic(err)
	}
	return data
}
