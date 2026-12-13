//go:build vcknots_admission_candidate

package main

import (
	"github.com/trustknots/vcknots/wallet/abi/reference"
	"github.com/trustknots/vcknots/wallet/abi/wasmapi"
)

var references = reference.NewTable(nil)

//go:wasmexport reference_call
func referenceCall(ref uint64, methodPtr, methodSize, requestPtr, requestSize uint32) uint64 {
	return wasmapi.ReferenceCall(references.Call, ref, methodPtr, methodSize, requestPtr, requestSize)
}
