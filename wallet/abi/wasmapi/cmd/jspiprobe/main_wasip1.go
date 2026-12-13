package main

import (
	"context"

	"github.com/trustknots/vcknots/wallet/abi/wasmapi"
)

//go:wasmexport alloc
func alloc(size uint32) uint32 { return wasmapi.Alloc(size) }

//go:wasmexport free
func free(ptr uint32) { wasmapi.Free(ptr) }

//go:wasmexport port_call
func portCall(methodPtr, methodSize, requestPtr, requestSize uint32) uint64 {
	method, err := wasmapi.Bytes(methodPtr, methodSize)
	if err != nil {
		panic(err)
	}
	request, err := wasmapi.Bytes(requestPtr, requestSize)
	if err != nil {
		panic(err)
	}
	response, err := wasmapi.Call(context.Background(), string(method), request)
	if err != nil {
		panic(err)
	}
	ptr := wasmapi.Alloc(uint32(len(response)))
	value, err := wasmapi.Bytes(ptr, uint32(len(response)))
	if err != nil {
		panic(err)
	}
	copy(value, response)
	return uint64(ptr)<<32 | uint64(len(response))
}

func main() {}
