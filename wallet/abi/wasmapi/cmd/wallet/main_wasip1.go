package main

import "github.com/trustknots/vcknots/wallet/abi/wasmapi"

//go:wasmexport alloc
func alloc(size uint32) uint32 { return wasmapi.Alloc(size) }

//go:wasmexport free
func free(ptr uint32) { wasmapi.Free(ptr) }

//go:wasmexport wallet_call
func walletCall(ref uint64, opPtr, opSize, requestPtr, requestSize uint32) uint64 {
	return wasmapi.CallOp(ref, opPtr, opSize, requestPtr, requestSize)
}

//go:wasmexport wallet_register_port
func walletRegisterPort(ptr, size uint32) uint64 { return wasmapi.RegisterPort(ptr, size) }

func main() {}
