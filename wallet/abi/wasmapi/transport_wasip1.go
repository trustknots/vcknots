package wasmapi

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"unsafe"

	"github.com/trustknots/vcknots/wallet/abi"
)

var _ abi.HostFunc = Call

var buffers = struct {
	sync.Mutex
	values map[uint32][]byte
}{values: make(map[uint32][]byte)}

// Alloc reserves size bytes until Free and returns their wasm32 address, or zero for an empty buffer.
func Alloc(size uint32) uint32 {
	if size == 0 {
		return 0
	}
	value := make([]byte, size)
	ptr := uint32(uintptr(unsafe.Pointer(unsafe.SliceData(value))))
	buffers.Lock()
	buffers.values[ptr] = value
	buffers.Unlock()
	return ptr
}

// Free releases a buffer allocated by Alloc; releasing zero or an unknown address is harmless.
func Free(ptr uint32) {
	buffers.Lock()
	delete(buffers.values, ptr)
	buffers.Unlock()
}

// Bytes borrows size bytes at an Alloc address until Free, refusing an unknown or oversized buffer.
func Bytes(ptr, size uint32) ([]byte, error) {
	if ptr == 0 && size == 0 {
		return nil, nil
	}
	buffers.Lock()
	value, ok := buffers.values[ptr]
	buffers.Unlock()
	if !ok || uint64(size) > uint64(len(value)) {
		return nil, fmt.Errorf("wasmapi: invalid buffer %d/%d", ptr, size)
	}
	return value[:size], nil
}

//go:wasmimport wallet_host call
func hostCall(method string, request unsafe.Pointer, size uint32) uint64

// Call invokes wallet_host.call. The method and request are borrowed until
// the import returns. The host transfers an [Alloc] buffer packed as
// address<<32|size, which Call copies and frees.
func Call(_ context.Context, method string, request []byte) ([]byte, error) {
	result := hostCall(method, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	ptr, size := uint32(result>>32), uint32(result)
	defer Free(ptr)
	response, err := Bytes(ptr, size)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(response), nil
}
