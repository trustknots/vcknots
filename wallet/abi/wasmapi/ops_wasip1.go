package wasmapi

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/trustknots/vcknots/wallet/abi"
)

var registeredPorts = struct {
	sync.Mutex
	names map[string]bool
}{names: map[string]bool{}}

var operations = abi.NewOpTable(func(name string) (abi.HostFunc, error) {
	registeredPorts.Lock()
	registered := registeredPorts.names[name]
	registeredPorts.Unlock()
	if !registered {
		return nil, fmt.Errorf("unregistered port %q", name)
	}
	return func(ctx context.Context, method string, request []byte) ([]byte, error) {
		return Call(ctx, name+"/"+method, request)
	}, nil
})

// RegisterPort reads a port name from an [Alloc] buffer. Names must be
// nonempty and contain no slash. It returns the operation response packed
// as address<<32|size. The caller frees the name and response buffers.
func RegisterPort(ptr, size uint32) uint64 {
	if err := enterWallet(); err != nil {
		return opError(err)
	}
	name, err := Bytes(ptr, size)
	if err != nil {
		return opError(err)
	}
	if len(name) == 0 || strings.Contains(string(name), "/") {
		return opError(fmt.Errorf("%w: invalid port name", abi.ErrReference))
	}
	registeredPorts.Lock()
	registeredPorts.names[string(name)] = true
	registeredPorts.Unlock()
	return opBytes([]byte(`{"output":[]}`))
}

// CallOp dispatches an operation from two [Alloc] buffers and returns the
// response packed as address<<32|size. The caller frees the input and
// response buffers.
func CallOp(ref uint64, opPtr, opSize, requestPtr, requestSize uint32) uint64 {
	if err := enterWallet(); err != nil {
		return opError(err)
	}
	op, err := Bytes(opPtr, opSize)
	if err != nil {
		return opError(err)
	}
	request, err := Bytes(requestPtr, requestSize)
	if err != nil {
		return opError(err)
	}
	response, err := operations.Call(context.Background(), ref, string(bytes.Clone(op)), bytes.Clone(request))
	if err != nil {
		return opError(err)
	}
	return opBytes(response)
}

func opError(err error) uint64 {
	response, marshalErr := abi.Marshal(struct {
		Output any        `json:"output"`
		Error  *abi.Error `json:"error"`
	}{nil, abi.NewError(err)})
	if marshalErr != nil {
		panic(marshalErr)
	}
	return opBytes(response)
}

func opBytes(response []byte) uint64 {
	ptr := Alloc(uint32(len(response)))
	out, err := Bytes(ptr, uint32(len(response)))
	if err != nil {
		panic(err)
	}
	copy(out, response)
	return uint64(ptr)<<32 | uint64(len(response))
}
