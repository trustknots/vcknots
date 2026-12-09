//go:build capi_test

package main

/*
#include "testhost.h"
*/
import "C"

import (
	"context"
	"fmt"
	"runtime/cgo"
	"sync/atomic"

	"github.com/trustknots/vcknots/wallet/abi"
)

var testNames atomic.Uint64

type cTestHost struct {
	state *C.test_host
	goRef cgo.Handle
	ref   uint64
	name  string
}

func newTestHost(host abi.HostFunc, foreign bool) *cTestHost {
	goRef := cgo.NewHandle(host)
	var thread C.int
	if foreign {
		thread = 1
	}
	return &cTestHost{state: C.test_host_new(C.uintptr_t(goRef), thread), goRef: goRef, name: fmt.Sprintf("test-%d", testNames.Add(1))}
}

func (h *cTestHost) register(variant int) error {
	name := ownedBuffer([]byte(h.name))
	defer C.wallet_free(name)
	result := C.test_host_register(h.state, C.wallet_slice(name), C.int(variant))
	if result.error.data != nil {
		defer C.wallet_free(result.error)
		return decodeTestError(result.error)
	}
	h.ref = uint64(result.handle)
	return nil
}

func releaseTestPort(ref uint64) error {
	buffer := C.wallet_release_port(C.uint64_t(ref))
	defer C.wallet_free(buffer)
	if buffer.data == nil {
		return nil
	}
	return decodeTestError(buffer)
}

func decodeTestError(buffer C.wallet_buffer) error {
	data, err := copyBytes(buffer.data, buffer.len)
	if err != nil {
		return err
	}
	var refusal abi.Error
	if err := abi.Unmarshal(data, &refusal); err != nil {
		return err
	}
	return &refusal
}

func (h *cTestHost) destroy() {
	C.test_host_destroy(h.state)
	h.goRef.Delete()
}

func (h *cTestHost) counts() (int, int) {
	return int(C.test_host_calls(h.state)), int(C.test_host_releases(h.state))
}

func isTestCancelled(token uint64) bool {
	return C.wallet_is_cancelled(C.uint64_t(token)) != 0
}

func (h *cTestHost) cancellation() (uint64, bool) {
	return uint64(C.test_host_token(h.state)), C.test_host_cancelled(h.state) != 0
}

func (h *cTestHost) isInitiallyCancelled() bool {
	return C.test_host_initially_cancelled(h.state) != 0
}

func (h *cTestHost) invalidBuffer() {
	C.test_host_invalid_buffer(h.state)
}

//export testInvoke
func testInvoke(reference C.uintptr_t, token C.uint64_t, method, request C.wallet_slice) C.wallet_buffer {
	hostValue := cgo.Handle(reference).Value()
	host, ok := hostValue.(abi.HostFunc)
	if !ok || host == nil {
		panic(fmt.Errorf("test host: handle %d has invalid callback of type %T", reference, hostValue))
	}
	value, ok := cancellations.Load(uint64(token))
	if !ok {
		panic(fmt.Errorf("test host: unknown cancellation token %d", token))
	}
	ctx, ok := value.(context.Context)
	if !ok {
		panic(fmt.Errorf("test host: cancellation token %d has context of type %T, want context.Context", token, value))
	}
	m, err := copyBytes(method.data, method.len)
	if err != nil {
		panic(err)
	}
	r, err := copyBytes(request.data, request.len)
	if err != nil {
		panic(err)
	}
	response, err := host(ctx, string(m), r)
	if err != nil {
		response, err = abi.Marshal(abi.Response{Error: abi.NewError(err)})
		if err != nil {
			panic(err)
		}
	}
	return ownedBuffer(response)
}
