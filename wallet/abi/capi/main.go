package main

/*
#include "trampoline.h"
*/
import "C"

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"unicode/utf8"
	"unsafe"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/internal/handles"
)

type portEntry struct {
	name  string
	table C.wallet_port
}

var ports = struct {
	sync.Mutex
	names map[string]uint64
	refs  handles.Table
}{names: make(map[string]uint64)}

var (
	cancellations        sync.Map
	cancellationSequence atomic.Uint64
)

func main() {}

//export walletRegisterPort
func walletRegisterPort(name C.wallet_slice, table *C.wallet_port) C.wallet_registration {
	data, err := copyBytes(name.data, name.len)
	if err != nil {
		return C.wallet_registration{error: errorBuffer(configError(err))}
	}
	entry := &portEntry{name: string(data)}
	if len(data) == 0 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 || C.wallet_copy_port(table, &entry.table) == 0 {
		return C.wallet_registration{error: errorBuffer(configError(fmt.Errorf("invalid port name or vtable")))}
	}
	ports.Lock()
	defer ports.Unlock()
	if _, exists := ports.names[entry.name]; exists {
		return C.wallet_registration{error: errorBuffer(configError(fmt.Errorf("port %q already registered", entry.name)))}
	}
	ref, err := ports.refs.Open(entry)
	if err != nil {
		return C.wallet_registration{error: errorBuffer(err)}
	}
	ports.names[entry.name] = ref
	return C.wallet_registration{handle: C.uint64_t(ref)}
}

//export walletReleasePort
func walletReleasePort(ref C.uint64_t) C.wallet_buffer {
	ports.Lock()
	defer ports.Unlock()
	value, err := ports.refs.Resolve(uint64(ref))
	if err != nil {
		return errorBuffer(err)
	}
	if err := ports.refs.Release(uint64(ref)); err != nil {
		return errorBuffer(err)
	}
	delete(ports.names, value.(*portEntry).name) //nolint:errcheck // Only walletRegisterPort inserts a *portEntry.
	return C.wallet_buffer{}
}

//export walletIsCancelled
func walletIsCancelled(token C.uint64_t) C.int32_t {
	value, ok := cancellations.Load(uint64(token))
	if !ok || value.(context.Context).Err() != nil { //nolint:errcheck // acquireCancellation stores a context.Context for every token.
		return 1
	}
	return 0
}

// NewHost binds to the current registration for name. Releasing that
// registration invalidates future calls through the returned transport.
// Keep userdata alive until in-flight calls and their buffer release
// callbacks have finished.
func NewHost(name string) (abi.HostFunc, error) {
	ports.Lock()
	ref, ok := ports.names[name]
	ports.Unlock()
	if !ok {
		return nil, configError(fmt.Errorf("port %q not registered", name))
	}
	return func(ctx context.Context, method string, request []byte) ([]byte, error) {
		return invokePort(ctx, ref, method, request)
	}, nil
}

func invokePort(ctx context.Context, ref uint64, method string, request []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	value, err := ports.refs.Resolve(ref)
	if err != nil {
		return nil, err
	}
	entry := value.(*portEntry) //nolint:errcheck // Only walletRegisterPort inserts a *portEntry.
	token, err := acquireCancellation(ctx)
	if err != nil {
		return nil, err
	}
	defer cancellations.Delete(token)
	m := ownedBuffer([]byte(method))
	defer C.wallet_free(m)
	r := ownedBuffer(request)
	defer C.wallet_free(r)
	response := C.wallet_invoke_port(&entry.table, C.uint64_t(token), C.wallet_slice(m), C.wallet_slice(r))
	defer C.wallet_release_buffer(&entry.table, response)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return copyBytes(response.data, response.len)
}

func acquireCancellation(ctx context.Context) (uint64, error) {
	for {
		previous := cancellationSequence.Load()
		if previous == math.MaxUint64 {
			return 0, fmt.Errorf("capi: cancellation tokens exhausted")
		}
		token := previous + 1
		if cancellationSequence.CompareAndSwap(previous, token) {
			cancellations.Store(token, ctx)
			return token, nil
		}
	}
}

func copyBytes(data *C.uint8_t, size C.size_t) ([]byte, error) {
	if uint64(size) > uint64(^uint(0)>>1) || data == nil && size != 0 {
		return nil, fmt.Errorf("capi: invalid buffer length %d", size)
	}
	return bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(data)), int(size))), nil
}

func ownedBuffer(data []byte) C.wallet_buffer {
	if len(data) == 0 {
		return C.wallet_buffer{}
	}
	return C.wallet_buffer{data: (*C.uint8_t)(C.CBytes(data)), len: C.size_t(len(data))}
}

func configError(err error) error {
	return &abi.Error{Codes: []string{"config"}, Message: "capi: " + err.Error()}
}

func errorBuffer(err error) C.wallet_buffer {
	data, marshalErr := abi.Marshal(abi.NewError(err))
	if marshalErr != nil {
		panic(marshalErr)
	}
	return ownedBuffer(data)
}
