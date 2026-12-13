//go:build vcknots_admission_candidate

#include "wallet_reference.h"

extern wallet_buffer walletReferenceCall(uint64_t, wallet_slice, wallet_slice);

wallet_buffer wallet_reference_call(uint64_t handle, wallet_slice method, wallet_slice request) {
    return walletReferenceCall(handle, method, request);
}
