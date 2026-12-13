#include "trampoline.h"
#include <stdlib.h>

extern wallet_registration walletRegisterPort(wallet_slice, wallet_port *);
extern wallet_buffer walletReleasePort(uint64_t);
extern int32_t walletIsCancelled(uint64_t);
extern wallet_buffer walletCall(uint64_t, wallet_slice, wallet_slice);

wallet_buffer wallet_call(uint64_t handle, wallet_slice op, wallet_slice request) {
    return walletCall(handle, op, request);
}

wallet_registration wallet_register_port(wallet_slice name, const wallet_port *table) {
    return walletRegisterPort(name, (wallet_port *)table);
}

wallet_buffer wallet_release_port(uint64_t handle) {
    return walletReleasePort(handle);
}

int32_t wallet_is_cancelled(uint64_t token) {
    return walletIsCancelled(token);
}

void wallet_free(wallet_buffer buffer) {
    free(buffer.data);
}

int wallet_copy_port(const wallet_port *source, wallet_port *target) {
    if (source == NULL || source->struct_size < sizeof(wallet_port) ||
        source->abi_version != WALLET_ABI_VERSION ||
        source->invoke == NULL || source->release == NULL) {
        return 0;
    }
    *target = *source;
    return 1;
}

wallet_buffer wallet_invoke_port(wallet_port *port, uint64_t token, wallet_slice method, wallet_slice request) {
    return port->invoke(port->userdata, token, method, request);
}

void wallet_release_buffer(wallet_port *port, wallet_buffer buffer) {
    port->release(port->userdata, buffer);
}
