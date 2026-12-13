#ifndef VCKNOTS_WALLET_H
#define VCKNOTS_WALLET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WALLET_ABI_VERSION 1

typedef struct {
    const uint8_t *data;
    size_t len;
} wallet_slice;

typedef struct {
    uint8_t *data;
    size_t len;
} wallet_buffer;

typedef struct {
    size_t struct_size;
    uint32_t abi_version;
    void *userdata;
    wallet_buffer (*invoke)(void *, uint64_t, wallet_slice, wallet_slice);
    void (*release)(void *, wallet_buffer);
} wallet_port;

typedef struct {
    uint64_t handle;
    wallet_buffer error;
} wallet_registration;

wallet_registration wallet_register_port(wallet_slice name, const wallet_port *table);
wallet_buffer wallet_release_port(uint64_t handle);
int32_t wallet_is_cancelled(uint64_t token);
wallet_buffer wallet_call(uint64_t handle, wallet_slice op, wallet_slice request);
void wallet_free(wallet_buffer buffer);

#ifdef __cplusplus
}
#endif
#endif
