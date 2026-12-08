#include "wallet.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static wallet_buffer invoke(void *state, uint64_t token, wallet_slice method, wallet_slice request) {
    (void)state;
    (void)token;
    (void)method;
    (void)request;
    abort();
}

static void release(void *state, wallet_buffer buffer) {
    (void)state;
    free(buffer.data);
}

static void assert_code(wallet_buffer error, const char *code) {
    assert(error.data != NULL);
    assert(error.len < 1024);
    char text[1024];
    memcpy(text, error.data, error.len);
    text[error.len] = '\0';
    assert(strstr(text, code) != NULL);
    wallet_free(error);
}

int main(void) {
    wallet_slice name = { .data = (const uint8_t *)"repository", .len = 10 };
    wallet_port table = {
        .struct_size = sizeof(wallet_port), .abi_version = WALLET_ABI_VERSION,
        .invoke = invoke, .release = release
    };
    wallet_registration first = wallet_register_port(name, &table);
    assert(first.handle != 0 && first.error.data == NULL);
    wallet_registration duplicate = wallet_register_port(name, &table);
    assert(duplicate.handle == 0);
    assert_code(duplicate.error, "\"config\"");
    wallet_buffer result = wallet_release_port(first.handle);
    assert(result.data == NULL && result.len == 0);
    assert_code(wallet_release_port(first.handle), "\"invalid_handle\"");

    wallet_registration second = wallet_register_port(name, &table);
    assert(second.handle != 0 && second.handle != first.handle && second.error.data == NULL);
    assert_code(wallet_release_port(first.handle), "\"invalid_handle\"");
    result = wallet_release_port(second.handle);
    assert(result.data == NULL && result.len == 0);

    table.abi_version++;
    assert_code(wallet_register_port(name, &table).error, "\"config\"");
    table.abi_version = WALLET_ABI_VERSION;
    wallet_slice invalid = { .data = NULL, .len = 1 };
    assert_code(wallet_register_port(invalid, &table).error, "\"config\"");
    assert(wallet_is_cancelled(0) == 1);
    wallet_free((wallet_buffer){0});
    puts("C host: registration, version, ownership and stale handles passed");
    return 0;
}
