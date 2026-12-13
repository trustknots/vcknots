#include "wallet.h"
#include <stdlib.h>
#include <string.h>

typedef void (*python_invoke)(uint64_t, wallet_slice, wallet_slice, wallet_buffer *);
static python_invoke callback;

static wallet_buffer invoke(void *userdata, uint64_t token, wallet_slice method, wallet_slice request) {
    (void)userdata;
    wallet_buffer response = {0};
    callback(token, method, request, &response);
    return response;
}

static void release(void *userdata, wallet_buffer response) {
    (void)userdata;
    free(response.data);
}

wallet_registration python_register(wallet_slice name, python_invoke fn) {
    wallet_port port = {sizeof(wallet_port), WALLET_ABI_VERSION, NULL, invoke, release};
    wallet_registration result = wallet_register_port(name, &port);
    if (result.handle != 0) callback = fn;
    return result;
}

int python_response(wallet_buffer *out, wallet_slice data) {
    out->data = malloc(data.len);
    if (out->data == NULL) return 0;
    memcpy(out->data, data.data, data.len);
    out->len = data.len;
    return 1;
}
