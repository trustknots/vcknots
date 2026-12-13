//go:build capi_test

#include "testhost.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>

extern wallet_buffer testInvoke(uintptr_t, uint64_t, wallet_slice, wallet_slice);

struct test_host {
    uintptr_t handle;
    int foreign;
    atomic_int calls;
    atomic_int releases;
    _Atomic uint64_t token;
    atomic_int cancelled;
    atomic_int initially_cancelled;
    int invalid_buffer;
};

typedef struct {
    test_host *host;
    uint64_t token;
    wallet_slice method;
    wallet_slice request;
    wallet_buffer response;
} test_call;

static void *test_answer(void *arg) {
    test_call *call = arg;
    atomic_store(&call->host->initially_cancelled, wallet_is_cancelled(call->token));
    call->response = testInvoke(call->host->handle, call->token, call->method, call->request);
    atomic_store(&call->host->cancelled, wallet_is_cancelled(call->token));
    return NULL;
}

static wallet_buffer test_invoke(void *userdata, uint64_t token, wallet_slice method, wallet_slice request) {
    test_host *host = userdata;
    atomic_fetch_add(&host->calls, 1);
    atomic_store(&host->token, token);
    if (host->invalid_buffer) {
        return (wallet_buffer){ .data = NULL, .len = 1 };
    }
    test_call call = { .host = host, .token = token, .method = method, .request = request };
    if (host->foreign) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, test_answer, &call) != 0 || pthread_join(thread, NULL) != 0) {
            abort();
        }
    } else {
        test_answer(&call);
    }
    return call.response;
}

static void test_release(void *userdata, wallet_buffer buffer) {
    test_host *host = userdata;
    atomic_fetch_add(&host->releases, 1);
    free(buffer.data);
}

test_host *test_host_new(uintptr_t handle, int foreign) {
    test_host *host = calloc(1, sizeof(test_host));
    if (host == NULL) {
        abort();
    }
    host->handle = handle;
    host->foreign = foreign;
    return host;
}

void test_host_destroy(test_host *host) {
    free(host);
}

wallet_registration test_host_register(test_host *host, wallet_slice name, int variant) {
    struct {
        wallet_port port;
        uint64_t extension;
    } table = { .port = {
        .struct_size = sizeof(wallet_port), .abi_version = WALLET_ABI_VERSION,
        .userdata = host, .invoke = test_invoke, .release = test_release
    }};
    switch (variant) {
    case 1: table.port.abi_version++; break;
    case 2: table.port.struct_size--; break;
    case 3: table.port.invoke = NULL; break;
    case 4: table.port.release = NULL; break;
    case 5: table.port.struct_size = sizeof(table); break;
    case 6: return wallet_register_port(name, NULL);
    }
    return wallet_register_port(name, &table.port);
}

int test_host_calls(test_host *host) {
    return atomic_load(&host->calls);
}

int test_host_releases(test_host *host) {
    return atomic_load(&host->releases);
}

uint64_t test_host_token(test_host *host) {
    return atomic_load(&host->token);
}

int test_host_cancelled(test_host *host) {
    return atomic_load(&host->cancelled);
}

int test_host_initially_cancelled(test_host *host) {
    return atomic_load(&host->initially_cancelled);
}

void test_host_invalid_buffer(test_host *host) {
    host->invalid_buffer = 1;
}
