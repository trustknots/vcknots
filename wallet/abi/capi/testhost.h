//go:build capi_test

#include "wallet.h"

typedef struct test_host test_host;
test_host *test_host_new(uintptr_t handle, int foreign);
void test_host_destroy(test_host *host);
wallet_registration test_host_register(test_host *host, wallet_slice name, int variant);
int test_host_calls(test_host *host);
int test_host_releases(test_host *host);
uint64_t test_host_token(test_host *host);
int test_host_cancelled(test_host *host);
int test_host_initially_cancelled(test_host *host);
void test_host_invalid_buffer(test_host *host);
