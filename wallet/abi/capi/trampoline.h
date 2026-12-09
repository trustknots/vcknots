#ifndef VCKNOTS_WALLET_TRAMPOLINE_H
#define VCKNOTS_WALLET_TRAMPOLINE_H

#include "wallet.h"

int wallet_copy_port(const wallet_port *source, wallet_port *target);
wallet_buffer wallet_invoke_port(wallet_port *port, uint64_t token, wallet_slice method, wallet_slice request);
void wallet_release_buffer(wallet_port *port, wallet_buffer buffer);

#endif
