#ifndef VCKNOTS_WALLET_REFERENCE_H
#define VCKNOTS_WALLET_REFERENCE_H

/* The reference Repository entry. Only a library built with the
 * vcknots_admission_candidate tag has it. A host that selects the reference
 * opens it with reference.open (handle 0), forwards its Wallet's Repository
 * callbacks to it, and releases it with reference.release after the Wallet.
 * It never calls a Wallet, so a Repository callback may call it. */

#include "wallet.h"

#ifdef __cplusplus
extern "C" {
#endif

wallet_buffer wallet_reference_call(uint64_t handle, wallet_slice method, wallet_slice request);

#ifdef __cplusplus
}
#endif
#endif
