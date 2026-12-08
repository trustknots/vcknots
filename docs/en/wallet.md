---
sidebar_position: 13
---

# Compose and use the Go wallet

The wallet verifies and stores credentials through explicit host ports. Applications compose issuance and presentation clients separately. Use Go 1.27.4 as pinned in `wallet/mise.toml` and enable `GOEXPERIMENT=jsonv2`.

## Supply storage, keys, and trust

`wallet.New(wallet.Options)` validates the Repository, formats, issuer rules, key resolvers, status resolvers, and verifier policy. A nil Repository is an error. Required ports have no automatic plugin or filesystem fallback. The clock defaults to `time.Now`; nil logging discards logs.

The following composition uses the HAIP preset. Supply a Repository, a key store that allocates (`key.AllocatingStore`), independent trust roots, and an HTTP client that restricts destinations and redirects. Transport TLS roots, credential issuer roots, and verifier roots serve separate purposes. An incoming `x5c` chain never supplies its own trust anchor.

```go
package example

import (
	"net/http"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/trust"
)

func Compose(repo wallet.Repository, keys key.AllocatingStore, roots trust.RootsOfTrust,
	httpClient *http.Client, clientID string,
) (*wallet.Wallet, *oid4vci.Client, *oid4vp.Client, error) {
	wo, vciOptions, vpOptions, err := haip.Preset(haip.Config{
		Repository: repo, Keys: keys, Roots: roots,
		HTTPClient: httpClient, ClientID: clientID,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	w, err := wallet.New(wo)
	if err != nil {
		return nil, nil, nil, err
	}
	vci, err := oid4vci.New(w, vciOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	vp, err := oid4vp.New(w, vpOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	return w, vci, vp, nil
}
```

`profile/haip.Preset` constructs options without I/O. It requires storage and keys, uses SD-JWT VC and x5c issuer verification, and requires DPoP, client authentication, holder binding, and encrypted presentation responses. PAR, scope authorization, and authorization-response issuer checks apply to their respective flows. The caller can change the returned Go options; the preset is not an immutable enforcement wrapper. The HAIP preset uses SD-JWT VC by default and also accepts ISO mdoc when you set `haip.Config.EnableMdoc` to `true`. A custom Go composition can register the [mdoc adapter](https://github.com/trustknots/vcknots/tree/main/wallet/format/mdoc) in `wallet.Options.Formats` and allow its format in the credential policy.

When a pre-issued OAuth client instance key (`ClientInstanceKey`) or a registered `private_key_jwt` key lives outside the Wallet's key store, set `ClientKeys` to the host's `key.SigningStore`. For `private_key_jwt`, set `PrivateKeyJWT` on the issuance options that `Preset` returns and leave `WalletAttester` unset. The client only signs with that store; the Wallet store keeps its holder, DPoP, and generated client instance keys. A nil `ClientKeys` uses `Keys` for both.

For a custom credential format or issuer directory, compose `wallet.Options` directly. Each `credential.IssuerRule` selects one `KeyResolution` and binding rule. The wallet uses the resolver for that mechanism rather than trying an ordered chain until one succeeds. See the executable [custom composition example](https://github.com/trustknots/vcknots/tree/main/wallet/examples/custom_composition).

## Receive and save credentials

Use `vci.ReceiveOffer(ctx, offerURI)` to obtain a `Flow`. An Issuance tracks one acquisition through completion, pending issuance, refusal, or cancellation.

- For a pre-authorized code, call `Flow.RequestToken(ctx, txCode)`. Supply the transaction code when the offer requires it.
- For an authorization code, call `Flow.BeginAuthorization(ctx)`, open the returned URL, and pass the callback URL to `Flow.ReceiveAuthorizationResponse(ctx, responseURL)`. That method validates the callback and exchanges the code.
- After either token exchange, call `Flow.RequestCredentials(ctx)`. If issuance is deferred, wait until `Flow.NextAttemptAt()` before calling `Flow.RequestDeferredCredential(ctx)`. If it stays pending, repeat at the next retry time. When the deferred batch completes, call `Flow.RequestCredentials(ctx)` for any remaining targets.

The Wallet verifies the issued batch and saves accepted Credentials atomically through the Repository. Each stored Credential represents one accepted instance. User cancellation of a key operation remains retryable.

Keep one writer per issuance or protocol flow. Persist the protocol flow’s `Checkpoint()` after every call, including errors. It includes the issuance record once an Issuance exists. If driving an Issuance directly, persist its `Record`. Preserve partial results and known grant versions. A failed token request can have an unknown remote outcome; do not resend a possibly spent authorization code or refresh token. Restore is pure reconstruction, not evidence of fresh authorization. A restored presentation Exchange must authenticate again.

For raw credentials, `w.Credentials().Import(ctx, raw, format, boundKeys...)` performs verified admission. `Receive` accepts an explicit `credential.Expectation`. `Get`, `List`, `Delete`, and status operations use `w.Credentials()`. The Repository owns atomic storage and shared grants. The host owns checkpoint persistence and key custody. Memory storage is suitable for a process, not restart recovery.

## Configure DPoP at the issuance client

Set `protocol/oid4vci.Options.DPoP`, independently of `wallet.Options`.

| Value | Behavior |
| --- | --- |
| `oid4vci.DPoPPolicyIfSupported` | Zero/default. Uses DPoP when discovery or a trusted algorithm pin permits it and keys support it. Missing keys do not make this mode required. |
| `oid4vci.DPoPPolicyRequired` | Refuses issuance without DPoP. HAIP selects this value. |
| `oid4vci.DPoPPolicyDisabled` | Sends no DPoP proof, even when advertised. Refuses a saved DPoP-bound continuation before key, network, or Repository write effects. |

DPoP keys, credential holder keys, and registered OAuth client-authentication keys have independent purposes. Do not substitute one for another. `Issuances().BeginRefresh(ctx, dataset)` only reads and captures the complete original grant membership and issuance identity. Cleanup remains part of existing write operations, not BeginRefresh.

## Verify the request and get holder consent {#authenticate-before-presentation}

For a redirect, call `vp.ReceiveRequest(ctx, invocation)` to authenticate the verifier request. For DC API, pass the platform-asserted Origin to `ReceiveDCAPIRequest`. A custom verifier policy can allow unsigned DC API requests from the platform. A redirect requires verifier authentication.

1. Obtain the `Session` and inspect its matches. Select the Credentials and claims to disclose.
2. Show the holder the resulting `View` and approve its exact version after the holder consents.
3. Call `Exchange.Send(ctx)` and use the result for the exchange's response channel.

| Channel | What `Send` does |
| --- | --- |
| HTTP | Posts the response and checks the verifier's reply. |
| DC API | Returns `Delivery.DCAPI` for the host to hand to the platform. An approved Session closes with `OutcomeUnknown` because the Wallet cannot observe delivery. |

A protocol refusal uses the exchange's response channel after the verifier policy allows it. Keep the observed outcome from the Session even if sending fails. An HTTP send attempt or a DC API handoff consumes the Exchange. A consumed Exchange cannot be checkpointed, and the host must prevent replay of any earlier checkpoint.

The domain Session owns selection and consent. Protocol adapters own endpoints and delivery. Formats own proof verification and disclosure. An application must not treat unverified request data as a destination or a trust root.

## Run the examples

The [example guide](https://github.com/trustknots/vcknots/blob/main/wallet/examples/README.md) covers [custom Go composition](https://github.com/trustknots/vcknots/tree/main/wallet/examples/custom_composition), [Wasm/Node](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-node/README.md), and [C/Python](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-python/README.md). These examples use process-local storage and keys. The [Go conformance CLI](https://github.com/trustknots/vcknots/blob/main/wallet/examples/conformance_sdjwt/README.md) uses persistent bbolt and software-key databases. The CLI uses explicit independent TLS, issuer, and verifier bundles. Local tests do not establish an OIDF certification result.

For offline maintenance, see [bbolt conversion](https://github.com/trustknots/vcknots/blob/main/wallet/storage/bolt/README.md) and [historical snapshot recovery](https://github.com/trustknots/vcknots/blob/main/wallet/storage/recovery/README.md). Data Integrity refuses documents containing `@direction` with `ErrBaseDirectionUnsupported`.

## Connect a C or Wasm host

The host supplies storage and keys through callbacks. It also provides HTTP for WASI. Use the [ABI guide](wallet-abi.md) for opening the Wallet, calling operations, and saving state. To load a guest credential format into a Go Wallet, see [Wasm Format plugins](wallet-wasm-plugins.md).
