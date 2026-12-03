---
sidebar_position: 13
---

# Compose and use the Go wallet

The wallet verifies and stores credentials through explicit host ports. Applications compose issuance and presentation clients separately. Use Go 1.27.4 as pinned in `wallet/mise.toml` and enable `GOEXPERIMENT=jsonv2`. The new API first required Go 1.27.3.

## Supply storage, keys, and trust

`wallet.New(wallet.Options)` validates the Repository, formats, issuer rules, key resolvers, status resolvers, and verifier policy. A nil Repository is an error. Required ports have no automatic plugin or filesystem fallback. The clock defaults to `time.Now`; nil logging discards logs.

The following composition uses the HAIP preset. Supply a Repository, a key Store, independent trust roots, and an HTTP client that restricts destinations and redirects. Transport TLS roots, credential issuer roots, and verifier roots serve separate purposes. An incoming `x5c` chain never supplies its own trust anchor.

```go
package example

import (
	"net/http"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

func Compose(repo wallet.Repository, keys key.Store, roots wallet.RootsOfTrust,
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
	vci, err := oid4vci.New(w, httpClient, vciOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	vp, err := oid4vp.New(w, httpClient, vpOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	return w, vci, vp, nil
}
```

`profile/haip.Preset` constructs options without I/O. It requires storage and keys, uses SD-JWT VC and x5c issuer verification, and requires DPoP, client authentication, holder binding, and encrypted presentation responses. PAR, scope authorization, and authorization-response issuer checks apply to their respective flows. The caller can change the returned Go options; the preset is not an immutable enforcement wrapper. ISO mdoc is outside this implementation.

For a custom credential format or issuer directory, compose `wallet.Options` directly. Each `credential.IssuerRule` selects one `KeyResolution` and binding rule. The wallet uses the resolver for that mechanism rather than trying an ordered chain until one succeeds. See the executable [custom composition example](https://github.com/trustknots/vcknots/tree/main/wallet/examples/custom_composition).

## Receive and save credentials

Use `vci.ReceiveOffer(ctx, offerURI)` to obtain a `Flow`. For a pre-authorized offer, call `Flow.RequestToken(ctx, txCode)`, then `Flow.RequestCredentials(ctx)`. Authorization-code and deferred flows have their own steps; follow the returned state and retry time. Accepted batches automatically enter the Repository. Receipt does not add a confirmation or decline screen. User cancellation of a key operation remains retryable.

Keep one writer per issuance or protocol flow. Persist the issuance `Record` and the flow `Checkpoint()` after every call, including errors. Preserve partial results and known grant versions. A failed token request can have an unknown remote outcome; do not resend a possibly spent authorization code or refresh token. Restore is pure reconstruction, not evidence of fresh authorization. A restored presentation Exchange must authenticate again.

For raw credentials, `w.Credentials().Import(ctx, raw, format, boundKeys...)` performs verified admission. `Receive` accepts an explicit `credential.Expectation`. `Get`, `List`, `Delete`, and status operations use `w.Credentials()`. The Repository owns atomic storage and shared grants. The host owns checkpoint persistence and key custody. Memory storage is suitable for a process, not restart recovery.

## Configure DPoP at the issuance client

Set `protocol/oid4vci.Options.DPoP`, independently of `wallet.Options`.

| Value | Behavior |
| --- | --- |
| `oid4vci.DPoPPolicyIfSupported` | Zero/default. Uses DPoP when discovery or a trusted algorithm pin permits it and keys support it. Missing keys do not make this mode required. |
| `oid4vci.DPoPPolicyRequired` | Refuses issuance without DPoP. HAIP selects this value. |
| `oid4vci.DPoPPolicyDisabled` | Sends no DPoP proof, even when advertised. Refuses a saved DPoP-bound continuation before key, network, or Repository write effects. |

DPoP keys, credential holder keys, and registered OAuth client-authentication keys have independent purposes. Do not substitute one for another. `Issuances().BeginRefresh(ctx, dataset)` only reads and captures the complete original grant membership and issuance identity. Cleanup remains part of existing write operations, not BeginRefresh.

## Authenticate before presentation

`vp.ReceiveRequest(ctx, invocation)` authenticates the verifier request. DC API uses `ReceiveDCAPIRequest` with the platform-asserted Origin. Obtain the `Session`, inspect matches, select credentials and disclosures, inspect `View`, and approve its exact version. Use `Exchange.Send(ctx)` to send the approved result. Only authenticated requests can receive a protocol refusal. Persist returned state even when sending fails; an error does not prove that no response reached the verifier.

The domain Session owns selection and consent. Protocol adapters own endpoints and delivery. Formats own proof verification and disclosure. An application must not treat unverified request data as a destination or a trust root.

## Run the examples

The [example guide](https://github.com/trustknots/vcknots/blob/main/wallet/examples/README.md) describes local server examples, persistent software-key conformance CLI configuration, and volatile Node/Python hosts. The CLI uses explicit independent TLS, issuer, and verifier bundles. Local tests do not establish an OIDF certification result.

For removed APIs, storage conversion, and recovery limits, use the [migration guide](https://github.com/trustknots/vcknots/blob/main/wallet/docs/migration.md). Foreign hosts use the [ABI guide](https://github.com/trustknots/vcknots/blob/main/wallet/docs/abi.md). Data Integrity refuses documents containing `@direction` with `ErrBaseDirectionUnsupported`.
