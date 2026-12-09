# Bitstring Status List resolver

The resolver implements [W3C Bitstring Status List v1.0](https://www.w3.org/TR/vc-bitstring-status-list/) §§2–3. Supply a bounded HTTP client and its network policy.

- **Fetch and decode**
  - Fetch one HTTPS list per URI batch on a cache miss. Redirects are refused.
  - Map `application/vc`, including media type parameters, to `ldp_vc`. Other media types, including `application/vc+jwt` and `application/sd-jwt`, return `MeaningListRefused` with the type in the message.
  - Decode the GZIP-compressed multibase base64url value with the `u` prefix. Index zero is the left-most bit. Expansion stops at 1 MiB. Require at least 131,072 entries after dividing by `statusSize`.
- **Interpret entries**
  - The original entry's `StatusReference.Messages` is authoritative (§2.1). List-side `statusMessages` are ignored.
  - The `message` purpose returns `MeaningMessage` even for zero. One-bit entries without a mapping use developer-facing `unset` and `set` messages.
  - Other purposes treat zero as valid. Nonzero revocation and refresh are final, suspension is reversible, and custom purposes are application-specific. Values may span bytes.
- **Verify and recheck**
  - Verify each query against its own `StatusListTrust`, including cache hits. Cache only authenticated, usable raw lists.
  - A positive `ttl` is measured in milliseconds, clamped to 1 ms–24 h, and capped by `validUntil`. Without TTL, `RecheckAfter` stays zero and an explicit recheck fetches the list again.
  - An unavailable fetch leaves the query unchecked. A fetched but unusable list returns `MeaningListRefused`. Configuration and unexpected verifier errors fail the call and preserve their causes.
