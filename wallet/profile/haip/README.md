# HAIP 1.0 preset

`Preset(Config)` returns options for the Wallet and the OID4VCI and OID4VP
clients without opening files or doing I/O.

1. **Supply the Repository and key store.**
   - Both are required on every platform, including WASI. The Repository stores credentials and refresh grants atomically. Keep private keys as long as their bound credentials.
2. **Configure trust and optional ports.**
   - Supply independent issuer and verifier roots before verification. Nil roots start with an empty source. The default issuer rule uses x5c without offer-to-certificate binding.
   - Set `EnableMdoc` to accept ISO mdoc alongside SD-JWT VC. Include the mdoc issuer roots in the configured issuer trust source.
   - Set `CheckIssuerCRLs` to require current certificate revocation lists when resolving issuer keys. The resolver uses the configured HTTP client.
   - To add another issuer resolver, register it as a named `host:` mechanism and select it in the issuer policy. The preset selects no federation rule.
   - Add Wallet or Key Attesters for flows that require them. Type Metadata is optional; fetched metadata must validate.
3. **Construct the Wallet and protocol clients.**
   - Call `wallet.New`, then pass the Wallet and the respective options to `oid4vci.New` and `oid4vp.New`.
   - The default HTTP client bounds requests, prevents redirects, and dials public destinations without an environment proxy. Set `Config.HTTPClient` once to use a custom client for issuance, presentation, metadata, status lists and issuer CRLs. Custom clients own their destination policy.

## Preset defaults

- **Issuance** — DPoP, PAR, S256 PKCE, client authentication, scope-based authorization, and authorization-response issuer validation. Accepts `haip-vci://` and uses the Final wire format.
- **Presentation** — Accepts `haip-vp://` and restricts responses to `direct_post.jwt` and `dc_api.jwt`. Confirmed credentials stay bound even if the request waives binding.
- **Status** — Enables Token Status List checks. By default the policy allows status that could not be checked.

The caller can change the returned policies and protocol options.
