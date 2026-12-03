# Migrate to the composed wallet API

[日本語](migration.ja.md)

The former wallet API and its plugin dispatchers have been removed. Port callers to `wallet.New(wallet.Options)` and the `Credentials`, `Issuances`, and `Presentations` accessors. Use Go 1.27.3 or later with `GOEXPERIMENT=jsonv2`; the repository pins Go 1.27.4 for development and checks.

## Update callers of the earlier integration branch

Update these calls and deploy the host and Wallet guest together. The argument and result shapes, persisted records, and checkpoints use the same formats.

| Previous Go API | Current Go API | Previous ABI action | Current ABI action |
| --- | --- | --- | --- |
| `Presentations.Begin` | `Presentations.StartSession` | `presentations.begin` | `presentations.start_session` |
| `Presentations.BeginSession` | `Presentations.RestoreSession` | `presentations.begin_session` | `presentations.restore_session` |
| `Presentations.Present` | `Presentations.BuildPresentations` | `presentations.present` | `presentations.build_presentations` |
| `Issuances.Receive` | `Issuances.ReceiveIssuedBatch` | `issuances.receive` | `issuances.receive_issued_batch` |
| `Credentials.Registry` | `Credentials.RegistryEntries` | `credentials.registry` | `credentials.registry_entries` |

Use `wallet.Options.CredentialPolicy` and `wallet.Options.PresentationPolicy` in place of `Policy` and `Verifiers`. The presentation policy type is now `presentation.Policy`. Use `haip.Preset` to obtain options for the HAIP profile.

## Replace the composition

1. Supply a `wallet.Repository` and the required `key.Store`, format, issuer-key, status, and trust adapters. Use `profile/haip.Preset` for the HAIP preset or compose explicit policies. Required nil ports fail construction.
2. Construct `protocol/oid4vci.Client` and `protocol/oid4vp.Client` with their own options and HTTP client. Define destination restrictions, TLS roots, issuer roots, and verifier roots independently.
3. Replace direct storage insertion with verified `Credentials.Import` or `Credentials.Receive`. Replace resolver chains with one mechanism selected by each `credential.IssuerRule`.
4. Persist every returned issuance Record and protocol checkpoint, including partial progress on errors. Keep one writer per flow. Retain storage and key identity across restarts.

See the [current composition and usage](../../docs/en/wallet.md) and the executable [custom composition](../examples/custom_composition/custom_composition.go). Keys belong to the host's `key.Store`. DID resolution belongs to configured `trust/resolve/did` adapters. Identity-profile creation and CRUD are no longer wallet services.

The new interfaces separate a `credential.Credential`, an `issuance.Issuance`, and a `presentation.Session`. The root coordinates admission and storage. Protocol clients own offers, authorization, and delivery. Plugin dispatch and default filesystem allocation have no compatibility layer. Historical protocol drafts are refused rather than silently interpreted as current wire messages. Data Integrity deliberately refuses `@direction` with `ErrBaseDirectionUnsupported`.

Use the adapter ID for verified import, not an old serialization enum or an HTTP MIME type. `format/jwtvc` uses `jwt_vc_json`, `format/sdjwtvc` uses `dc+sd-jwt`, and `format/ldpvc` uses `ldp_vc`. Prefer the configured adapter's `ID()` when calling Import.


The trust adapters for Go applications live under `trust/resolve` and
`trust/roots`. Use `trust/resolve/{did,federation,jwtvcissuer,x509}` in place
of the preview paths under `issuerkey`, and `trust/roots/static` in place of
`rot/static`. The Go port is `wallet.PublicKeyResolver` because it resolves
both issuer and holder public keys. The ABI method names and JSON fields for
key resolution are unchanged.

## DPoP and continuation state

The issuance client's `oid4vci.Options.DPoP` is separate from `wallet.Options`. `DPoPPolicyIfSupported` is zero/default and opportunistic. `DPoPPolicyRequired` requires sender constraint and is selected by HAIP. `DPoPPolicyDisabled` never sends DPoP, even when advertised, and refuses saved bound continuation before key, network, or Repository write effects. A trusted `DPoPAlgorithm` pin is distinct from policy. Holder, DPoP, and OAuth client-authentication keys remain independent.

`Issuances.BeginRefresh(ctx, dataset)` reads and captures the grant's complete original membership and issuance identity. It does not clean up storage. Existing write operations retain cleanup intent. Accepted batches save automatically; there is no new receipt confirmation/decline UI. User key cancellation remains retryable. Do not retry a possibly consumed code or refresh token merely because an HTTP or persistence call failed. A checkpoint is reconstruction data, not fresh authorization. VCI writes checkpoint5 and reads current5 plus valid historical versions1–4; absent historical expiry/authorization facts remain limitations. Finite checkpoint expiry and metadata compaction are design-only, with no runtime expiry option or automatic reclamation.

| Former setting | Current selection |
| --- | --- |
| `RequireDPoP` | `oid4vci.Options.DPoP = oid4vci.DPoPPolicyRequired` when required; explicitly choose IfSupported or Disabled for other policies. |

## Keep original CredentialStorage exports separate

Original CredentialStorage databases are unsupported by the current Repository converters. Preserve the original database, raw export, format information, and key custody separately. Where supported raw bytes and actual matching holder keys remain available, submit each entry through `Credentials.Import(ctx, raw, format, boundKeys...)` into a new Repository. Record each admission result. Current signature, trust, validity, status, and binding checks can reject formerly stored credentials, including expired or revoked entries. Standalone imports may share a holder key when their admitted public key is identical. Deleting one imported credential keeps the key usable for the other records. Removing the last reference schedules deletion of the key.

Archived storage read APIs can open a database writable and create buckets. Do not treat them as read-only exporters. If an archived tool is needed, stop the application, retain a consistent protected original, and operate only on a separate working copy with private outputs and per-row errors recorded. Use the migration command below to read the original store without the archived API.

Fresh admission derives ID and Dataset from the raw digest. It does not preserve former entry IDs, receipt times, grants, or history. Do not fabricate Records to bypass admission. Missing or deleted private keys cannot be reconstructed by importing the public credential.

### Reimport a protected original store

From `wallet/`, run the command against a protected copy of the stopped
application's database. Use a new destination and a private JSON Lines report.

```sh
umask 077
go run ./examples/legacy_reimport \
  -source original.db -target migrated.db -issuer-roots issuer-ca.pem \
  -holder-keys holder-key-files.json > migration.jsonl
```

The command applies the supplied X.509 trust anchors to both supported formats,
JWT VC and SD-JWT VC. The optional holder-key file maps old credential IDs to
private JWK file paths. The command reads the key files without rewriting them.
Reopen the new Wallet with the same keys available under their public JWK
thumbprint IDs. For other trust profiles or host-managed keys, configure the
destination Wallet as usual and invoke `legacy.Reimport` with the host's key lookup.

Rows are independently verified and committed. The command exits unsuccessfully
if any row is refused, leaving successful rows in the destination and a report
with each old ID, new ID or refusal, and the original receipt time. Inspect the
report before using the new database. The command refuses an existing target.

## Distinguish Repository conversion from repair

| Boundary | Current | Historical route |
| --- | --- | --- |
| Credential Record | schema3 with nullable `HolderPublic` | Historical Record2 has a separate decoder. |
| Payload | `record-payload-json-2` | Historical codec1 represents Record2. |
| bbolt | schema6 | Limited offline `3/4 → 5 → 6`, into distinct targets. Normal Open does not migrate. |
| Repository JSON | version2 | No version1 fallback. C layout1 is a separate negotiation. |

Follow the adapter's [conversion and maintenance guide](../storage/bolt/README.md) and [historical recovery guide](../storage/recovery/README.md). The first converter retains Record2/codec1 into schema5. `storage/recovery` and its supervised `cmd/recover` inspect/write then convert a trusted protected schema5 snapshot into a distinct schema6 target. This is not an arbitrary database upgrade or installation command.

Every historical row is accounted for before target creation. Missing historical holder identity for a mutable DID blocks the whole target; today's DID key is not a historical substitute. Offline did:key/jwk reconstruction has a narrower supported route. Preserve grants, membership, terminal decisions, pending cleanup, high-water marks, and sequences. Historical repair receipts remain protected in the original image and are not activated as target repair authority. A new target has a fresh namespace.

For current payload corruption, stop admissions and drivers, drain calls, close handles, and exclude reopening and old direct writers. Retain this exclusion through protected capture, exact-current-copy repair, global Verify, and controlled restart. Repair requires correct complete authoritative metadata and a surviving exact current payload copy. It changes the damaged copy and its receipt, preserving other facts present at repair time. It cannot repair semantic Parse/Restore errors. A receipt for one repaired record is not proof of whole-store health. Each further repair target needs a fresh retained capture.

A lost response has an unknown outcome. Retry through the matching incident and receipt protocol; inspect a possibly published target before retrying recovery. Publication or output-delivery errors can leave a complete target. Preserve published/absent/unknown distinctions and never overwrite a target on the assumption that an error means absence. Hashes prove integrity and identity, not authenticity of an untrusted database.

After key deletion, acknowledged HolderKeys are removed from the saved End. Required GrantKeys remain saved; acknowledgement clears global pending work, and Lookup projects remaining grant cleanup. Terminal fences, versions, and retired grant identity remain. Repair preserves the facts still present, not the history of already acknowledged holder-key cleanup. An ABI or Repository error does not roll back external key deletion.

Retain original images, manifests, receipts, and unknown-publication evidence until explicit operator disposition. There is no automatic incident disposal, installation, rollback, or key restoration. Restart requires global verification and host key/checkpoint continuity checks. Valid-looking historical row loss, rollback to a complete old snapshot, deleted external keys, arbitrary device corruption, native foreign-OS behavior, and real power-loss durability are not guaranteed. Known uncertainty requires continued shutdown.

## Complete removed API reference

The following tables list declarations from all 33 legacy packages, including aliases, constants, variables, methods, exported fields, interface members, and internal test helpers. Package paths identify the former import path. A row describes a porting destination or intentional removal; it never promises signature or data compatibility. Members follow their containing type's disposition unless the row names a more specific operation. Exported methods on private receiver types are also included from the preserved source. The English and Japanese guides contain the same symbol inventory.

### `github.com/trustknots/vcknots/wallet`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `ClientAuthConfig` | Port to oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig; rebuild under its current contract. |
| `ClientAuthConfig.AssertionAudience` | Rebuild via oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig; former member has no fieldwise compatibility. |
| `ClientAuthConfig.ClientID` | Rebuild via oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig; former member has no fieldwise compatibility. |
| `ClientAuthConfig.Key` | Rebuild via oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig; former member has no fieldwise compatibility. |
| `ClientAuthConfig.Method` | Rebuild via oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig; former member has no fieldwise compatibility. |
| `ClientAuthConfig.SigningAlg` | Rebuild via oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig; former member has no fieldwise compatibility. |
| `Config` | Port to wallet.Options; rebuild under its current contract. |
| `Config.ClientAuth` | Rebuild via wallet.Options; former member has no fieldwise compatibility. |
| `Config.CredStore` | Rebuild via wallet.Options; former member has no fieldwise compatibility. |
| `Config.DPoP` | Rebuild via wallet.Options; former member has no fieldwise compatibility. |
| `Config.IDProfiler` | Rebuild via wallet.Options; former member has no fieldwise compatibility. |
| `Config.Presenter` | Rebuild via wallet.Options; former member has no fieldwise compatibility. |
| `Config.Receiver` | Rebuild via wallet.Options; former member has no fieldwise compatibility. |
| `Config.Serializer` | Rebuild via wallet.Options; former member has no fieldwise compatibility. |
| `Config.Verifier` | Rebuild via wallet.Options; former member has no fieldwise compatibility. |
| `CredentialOffer` | Port to oid4vci.Client.ReceiveOffer / Flow.Offer; rebuild under its current contract. |
| `CredentialOffer.CredentialConfigurationIDs` | Rebuild via oid4vci.Client.ReceiveOffer / Flow.Offer; former member has no fieldwise compatibility. |
| `CredentialOffer.CredentialIssuer` | Rebuild via oid4vci.Client.ReceiveOffer / Flow.Offer; former member has no fieldwise compatibility. |
| `CredentialOffer.Grants` | Rebuild via oid4vci.Client.ReceiveOffer / Flow.Offer; former member has no fieldwise compatibility. |
| `CredentialOfferGrant` | Port to oid4vci.Client.ReceiveOffer / Flow.Offer; rebuild under its current contract. |
| `CredentialOfferGrant.PreAuthorizedCode` | Rebuild via oid4vci.Client.ReceiveOffer / Flow.Offer; former member has no fieldwise compatibility. |
| `CredentialOfferGrant.TxCode` | Rebuild via oid4vci.Client.ReceiveOffer / Flow.Offer; former member has no fieldwise compatibility. |
| `DIDCreateOptions` | Port to host-owned identity creation; rebuild under its current contract. |
| `DIDCreateOptions.PublicKey` | Rebuild via host-owned identity creation; former member has no fieldwise compatibility. |
| `DIDCreateOptions.TypeID` | Rebuild via host-owned identity creation; former member has no fieldwise compatibility. |
| `DPoPConfig` | Port to oid4vci.Options.DPoP and key.Store; rebuild under its current contract. |
| `DPoPConfig.Enabled` | Rebuild via oid4vci.Options.DPoP and key.Store; former member has no fieldwise compatibility. |
| `DPoPConfig.Key` | Rebuild via oid4vci.Options.DPoP and key.Store; former member has no fieldwise compatibility. |
| `GetCredentialEntriesRequest` | Port to Credentials.List and host-owned pagination/filtering; rebuild under its current contract. |
| `GetCredentialEntriesRequest.Filter` | Rebuild via Credentials.List and host-owned pagination/filtering; former member has no fieldwise compatibility. |
| `GetCredentialEntriesRequest.Limit` | Rebuild via Credentials.List and host-owned pagination/filtering; former member has no fieldwise compatibility. |
| `GetCredentialEntriesRequest.Offset` | Rebuild via Credentials.List and host-owned pagination/filtering; former member has no fieldwise compatibility. |
| `IKeyEntry` | Port to key.Store and key.Ref; rebuild under its current contract. |
| `IKeyEntry.ID` | Rebuild via key.Store and key.Ref; former member has no fieldwise compatibility. |
| `IKeyEntry.PublicKey` | Rebuild via key.Store and key.Ref; former member has no fieldwise compatibility. |
| `IKeyEntry.Sign` | Rebuild via key.Store and key.Ref; former member has no fieldwise compatibility. |
| `NewWallet` | wallet.New(wallet.Options) |
| `NewWalletWithConfig` | wallet.New(wallet.Options) |
| `PresentCredentialOptions` | Port to Session selection/approval and Exchange.Send; rebuild under its current contract. |
| `PresentCredentialOptions.OnRedirect` | Rebuild via Session selection/approval and Exchange.Send; former member has no fieldwise compatibility. |
| `PresentCredentialOptions.SerializeOptions` | Rebuild via Session selection/approval and Exchange.Send; former member has no fieldwise compatibility. |
| `ReceiveCredentialRequest` | Port to oid4vci.Client.ReceiveOffer and Flow; rebuild under its current contract. |
| `ReceiveCredentialRequest.CachedIssuerMetadata` | Rebuild via oid4vci.Client.ReceiveOffer and Flow; former member has no fieldwise compatibility. |
| `ReceiveCredentialRequest.CredentialOffer` | Rebuild via oid4vci.Client.ReceiveOffer and Flow; former member has no fieldwise compatibility. |
| `ReceiveCredentialRequest.Key` | Rebuild via oid4vci.Client.ReceiveOffer and Flow; former member has no fieldwise compatibility. |
| `ReceiveCredentialRequest.RequestedFormat` | Rebuild via oid4vci.Client.ReceiveOffer and Flow; former member has no fieldwise compatibility. |
| `ReceiveCredentialRequest.TxCode` | Rebuild via oid4vci.Client.ReceiveOffer and Flow; former member has no fieldwise compatibility. |
| `ReceiveCredentialRequest.Type` | Rebuild via oid4vci.Client.ReceiveOffer and Flow; former member has no fieldwise compatibility. |
| `RedirectHandler` | Port to oid4vp.Delivery from Exchange.Send; rebuild under its current contract. |
| `SavedCredential` | Port to credential.Credential / Record; rebuild under its current contract. |
| `SavedCredential.Credential` | Rebuild via credential.Credential / Record; former member has no fieldwise compatibility. |
| `SavedCredential.Entry` | Rebuild via credential.Credential / Record; former member has no fieldwise compatibility. |
| `TxCode` | Port to Flow.RequestToken(ctx, txCode); rebuild under its current contract. |
| `TxCode.Description` | Rebuild via Flow.RequestToken(ctx, txCode); former member has no fieldwise compatibility. |
| `TxCode.InputMode` | Rebuild via Flow.RequestToken(ctx, txCode); former member has no fieldwise compatibility. |
| `TxCode.Length` | Rebuild via Flow.RequestToken(ctx, txCode); former member has no fieldwise compatibility. |
| `Wallet` | wallet.Wallet with Credentials/Issuances/Presentations |
| `Wallet.FetchCredentialIssuerMetadata` | Removed standalone root helper. oid4vci.Client.ReceiveOffer owns validated discovery. |
| `Wallet.GenerateDID` | Removed. Host owns identity creation; trust/resolve/did resolves configured methods. |
| `Wallet.GetCredentialEntries` | Credentials.List; host applies pagination/filtering. |
| `Wallet.GetCredentialEntry` | Credentials.Get |
| `Wallet.PresentCredential` | oid4vp.Client.ReceiveRequest; Session selection/approval; Exchange.Send. |
| `Wallet.PresentCredentialWithOptions` | oid4vp.Client.ReceiveRequest; Session selection/approval; Exchange.Send. |
| `Wallet.ReceiveCredential` | oid4vci.Client.ReceiveOffer and Flow operations; verified automatic admission. |
| `Wallet.SetReceiver` | Removed mutation. Compose oid4vci.New with explicit options. |
| `Wallet.VerifyCredential` | Removed boolean shortcut. Credentials.Import/Receive validate policy and proof; do not insert on a boolean. |
| `inMemoryECKeyEntry.ID` | Rebuild via key.Store; former member has no fieldwise compatibility. |
| `inMemoryECKeyEntry.PublicKey` | Rebuild via key.Store; former member has no fieldwise compatibility. |
| `inMemoryECKeyEntry.Sign` | Rebuild via key.Store; former member has no fieldwise compatibility. |
| `keyEntryWithoutPublicKeyID.PublicKey` | Rebuild via key.Store; former member has no fieldwise compatibility. |

### `github.com/trustknots/vcknots/wallet/clientconfig`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `AllowInsecureFilePermissions` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Client` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Client.ClientAssertionAudience` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Client.ClientID` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Client.JWKS` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Client.JWKSURI` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Client.TokenEndpointAuthMethod` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Client.TokenEndpointAuthSigningAlg` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Document` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Document.Client` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Document.Clients` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Document.Entries` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrAmbiguousClient` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrAmbiguousSigningKey` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrClientNotFound` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrDuplicateClientID` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrInsecureFilePermissions` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrInvalidDocument` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrJWKSConflict` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrJWKSURIUnsupported` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrKeyMismatch` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrNoClientEntries` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrPrivateKeyInJWKS` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrSigningAlgMismatch` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrSigningKeyNotFound` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrUnsupportedAuthMethod` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrUnsupportedSigningAlg` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `ErrUnusedSigningKey` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Load` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `LoadDocument` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Option` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `Parse` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `WithAssertionAudience` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `WithClientID` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `WithKeyEntry` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `WithKeyID` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |
| `WithPrivateJWKFile` | Removed registration loader API. Host validates registration, key file permissions, AS/audience and supplies oid4vci.PrivateKeyJWTConfig. The conformance CLI has a sample-local loader. |

### `github.com/trustknots/vcknots/wallet/common`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `ComponentError` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ComponentError.Component` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ComponentError.Err` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ComponentError.Error` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ComponentError.Op` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ComponentError.Unwrap` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ErrCancelled` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ErrInternalError` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ErrInvalidInput` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ErrNotImplemented` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ErrTimeout` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `GetRootCause` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `IsErrorType` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `IsLoopbackHost` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `NewComponentError` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `ParseURIField` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `URIField` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `URIField.MarshalJSON` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `URIField.String` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `URIField.UnmarshalJSON` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |
| `WrapError` | Removed general helper/error API. Host owns URI utilities; use errors.Is/As with current wallet/domain/key sentinels and retained causes. |

### `github.com/trustknots/vcknots/wallet/common/jose`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `ConvertDERToRaw` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |
| `EqualPublicKey` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |
| `GetKeySizeForAlgorithm` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |
| `JWKSigner` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |
| `JWKSigner.Algs` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |
| `JWKSigner.Public` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |
| `JWKSigner.SignPayload` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |
| `NewHashFromAlgorithm` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |
| `NewJWKSigner` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |
| `ParseAlgorithm` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |
| `ReconstructJWT` | Removed JOSE convenience API. key.Store supplies signing and signature format; formats own proof verification. Host-only JOSE utilities remain host-owned. |

### `github.com/trustknots/vcknots/wallet/common/x509`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `CheckIfCertsRevoked` | Removed standalone revocation helper. Configure trust/resolve/x509 and protocol/oid4vp/clientid authenticators with independent RootsOfTrust; no universal revocation replacement. |

### `github.com/trustknots/vcknots/wallet/credential`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `Credential` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `Credential.Claims` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `Credential.Description` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `Credential.ID` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `Credential.Issuer` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `Credential.Name` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `Credential.Proof` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `Credential.SDJwt` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `Credential.Subject` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `Credential.Types` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `Credential.ValidPeriod` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialClaim` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialPresentation` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialPresentation.Credentials` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialPresentation.Holder` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialPresentation.ID` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialPresentation.Nonce` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialPresentation.Proof` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialPresentation.Types` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialProof` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialProof.Algorithm` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialProof.Payload` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialProof.Signature` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialValidPeriod` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialValidPeriod.From` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `CredentialValidPeriod.To` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `JwtVc` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `MockFormat` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtCredentialMetadata` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtCredentialMetadata.Disclosures` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtCredentialMetadata.SD` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtCredentialMetadata.SDAlg` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtDisclosure` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtDisclosure.Digest` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtDisclosure.EncodedValue` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtDisclosure.IsArrayElement` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtDisclosure.Name` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtDisclosure.Value` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SDJwtVC` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SupportedSerializationFlavor` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |
| `SupportedSerializationFlavor.OID4VPFormatIdentifier` | Removed mutable model/format enum. Rebuild through credential.ParsedCredential, Credential, Record and a wallet.Format adapter; raw verified admission is required. |

### `github.com/trustknots/vcknots/wallet/credstore`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `CredStore` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreDispatcher` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreDispatcher.GetCredentialEntries` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreDispatcher.GetCredentialEntry` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreDispatcher.SaveCredentialEntry` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredentialEntry` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `NewCredStoreDispatcher` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `SupportedCredStoreTypes` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `WithDefaultConfig` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `WithPlugin` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |

### `github.com/trustknots/vcknots/wallet/credstore/plugins/local`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `Local` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `LocalCredentialStorage` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `LocalCredentialStorage.GetCredentialEntries` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `LocalCredentialStorage.GetCredentialEntry` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `LocalCredentialStorage.SaveCredentialEntry` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `NewLocalCredentialStorage` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |

### `github.com/trustknots/vcknots/wallet/credstore/types`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `CredStore` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStore.GetCredentialEntries` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStore.GetCredentialEntry` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStore.SaveCredentialEntry` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreError` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreError.Err` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreError.Error` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreError.ID` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreError.Location` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreError.Op` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredStoreError.Unwrap` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredentialEntry` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredentialEntry.Id` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredentialEntry.MimeType` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredentialEntry.Raw` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredentialEntry.ReceivedAt` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredentialEntry.SerializationFlavor` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `CredentialEntry.Serialize` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrCredentialExists` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrCredentialNotFound` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrDeserializationFailed` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrInvalidCredentialEntry` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrInvalidCredentialID` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrInvalidLocation` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrInvalidMimeType` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrNilPlugin` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrPluginNotFound` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrRetrievalFailed` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrSerializationFailed` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrStorageCorrupted` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ErrStorageFailed` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `GetCredentialEntriesResult` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `GetCredentialEntriesResult.Entries` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `GetCredentialEntriesResult.TotalCount` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `NewCredStoreError` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `ParseCredentialEntry` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |
| `SupportedCredStoreTypes` | Removed dispatcher/storage shape. Use wallet.Repository with storage/mem or storage/bolt and Credentials.Import for admission. Original database/entry IDs are not converted by these APIs. |

### `github.com/trustknots/vcknots/wallet/env`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `DEBUG` | Removed process-global switch. Configure oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP for explicit local use and slog.Logger for logging. HAIP refuses HTTP. |
| `EnvKey` | Removed process-global switch. Configure oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP for explicit local use and slog.Logger for logging. HAIP refuses HTTP. |
| `EnvKey.String` | Removed process-global switch. Configure oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP for explicit local use and slog.Logger for logging. HAIP refuses HTTP. |
| `GetEnv` | Removed process-global switch. Configure oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP for explicit local use and slog.Logger for logging. HAIP refuses HTTP. |
| `HTTP_ALLOWED` | Removed process-global switch. Configure oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP for explicit local use and slog.Logger for logging. HAIP refuses HTTP. |
| `IsDebugMode` | Removed process-global switch. Configure oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP for explicit local use and slog.Logger for logging. HAIP refuses HTTP. |
| `IsHTTPAllowed` | Removed process-global switch. Configure oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP for explicit local use and slog.Logger for logging. HAIP refuses HTTP. |
| `SetDebugMode` | Removed process-global switch. Configure oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP for explicit local use and slog.Logger for logging. HAIP refuses HTTP. |
| `SetHTTPAllowed` | Removed process-global switch. Configure oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP for explicit local use and slog.Logger for logging. HAIP refuses HTTP. |

### `github.com/trustknots/vcknots/wallet/idprof`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `IDProfileStore` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.Create` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.DeleteProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.GetProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.GetStoreType` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.GetSupportedTypes` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.ListProfiles` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.RegisterPlugin` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.Resolve` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.SaveProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.Update` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileDispatcher.Validate` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfiler` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewIdentityProfileDispatcher` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `WithDefaultConfig` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `WithStore` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |

### `github.com/trustknots/vcknots/wallet/idprof/plugins/did`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `DIDKeyPlugin` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDKeyPlugin.Create` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDKeyPlugin.Resolve` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDKeyPlugin.Update` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDKeyPlugin.Validate` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDKeyProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDKeyProfile.DIDProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDKeyProfile.ToDIDProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDKeyProfileCreateOptions` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDKeyProfileCreateOptions.DIDProfileCreateOptions` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDKeyProfileCreateOptions.PublicKey` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDMethod` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDMethodKey` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDMethodPlugin` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDMethodPlugin.Create` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDMethodPlugin.Resolve` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDMethodPlugin.Update` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDMethodPlugin.Validate` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDPlugin` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDPlugin.Create` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDPlugin.GetTypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDPlugin.RegisterMethodPlugin` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDPlugin.Resolve` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDPlugin.Update` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDPlugin.Validate` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDProfile.IdentityProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDProfile.Method` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDProfileCreateOptions` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DIDProfileCreateOptions.Method` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileTypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `MaxLenUvarint63` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `MaxValueUvarint63` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewDIDKeyProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewDIDPlugin` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewDIDProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `P256Pub` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `WithMethod` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `WithPublicKey` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |

### `github.com/trustknots/vcknots/wallet/idprof/plugins/jwks`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `IDProfileTypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSPlugin` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSPlugin.Create` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSPlugin.GetTypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSPlugin.Resolve` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSPlugin.Update` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSPlugin.Validate` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSProfileCreateOptions` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSProfileCreateOptions.Keys` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSProfileCreateOptions.URL` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSProfileUpdateOptions` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSProfileUpdateOptions.Keys` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `JWKSProfileUpdateOptions.URL` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewJWKSPlugin` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewJWKSPluginWithClient` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |

### `github.com/trustknots/vcknots/wallet/idprof/store`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `IDProfileStore` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileStore.Delete` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileStore.Get` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileStore.List` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileStore.Save` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileStore.TypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |

### `github.com/trustknots/vcknots/wallet/idprof/store/bbolt`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `BBoltStore` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `BBoltStore.Close` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `BBoltStore.Delete` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `BBoltStore.Get` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `BBoltStore.List` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `BBoltStore.Save` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `BBoltStore.TypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DefaultBucketName` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `DefaultDBName` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewBBoltStore` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewBBoltStoreWithBucket` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |

### `github.com/trustknots/vcknots/wallet/idprof/store/local`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `IDProfileLocalStore` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileLocalStore.Delete` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileLocalStore.Get` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileLocalStore.List` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileLocalStore.Save` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IDProfileLocalStore.TypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewIDProfileLocalStore` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |

### `github.com/trustknots/vcknots/wallet/idprof/types`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `CreateConfig` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `CreateConfig.Get` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `CreateConfig.Has` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `CreateConfig.Set` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `CreateOption` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrInvalidConfig` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrInvalidKeys` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrInvalidProfileID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrNilPlugin` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrPluginNotFound` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrProfileExists` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrProfileNotFound` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrProfileValidation` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrResolutionFailed` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrUnsupportedTypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `ErrUpdateFailed` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfile` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfile.ID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfile.Keys` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfile.TypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileError` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileError.Err` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileError.Error` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileError.ID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileError.Op` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileError.TypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfileError.Unwrap` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfiler` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfiler.Create` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfiler.GetTypeID` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfiler.Resolve` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfiler.Update` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `IdentityProfiler.Validate` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewCreateConfig` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewIdentityProfileError` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `NewUpdateConfig` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `UpdateConfig` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `UpdateConfig.Get` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `UpdateConfig.Has` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `UpdateConfig.Set` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |
| `UpdateOption` | Removed identity-profile CRUD/plugin/store API. Host owns identity lifecycle and key custody. trust/resolve/did and configured host resolvers resolve issuer keys; they do not replace profile CRUD. |

### `github.com/trustknots/vcknots/wallet/internal/testutil/mockserver`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `BoolPtr` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `CORSHandler` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `DefaultJWKSConfig` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `DefaultOID4VCIIssuerConfig` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `DefaultOID4VPPresenterConfig` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `DefaultOID4VPVerifierConfig` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `ErrorResponse` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `GenerateKeyPair` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JSONResponse` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSConfig` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSConfig.CustomJWKS` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSConfig.ErrorResponses` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSConfig.KeyPairs` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSServer` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSServer.AddKeyPair` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSServer.ClearErrorResponse` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSServer.Close` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSServer.GetKeyPairs` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSServer.Host` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSServer.JWKSEndpoint` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSServer.SetCustomJWKS` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSServer.SetErrorResponse` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWKSServer.URL` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWTBuilder` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWTBuilder.CreateSignedJWT` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `JWTBuilder.CreateSignedJWTWithDuration` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `KeyPair` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `KeyPair.CreateJWK` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `KeyPair.CreateJWKS` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `KeyPair.CreatePublicJWK` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `KeyPair.KeyID` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `KeyPair.PrivateKey` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `KeyPair.PublicKey` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `LoggingHandler` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MockServer` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MockServer.ClearErrorResponse` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MockServer.Close` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MockServer.HandleFunc` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MockServer.HandleFuncWithErrorCheck` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MockServer.Host` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MockServer.SetErrorResponse` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MockServer.SetJSONResponse` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MockServer.SetTextResponse` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MockServer.URL` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MustGenerateKeyPair` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `MustNewJWTBuilder` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `NewJWKSServer` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `NewJWTBuilder` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `NewMockServer` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `NewOID4VCIIssuerServer` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `NewOID4VPPresenterServer` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `NewOID4VPVerifierServer` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.ClientAssertionAudience` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.ClientAuthPublicKey` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.CredentialConfigurations` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.CredentialIssuerOverride` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.CustomCredentials` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.EmptyAuthorizationServers` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.ExpectedClientID` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.IssuerID` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.KeyPair` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.OmitAuthorizationServers` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.PreAuthorizedGrantAnonymous` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.RequireClientAssertion` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.TokenEndpointAuthMethodsSupported` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.TokenEndpointAuthSigningAlgs` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerConfig.TokenResponse` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerServer` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerServer.Close` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerServer.CreateCredentialJWT` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerServer.GetKeyPair` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerServer.Host` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerServer.SetCustomCredential` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerServer.TokenRequests` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VCIIssuerServer.URL` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPPresenterConfig` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPPresenterConfig.AcceptAllPresentations` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPPresenterConfig.CustomResponses` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPPresenterServer` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPPresenterServer.Close` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPPresenterServer.URL` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPVerifierConfig` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPVerifierConfig.CustomMetadata` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPVerifierConfig.KeyPair` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPVerifierConfig.VerifierID` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPVerifierServer` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPVerifierServer.Close` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPVerifierServer.CreateSignedJWT` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPVerifierServer.GetKeyPair` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPVerifierServer.Host` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |
| `OID4VPVerifierServer.URL` | Removed internal test helper, with no supported production replacement. Use local httptest fixtures; public repotest/keytest check host port contracts rather than mock protocol behavior. |

### `github.com/trustknots/vcknots/wallet/keystore`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `CreateKeyPairOptions` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `CreateKeyPairOptions.Algorithm` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrInvalidKeyEntry` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrInvalidKeyID` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrInvalidOptions` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrInvalidPrivateKey` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrInvalidPublicKey` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrInvalidSignature` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrKeyDeletionFailed` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrKeyExists` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrKeyGenerationFailed` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrKeyNotFound` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrNilPlugin` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrPluginNotFound` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrSigningFailed` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrStorageFailed` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `ErrUnsupportedAlgorithm` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyEntry` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyEntry.ID` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyEntry.PublicKey` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyEntry.Sign` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStorageComponent` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStorageComponent.DeleteKeyEntry` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStorageComponent.GenerateKeyPair` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStorageComponent.GetKeyEntries` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStorageComponent.GetKeyEntry` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStoreError` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStoreError.Algorithm` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStoreError.Err` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStoreError.Error` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStoreError.KeyID` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStoreError.Op` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `KeyStoreError.Unwrap` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `NewKeyEntryFromJWK` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `NewKeyEntryFromJWKBytes` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `NewKeyStoreError` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `jwkKeyEntry.ID` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `jwkKeyEntry.PublicKey` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |
| `jwkKeyEntry.Sign` | Removed key-entry wrapper/error API. Implement key.Store; use key.Ref, key.Spec, key.PublicKey and key sentinels. keystore/soft is the software adapter; host owns persistence. |

### `github.com/trustknots/vcknots/wallet/presenter`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `NewPresentationDispatcher` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `Oid4vp` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationDispatcher` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationDispatcher.ParseRequestURI` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationDispatcher.Present` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationDispatcher.SendAuthorizationErrorResponse` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationRequest` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `Presenter` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `SupportedPresentationProtocol` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `WithDefaultConfig` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `WithPlugin` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |

### `github.com/trustknots/vcknots/wallet/presenter/plugins/oid4vp`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `AccessDeniedError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `AuthorizationCodeGrantType` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `AuthorizationRequestError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `AuthorizationRequestError.Code` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `AuthorizationRequestError.Err` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `AuthorizationRequestError.Error` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `AuthorizationRequestError.Unwrap` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `ClaimQuery` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `ClaimQuery.ID` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `ClaimQuery.Path` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequest` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequest.CheckTransactionDataFor` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequest.ClientMetadata` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequest.DcqlQuery` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequest.OAuthAuthzRequest` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequest.ResponseURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequest.TransactionData` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequest.TransactionDataHashAlg` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequest.TransactionDataHashesAlg` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequest.VerifierInfo` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequestBuilder` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequestBuilder.Build` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequestBuilder.WithQueryParams` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequestBuilder.WithRequestObject` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialPresentationRequestBuilder.WithRequestObjectURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialQuery` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialQuery.ClaimSets` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialQuery.Claims` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialQuery.Format` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialQuery.ID` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialQuery.Matches` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialQuery.Meta` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialQuery.Multiple` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialQuery.RequireCryptographicHolderBinding` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialQuery.RequiresCryptographicHolderBinding` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialSetQuery` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialSetQuery.Options` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `CredentialSetQuery.Required` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `DcqlQuery` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `DcqlQuery.CredentialSets` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `DcqlQuery.Credentials` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `DcqlQuery.SelectCredentialQuery` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `GrantTypes` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `InvalidRequestError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `InvalidScopeError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `InvalidTransactionDataError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `NewRequestBuilder` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthorizationResponse` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthorizationResponse.Code` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthorizationResponse.State` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzErrorResponse` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzErrorResponse.Error` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzErrorResponse.ErrorDescription` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzErrorResponse.ErrorURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzErrorResponse.State` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzReqResponseMode` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzReqResponseModeDirectPost` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzReqResponseModeFragment` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzReqResponseModeQuery` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzRequest` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzRequest.ClientID` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzRequest.Nonce` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzRequest.RedirectURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzRequest.ResponseMode` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzRequest.ResponseType` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OAuthAuthzRequest.State` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OID4VPClientID` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OID4VPClientIDPrefix` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OID4VPClientIDPrefixDID` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OID4VPClientIDPrefixOIDFederation` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OID4VPClientIDPrefixOriginal` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OID4VPClientIDPrefixRedirectURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OID4VPClientIDPrefixVerifierAttestation` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OID4VPClientIDPrefixX509Hash` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `OID4VPClientIDPrefixX509SanDNS` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `Oid4vpPresenter` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `Oid4vpPresenter.InsecureSkipX509Verify` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `Oid4vpPresenter.ParsePresentationRequest` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `Oid4vpPresenter.Present` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `Oid4vpPresenter.RegisterTransactionDataType` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `Oid4vpPresenter.SendAuthorizationErrorResponse` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `Oid4vpPresenter.SupportedTransactionDataTypes` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `Oid4vpPresenter.X509TrustChainRoots` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `RefreshTokenGrantType` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `RequestURIMethod` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `RequestURIMethodGET` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `RequestURIMethodPOST` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `ServerError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `TemporarilyUnavailableError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `TransactionDataValidator` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `UnauthorizedClientError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `UnsupportedResponseTypeError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VPFormatsNotSupportedError` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.AuthorizationEncryptedResponseAlg` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.AuthorizationEncryptedResponseEnc` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.ClientName` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.ClientURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.Contacts` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.GrantTypes` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.Jwks` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.JwksURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.LogoURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.PolicyURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.RedirectURIs` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.ResponseTypes` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.Scope` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.SoftwareID` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.SoftwareVersion` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.ToSURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `VerifierMetadata.TokenEndpointAuthMethod` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `requestBuilder.Build` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `requestBuilder.WithQueryParams` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `requestBuilder.WithRequestObject` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |
| `requestBuilder.WithRequestObjectURI` | Removed old wire/builder API. protocol/oid4vp parses/authenticates current requests; presentation.Query/Session owns selection and consent. Unsupported draft fields, modes and grant aliases have no automatic replacement. |

### `github.com/trustknots/vcknots/wallet/presenter/types`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `ErrAuthenticationFailed` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `ErrInvalidEndpoint` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `ErrInvalidPresentation` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `ErrInvalidResponse` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `ErrNetworkFailed` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `ErrNilPlugin` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `ErrPluginNotFound` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `ErrPresentationFailed` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `ErrTimeoutExpired` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `ErrUnsupportedProtocol` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `NewPresenterError` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `Oid4vp` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationRequest` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationRequest.AuthorizationEncryptedRespAlg` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationRequest.AuthorizationEncryptedRespEnc` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationRequest.ClientMetadata` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationRequest.CredentialQueryID` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresentationRequest.State` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `Presenter` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `Presenter.Present` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresenterError` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresenterError.Endpoint` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresenterError.Err` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresenterError.Error` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresenterError.Op` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresenterError.Protocol` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `PresenterError.Unwrap` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |
| `SupportedPresentationProtocol` | Removed dispatcher/protocol abstraction. Compose protocol/oid4vp.Client with explicit authenticators, then Session and Exchange.Send; use current presentation/oid4vp errors. |

### `github.com/trustknots/vcknots/wallet/receiver`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `AuthorizationCode` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ClientCredentials` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ClientSecretBasic` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ClientSecretJwt` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ClientSecretPost` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Code` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfiguration` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplay` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplayBackgroundImage` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinition` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinitionCredentialSubject` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinitionDisplay` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAccessToken` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadataDisplay` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DisplayLogo` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Fragment` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `JwtBearer` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `NewReceivingDispatcher` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `None` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `OAuthGrantType` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `OAuthResponseMode` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `OAuthResponseType` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Oid4vci` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Password` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `PkceCodeChallengeMethod` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Plain` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `PrivateKeyJwt` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ProofType` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Query` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceivingDispatcher` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceivingDispatcher.FetchAccessToken` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceivingDispatcher.FetchAuthorizationServerMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceivingDispatcher.FetchIssuerMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceivingDispatcher.FetchNonce` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceivingDispatcher.ReceiveCredential` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `RefreshToken` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `S256` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Saml2Bearer` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `SelfSignedTlsClientAuth` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `SupportedReceivingTypes` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `TlsClientAuth` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Token` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `TokenEndpointAuthMethod` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `WithDefaultConfig` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `WithPlugin` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |

### `github.com/trustknots/vcknots/wallet/receiver/plugins/mock`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `MockReceiver` | Removed mock receiver. Use local protocol fixtures; no production mock adapter. |
| `MockReceiver.BasePath` | Removed mock receiver. Use local protocol fixtures; no production mock adapter. |
| `MockReceiver.FetchAccessToken` | Removed mock receiver. Use local protocol fixtures; no production mock adapter. |
| `MockReceiver.FetchAuthorizationServerMetadata` | Removed mock receiver. Use local protocol fixtures; no production mock adapter. |
| `MockReceiver.FetchIssuerMetadata` | Removed mock receiver. Use local protocol fixtures; no production mock adapter. |
| `MockReceiver.FetchNonce` | Removed mock receiver. Use local protocol fixtures; no production mock adapter. |
| `MockReceiver.ReceiveCredential` | Removed mock receiver. Use local protocol fixtures; no production mock adapter. |
| `NewMockReceiver` | Removed mock receiver. Use local protocol fixtures; no production mock adapter. |

### `github.com/trustknots/vcknots/wallet/receiver/plugins/oid4vci`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `OID4VCICredentialFormatToSerializationFlavor` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Oid4vciReceiver` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Oid4vciReceiver.FetchAccessToken` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Oid4vciReceiver.FetchAuthorizationServerMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Oid4vciReceiver.FetchIssuerMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Oid4vciReceiver.FetchNonce` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Oid4vciReceiver.ReceiveCredential` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |

### `github.com/trustknots/vcknots/wallet/receiver/types`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `AuthorizationCode` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationDetailTypeOpenIDCredential` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.AuthorizationEndpoint` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.CodeChallengeMethodsSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.GrantTypesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.IntrospectionEndpoint` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.IntrospectionEndpointAuthMethodsSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.IntrospectionEndpointAuthSigningAlgValuesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.Issuer` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.JwksUri` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.OpPolicyUri` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.OpTosUri` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.PreAuthorizedGrantAnonymousAccessSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.RegistrationEndpoint` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.ResponseModesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.ResponseTypesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.RevocationEndpoint` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.RevocationEndpointAuthMethodsSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.RevocationEndpointAuthSigningAlgValuesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.ScopesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.ServiceDocumentation` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.TokenEndpoint` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.TokenEndpointAuthMethodsSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.TokenEndpointAuthSigningAlgValuesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `AuthorizationServerMetadata.UiLocalesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ClientAssertionTypeJWTBearer` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ClientCredentials` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ClientSecretBasic` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ClientSecretJwt` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ClientSecretPost` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Code` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfiguration` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfiguration.CredentialDefinition` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfiguration.CredentialSigningAlgValuesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfiguration.CryptographicBindingMethodsSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfiguration.Display` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfiguration.Format` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfiguration.ProofTypesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplay` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplay.BackgroundColor` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplay.BackgroundImage` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplay.Description` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplay.Locale` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplay.Logo` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplay.Name` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplay.TextColor` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplayBackgroundImage` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialConfigurationDisplayBackgroundImage.Uri` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinition` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinition.CredentialSubject` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinition.Type` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinitionCredentialSubject` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinitionCredentialSubject.Display` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinitionCredentialSubject.Mandatory` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinitionCredentialSubject.ValueType` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinitionCredentialSubject.Values` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinitionDisplay` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinitionDisplay.Locale` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialDefinitionDisplay.Name` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAccessToken` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAccessToken.AuthorizationDetails` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAccessToken.CNonce` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAccessToken.CNonceExpiresIn` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAccessToken.ExpiresIn` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAccessToken.RefreshToken` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAccessToken.Token` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAccessToken.TokenType` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAuthorizationDetail` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAuthorizationDetail.CredentialIdentifiers` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuanceAuthorizationDetail.Type` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadata.AuthorizationServers` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadata.CredentialConfigurationSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadata.CredentialEndpoint` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadata.CredentialIssuer` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadata.Display` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadata.NonceEndpoint` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadataDisplay` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadataDisplay.Locale` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadataDisplay.Logo` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadataDisplay.MdbBio` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialIssuerMetadataDisplay.Name` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialRequestOptions` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `CredentialRequestOptions.DPoPProofJWT` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DPoPNonceError` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DPoPNonceError.Err` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DPoPNonceError.Error` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DPoPNonceError.Is` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DPoPNonceError.Nonce` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DPoPNonceError.Unwrap` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DPoPNonceFromError` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DisplayLogo` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DisplayLogo.AltText` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `DisplayLogo.Uri` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrAuthorizationFailed` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrCredentialRequestFailed` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrInvalidCredentialResponse` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrInvalidMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrInvalidProofType` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrInvalidTokenResponse` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrNetworkFailed` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrNilPlugin` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrPluginNotFound` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrProofGenerationFailed` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrTimeoutExpired` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrTokenRequestFailed` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrUnsupportedProtocol` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ErrUseDPoPNonce` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Fragment` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `JwtBearer` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Mock` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `NewDPoPNonceError` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `NewReceiverError` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `NewTokenRequestConfig` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `None` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `OAuthGrantType` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `OAuthResponseMode` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `OAuthResponseType` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Oid4vci` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Password` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `PkceCodeChallengeMethod` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Plain` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `PrivateKeyJwt` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ProofType` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ProofType.ProofSigningAlgValuesSupported` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Query` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Receiver` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Receiver.FetchAccessToken` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Receiver.FetchAuthorizationServerMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Receiver.FetchIssuerMetadata` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Receiver.FetchNonce` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Receiver.ReceiveCredential` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceiverError` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceiverError.Endpoint` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceiverError.Err` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceiverError.Error` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceiverError.Op` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceiverError.Protocol` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ReceiverError.Unwrap` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `RefreshToken` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `ResolveTokenEndpointURL` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `S256` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Saml2Bearer` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `SelfSignedTlsClientAuth` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `SignatureAlgorithm` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `SignatureAlgorithm.UnmarshalJSON` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `SupportedReceivingTypes` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `TlsClientAuth` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `Token` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `TokenEndpointAuthMethod` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `TokenRequestConfig` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `TokenRequestConfig.ClientAssertion` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `TokenRequestConfig.ClientID` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `TokenRequestConfig.DPoPProof` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `TokenRequestOption` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `WithClientAssertion` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `WithClientID` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |
| `WithDPoPProof` | Removed receiving dispatcher/wire aliases. protocol/oid4vci.Client and Flow own current discovery, grants, authentication, nonce retry and credential requests. Rebuild from validated offer/Flow.Offer; no draft metadata struct conversion or generic grant/auth-mode compatibility. |

### `github.com/trustknots/vcknots/wallet/serializer`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `NewSerializationDispatcher` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializationDispatcher` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializationDispatcher.DeserializeCredential` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializationDispatcher.DeserializePresentation` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializationDispatcher.GetDefaultOption` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializationDispatcher.GetSupportedFormats` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializationDispatcher.RegisterPlugin` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializationDispatcher.SerializeCredential` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializationDispatcher.SerializePresentation` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `WithDefaultConfig` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `WithPlugin` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |

### `github.com/trustknots/vcknots/wallet/serializer/plugins/jwtvc`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `JwtVcPresentationOptions` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcPresentationOptions.Audience` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcPresentationOptions.IsSerializePresentationOptions` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcPresentationOptions.Nonce` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcPresentationOptions.SetAudience` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcPresentationOptions.SetClaimsQuery` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcPresentationOptions.SetNonce` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcSerializer` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcSerializer.DeserializeCredential` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcSerializer.DeserializePresentation` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcSerializer.GetDefaultOption` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcSerializer.SerializeCredential` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `JwtVcSerializer.SerializePresentation` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |
| `NewJwtVcSerializer` | Removed serializer API. Use format/jwtvc.Format through verified admission and presentation.Session selection; formats produce approved presentations. |

### `github.com/trustknots/vcknots/wallet/serializer/plugins/sdjwtvc`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `CombinedFormatForPresentation` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `CombinedFormatForPresentation.Disclosures` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `CombinedFormatForPresentation.KeyBindingJWT` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `CombinedFormatForPresentation.SDJWT` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `CombinedFormatForPresentation.Serialize` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `KeyBindingJWT` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `KeyBindingJWT.Aud` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `KeyBindingJWT.Iat` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `KeyBindingJWT.Nonce` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `KeyBindingJWT.SdHash` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `KeyBindingJWT.TransactionDataHashes` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `KeyBindingJWT.TransactionDataHashesAlg` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `NewSdJwtVcSerializer` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `ParseCombinedFormatForPresentation` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.Audience` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.ClaimsQuery` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.IsSerializePresentationOptions` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.Nonce` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.RequireKeyBinding` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.SelectedClaims` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.SetAudience` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.SetClaimsQuery` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.SetNonce` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.TransactionData` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcPresentationOptions.TransactionDataHashesAlg` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcSerializer` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcSerializer.DeserializeCredential` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcSerializer.DeserializePresentation` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcSerializer.GetDefaultOption` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcSerializer.SerializeCredential` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SdJwtVcSerializer.SerializePresentation` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |
| `SupportsTransactionDataHashesAlg` | Removed serializer/combined-format helper. Use format/sdjwtvc and approved Session disclosure. A new bound presentation signs and verifies KB-JWT for its current nonce/audience; old KB-JWT is not admission evidence. |

### `github.com/trustknots/vcknots/wallet/serializer/types`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `ClaimQuery` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ClaimQuery.ID` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ClaimQuery.Path` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ClaimsQuery` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ClaimsQuery.ClaimSets` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ClaimsQuery.Claims` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrClaimsNotSatisfiable` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrDecodingFailed` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrInvalidCredential` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrInvalidJWT` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrInvalidPresentation` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrMissingProof` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrNilPlugin` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrPluginNotFound` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrSigningFailed` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrUnsupportedAlgorithm` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `ErrUnsupportedFormat` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `NewDecodingError` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `NewFormatError` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `NewInvalidCredentialError` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `NewInvalidJWTError` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializePresentationOptions` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializePresentationOptions.IsSerializePresentationOptions` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializePresentationOptions.SetAudience` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializePresentationOptions.SetClaimsQuery` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `SerializePresentationOptions.SetNonce` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `Serializer` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `Serializer.DeserializeCredential` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `Serializer.DeserializePresentation` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `Serializer.GetDefaultOption` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `Serializer.SerializeCredential` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |
| `Serializer.SerializePresentation` | Removed serializer dispatcher/options/errors. wallet.Format owns parsing/proofs; presentation.Query, Selection and Session own disclosure. No unchecked serialize-only compatibility API. |

### `github.com/trustknots/vcknots/wallet/verifier`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `NewVerificationDispatcher` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationDispatcher` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationDispatcher.GetSupportedAlgorithms` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationDispatcher.RegisterPlugin` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationDispatcher.Verify` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `WithDefaultConfig` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `WithPlugin` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |

### `github.com/trustknots/vcknots/wallet/verifier/plugins/es256`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `ES256Verifier` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `ES256Verifier.Verify` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `NewES256Verifier` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |

### `github.com/trustknots/vcknots/wallet/verifier/types`

| Former symbol | Current API or intentional removal |
| --- | --- |
| `ErrExpiredCredential` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `ErrInvalidCredential` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `ErrInvalidPayload` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `ErrInvalidProof` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `ErrInvalidPublicKey` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `ErrInvalidSignature` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `ErrNilPlugin` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `ErrPluginNotFound` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `ErrUnsupportedAlgorithm` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `ErrVerificationFailed` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `NewVerificationError` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationComponent` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationComponent.Verify` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationError` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationError.Algorithm` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationError.Cause` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationError.Error` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationError.Message` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `VerificationError.Unwrap` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `Verifier` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
| `Verifier.Verify` | Removed verification dispatcher/component. Format.VerifyProof and issuer-key evidence feed credential admission under Policy; use credential errors instead of legacy verification wrappers. |
