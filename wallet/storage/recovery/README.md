# Recover a protected schema-5 repository

Recover a trusted schema-5 repository into a separate schema-6 file. A SHA-256
digest identifies the protected image and verifies its integrity. The original
admission facts must already be trusted.

## Run recovery

1. **Stop the host and capture a protected incident.** Run from `wallet/`:

   ```sh
   go run ./storage/bolt/cmd/convert inspect -store OLD.db -evidence INCIDENT
   go run ./storage/bolt/cmd/convert verify -store OLD.db
   go run ./storage/recovery/cmd/recover inspect -manifest INCIDENT/manifest.json
   ```

   - Keep the exact `original.db`, manifest, and report together in protected storage. Recovery reads the protected image.
   - Reports expose record IDs, classification reasons, digests, counts, and sequences. Historical receipt bytes in `source_receipts` are diagnostic data. Credential, JWK, and grant bytes are omitted.
2. **Check that every row is convertible.**
   - Any blocked row blocks the whole target. A damaged source reports `source_invalid: true` and `complete: false`. Repair through the [bbolt operator guide](../bolt/README.md) and capture a fresh incident before retrying.
   - Unbound and JWK-bound rows retain null `HolderPublic`. For `did:key` and `did:jwk`, the identifier must establish one authentication key; fragments and controllers must match.
   - Mutable or other DIDs without historical proof produce `historical_holder_identity_missing`. Current DID documents, present handles, caller-supplied JWKs, and format-parser output cannot supply the historical key.
3. **Write to a new path using the report's `image_sha256`.**

   ```sh
   go run ./storage/recovery/cmd/recover write \
     -manifest INCIDENT/manifest.json -target NEW.db \
     -expected-source-sha256 EXACT_IMAGE_SHA256
   ```

   - Use separate symlink-free source and target paths, including their ancestors. The command revalidates the locked source and staged output and publishes without replacing a target.
   - A prepublication failure leaves no published target. After a lost response, child failure or `publication_unknown`, retain the files and reconcile the target before retrying.
   - Use the CLI's supervised child for damaged bbolt input. Library callers must provide equivalent process isolation.

## What the target retains

- **History** — Raw credentials, identity and binding, status and verification, policy and issuance facts, versions, grants, memberships, pending keys, terminal decisions, and high-water marks survive. Expired or revoked rows remain; the Wallet decides subsequent usability.
- **Format changes** — Schema 6 uses Record 3 and codec 2 with two payload copies, a fresh namespace, and an empty repair-receipt bucket. Other physical sequences survive. Old receipts remain in the protected original and cannot authorize writes in the target.
- **Scope** — Original CredentialStorage is a different format; use the [migration guide](../../docs/migration.md). Use the bbolt converter for schema 3 or 4. Recovery performs no live switch, key operation, re-admission, or cleanup of the original. Custom format parsers are trusted code and run without a sandbox.

## Report codes

- **Row:** `unknown_format`, `raw_parse_invalid`, `raw_binding_mismatch`, `raw_record_mismatch`, `invalid_jwk_binding`, `historical_holder_identity_missing`, `invalid_immutable_identity`, `unsupported_immutable_identity`, `ambiguous_immutable_identity`.
- **Source:** `protected_image_invalid`, `source_invalid`, `unsupported_source_schema`, `unsupported_legacy_credential_storage`.
- **Complete report with blocked rows:** `non_convertible`.
