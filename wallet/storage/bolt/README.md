# bbolt storage

`Open(path)` opens the native Wallet Repository. New files use mode `0600`;
existing files keep their mode. Close the Repository when the host stops.
A competing opener waits up to one second before returning `wallet.ErrUnavailable`.

- **Platform and confidentiality**
  - bbolt is unavailable on `wasip1`. Supply a host Repository there.
  - Files are unencrypted. Supply an encrypted Repository if the deployment requires it.
- **On-disk contract**
  - Normal `Open` accepts schema 6 with Record schema 3. Legacy CredentialStorage returns `ErrOldFormat`; unsupported schemas return `credential.ErrSchema`. Opening never migrates a file.
  - Key allocation intents live in the optional `key_allocations` bucket. The first allocation creates it together with a `key_allocations` metadata marker in one transaction. Open and offline verification refuse a file that has one without the other. Older binaries refuse a file with either. This check assumes the file kept its metadata; it cannot detect the loss of both the marker and the bucket together.
  - Batch admission, refresh grants, terminal decisions, and pending key deletions share the transaction. Issuance-bound Add checks the terminal fence, including for empty batches. Key deletion is external and acknowledged after it succeeds.
  - Both digest-keyed payload copies must validate and agree on every read. A damaged copy refuses the read. Put advances Version, preserves AddedVersion, and preserves the admitted HolderPublic including normalized JWK metadata. Two payload copies in one file offer no protection against file or device loss.
  - See [historical snapshot recovery](../recovery/README.md) for trusted schema 5 snapshots.

## Inspect, repair, and restart a stopped store

Run from `wallet/`. The CLI supervises an isolated child with a five-minute deadline.
Go callers of `Inspect`, `Repair`, and `Verify` must provide equivalent process isolation.

1. **Stop all writers and prevent reopening.**
   - Stop admissions, drain calls, stop checkpoint and cleanup drivers, and close every handle.
   - Hold deployment exclusion through verification and restart. File locks do not exclude an old inode, another copy, or an uncooperative writer.
2. **Capture an incident under a trusted parent.**
   - Use a fresh evidence directory. Inspection captures exact `original.db` bytes before opening bbolt and publishes the protected `manifest.json`.
   - A payload fault returns a nonzero exit even when a repairable target is reported. Retain the image, manifest, and receipts in protected operator storage.
3. **Repair one reported target.**
   - Repair revalidates the incident and replaces only one bad current copy with the surviving bytes in the same transaction as its receipt. It preserves record identity, versions, sequence, grant and terminal state. It does not restore external keys.
   - After a lost response, retry the same manifest and target. A matching receipt and current record return the same result without another write. With no receipt, the physical file must still match the image; a conflict needs fresh inspection. Timeout or I/O failure leaves the commit outcome unknown.
4. **Verify the entire store before restart.**
   - Capture a fresh incident for every further target. A successful repair receipt covers that target only.
   - Complete the host's key-continuity and checkpoint checks before controlled restart.

```sh
go build -o wallet-store ./storage/bolt/cmd/convert
./wallet-store inspect -store wallet.db -evidence incident-001
./wallet-store repair -store wallet.db -incident incident-001/manifest.json -id CREDENTIAL_ID
./wallet-store verify -store wallet.db
```

- **Evidence and filesystem requirements**
  - The store must exist, be nonempty, and have a nonsymlink final path. Inspection and verification use shared locks; repair holds an exclusive handle through update and readback.
  - Unix evidence requires owner-only directories (`0700`) and files (`0600`); Windows requires an owner-only protected DACL. Native locks, hard links, and file and directory sync must work.
  - The bbolt v1.5.0 repair size guard refuses a Windows input that would require mmap growth before validation. Recheck that guard when upgrading bbolt.
- **Repair scope**
  - Exact-copy repair requires one surviving current payload and complete, correct metadata. Two bad copies, metadata damage, structurally valid historical row loss, rollback, and lost external keys are outside this guarantee.
  - A storage error does not establish that external key effects were rolled back. The operator retains incidents and controls installation and restart. Linux fixtures do not establish native Windows, Darwin, mobile, or power-loss durability.

## Historical formats

- **CredentialStorage** — Retain the original and verify raw records again by importing them into a new Wallet Repository. Mutable DID history cannot be reconstructed from today's key.
- **Schema 3 or 4** — Create a separate schema-5 archival copy:

  ```sh
  go run ./storage/bolt/cmd/convert convert -source OLD.db -target NEW.db
  ```

  - Conversion preserves old grants, pending key intents, version high-water, and terminal history. It synchronizes and publishes without replacing an existing target. Inspect any retained target after a publication or sync error before retrying.
  - The schema-6 Wallet cannot open this output.
- **Schema 5** — Offline inspect, repair, and verify still support the archived format. Use [offline recovery](../recovery/README.md) on a trusted image to create a distinct schema-6 store. A missing historical holder identity blocks the whole target.

## Protected indexed images in candidate builds

The candidate cutover creates a separate indexed image from a stopped
schema-7 source. `SealIndexed` verifies the copy before publishing it sealed.
The source remains on schema 7. Exclude the old deployment from write access
to the source before serving the successor, including aliases and other
writable copies that the deployment can reach.

Store the trusted namespace and writer generation in deployment configuration
outside the Repository and its backups. Use `ActivateIndexed` to verify the
sealed image against that identity and activate it. Open the active image
with `OpenProtectedIndexed` or the host-only `reference.open_protected`
control call. Open checks the whole image and grants a handle bound to the
supplied identity. Each update checks that identity and the active phase
again in the transaction. Ordinary `Open`, `reference.open` and the offline
repair commands retain their format checks.

`SealNextWriter` advances the epoch and immediately closes the image to
writes. A subsequent activation requires the new trusted identity. Preserve
the trusted epoch across restarts and verify it before serving any restored
backup. Confirm the independent Key Store, including signing with retained
keys, before resuming protected issuance and cleanup.
