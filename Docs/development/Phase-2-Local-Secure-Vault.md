# Phase 2 - Local secure vault

**Status** - In progress. Windows supports a local test vault for fictional notes. The mobile UI uses sample data. See the [test evidence and outstanding checks](../../security/test-evidence/phase-2.md). No platform is approved for live data.

Build an offline vault that users can create, unlock, lock and recover without a cloud account. Use synthetic data until independent security review is complete. Defer platform installation, signing profiles and environment configuration.

## Branch and pull request

1. Merge [PR #1](https://github.com/CaneCilia/Elvio-Card/pull/1) after review.
2. Create `feature/secure-local-vault` from the updated `main`.
3. Commit each milestone separately with its tests. Open a new pull request against `main` with test results and pending platform checks.

## Implementation checklist

- [x] Build welcome and onboarding screens for creating or restoring a vault. File selection and storage remain disabled.
- [x] Add master password entry and confirmation for the preview. Preserve whitespace and follow the WLT1 Unicode rules.
- [x] Derive the Windows password wrapping key with Argon2id and HKDF and verify it against the shared fixture.
- [x] Implement Android password derivation and verify the shared fixture on a host JVM.
- [ ] Build the Android app and repeat the checks on a device.
- [ ] Build the iOS Argon2 pod and Swift implementation, then run the shared fixture on macOS and iOS.
- [x] Generate a random 32-byte vault root and wrap it with a password using WLT1 AES-256-GCM. Verify on Windows and the host JVM.
- [ ] Verify root wrapping on Apple platforms and Android devices.
- [x] Encrypt and authenticate in-memory V1 record bytes using the WLT1 payload profile on Windows and the host JVM.
- [ ] Verify record encryption on Apple platforms and Android devices.
- [x] Verify canonical local record envelopes, payload schemas and expected identities on Windows and the host JVM.
- [ ] Run the Swift codec checks on macOS and verify schema packaging on both mobile platforms.
- [x] Verify canonical password wrappers and recovered keys against a trusted record checkpoint on Windows and the host JVM.
- [x] Create and verify an empty Windows SQLCipher vault with a DPAPI-protected local checkpoint using synthetic data.
- [x] Add native database key components for Android Keystore and iOS Keychain. Test Android envelope handling on a software provider.
- [ ] Verify the Swift checkpoint path, exercise both device key stores and connect native encrypted mobile vault sessions.
- [x] Persist encrypted Windows record revisions and single-parent tombstones. Reject stale edits and roll back failed inserts.
- [x] Rotate Windows history checkpoints and reject separate database or checkpoint rollback. Test interruption of a SQLCipher writer and scan an active rollback journal for synthetic markers.
- [ ] Test full storage lifecycle, OS temporary files, caches, dumps and logs. Review rollback boundaries and power loss.
- [x] Connect Windows test notes to creation, password unlock, editing, deletion and manual and idle locking.
- [ ] Test Windows deactivation, suspend, user switching and lock during pending operations. Implement mobile lifecycle locking.
- [x] Generate independent recovery secrets and test WLT1 recovery wrapping on Windows and host JVM. The Swift implementation awaits verification.
- [ ] Review the [backup and recovery kit draft](../../shared/crypto-spec/Backup-Format.md), then implement kit confirmation, encrypted export and offline restore.
- [ ] Test interoperability, wrong passwords, tampered records, interrupted writes and recovery failures.

## Completion criteria

Follow sections 13 and 14 of the [security architecture](../architecture/Project-Wallet-Security-Architecture-Specification.md). This note uses its P2 numbering. The [original roadmap](../Welcome-261221.md) calls the local vault Phase 3.

Record evidence for CT-01 through CT-05, ST-01 and ST-02, AU-01 through AU-04, the local portions of RC-01 through RC-03, and DEP-01. Mark untested platforms as pending. Cloud synchronization is outside this phase.


## Password preview

The Windows interoperability executable passed all eighteen checks with .NET SDK 10.0.405 and BouncyCastle.Cryptography 2.7.0. The password derivation check covers NFC equivalence, significant whitespace, epoch changes, fresh salt, malformed Unicode, oversized input and invalid profiles.

Windows UI Automation exercised the Debug app with temporary synthetic vaults. Creation, save, edit, manual lock, two-minute idle lock, unlock and confirmed deletion passed. The self-contained x64 release opened the welcome and sample screens. The notes editor uses a dedicated document format. Other record types, backup and recovery remain unavailable in the UI.

Windows and the host JVM opened the shared record fixture from typed fields and the epoch root. Both sealed fresh edits, rejected duplicate parents and detected a wrong root, changed parent list, substituted object ID, altered ciphertext and altered tag. The record APIs take canonical bytes and generate a new revision UUID and nonce on every seal. Reuse the existing sealed envelope for a retry.

## Local record validation

Read serialized local records through RecordCodec. Supply the expected vault, epoch, object and revision from trusted state independently of the incoming bytes. Both Windows and the host JVM reproduced the fixture SHA-256 digest and rejected substituted identities, duplicate keys, noncanonical JSON and invalid fields. The host tests used Gson 2.13.2. Swift compilation and device checks remain pending.

Validation runs before sealing and after authenticated decryption. The native validators implement the subset of schema rules used by the five bundled V1 record types. Review them when the contracts change. Native date and URI handling may differ around edge cases. A newer authenticated payload version must stay opaque. Preserve the original encrypted bytes on an unsupported-version error and do not replace the record.

Attachments, payment-content detection and remote signature authorization remain outside these record checks. Continue using synthetic data.

## Password wrapper verification

PasswordWrapperCodec checks the canonical serialized wrapper against the expected vault ID, epoch, wrapper ID and fixed profile before invoking Argon2. Windows and the host JVM reproduced the wrapper fixture digest and rejected changed parameters, untrusted record digests and a valid wrapper containing an unrelated root. The Swift checks await Apple tooling.

Use an independently trusted record identity and SHA-256 digest of its canonical encrypted envelope. The codec verifies the digest, authenticates the record under the recovered root and validates its payload before returning the key. The caller owns the returned key. Clear mutable key bytes after use. Direct wrapper unwrapping alone does not establish vault identity.

This in-memory check depends on a previously trusted record. Never obtain the expected checkpoint from the same unverified input. Missing checkpoints and empty vaults cannot use this path.

## Empty Windows vault prototype

The Windows library uses a separate local confirmation value for an empty vault. It hashes 32 bytes derived with HKDF-SHA-256 from the root, network-order vault UUID salt and canonical context `["Wallet/local/root-check/v1",epoch,wrapper_id]`. This local design requires review and does not change the portable WLT1 format.

Current-user DPAPI protects an independent database key, the vault and wrapper IDs, confirmation value and wrapper digest. SQLCipher stores the initial epoch, versions, digest and canonical password wrapper. Creation writes a transaction in a sibling staging folder, verifies the closed database by reopening it, then renames the folder without replacing existing data. The caller supplies a private parent directory and must retain the expected vault ID independently.

The Windows test verified password rejection, refusal to overwrite, an unkeyed read failure, missing files, altered database and DPAPI bytes, and absence of sample plaintext markers in the two closed files. It found no remaining journal after clean close. The interruption test also checks the open files during an uncommitted write.

## Windows record storage

The first writable unlock upgrades the prototype database to SQLite user version 2. The current history of a legacy vault becomes its initial baseline. This cannot detect earlier rollback. Each write appends an immutable encrypted revision. A current revision has no successor. Each edit and deletion checks the expected revision and authenticates its bytes and parent inside an immediate transaction. The single-writer history model allows one successor per parent. It does not implement synchronization or merge conflicts.

The local DPAPI file retains its 128-byte prefix and appends a 32-byte SHA-256 history digest. Hash the ordered sequence of header and envelope digest pairs, sorted by binary revision ID. Each header is the UTF-8 JSON array of object ID, revision ID and nullable parent ID. Each operation scans all revisions, including tombstones. This is intended for small test vaults.

Under the SQLite writer lock, publish both old and proposed digests before committing. Reacquire the lock after commit and keep only the digest matching the database. A pending file after interruption allows either state until reconciliation. Read-only verification does not finalize it. A failure after commit can leave a saved edit even if the caller sees an error. Reopen and inspect before retrying. Replaying a matching pair of files remains undetectable without independent trusted state.

Deletion hides a record using an authenticated single-parent tombstone. Encrypted history remains on disk with no automatic purge. Two open sessions were tested with interleaved edits, stale writes, deletion and reopening. An injected SQL failure after insertion rolled back the change. A substituted envelope failed authentication and identity checks before use. These tests do not simulate power loss or prove freshness if an entire valid older history is restored.

Windows and the host JVM reconstructed the password header and recovered the shared fixture root. Both wrapped a fresh root twice, checked distinct wrapper IDs, salts and nonces, and rejected wrong passwords and changes to the epoch, nonce, ciphertext or tag. Never persist plaintext roots.

The [mobile runner](../../apps/mobile/README.md) passed the password derivation and rejection checks plus six envelope checks on Zulu JDK 17.0.21.1 with bcprov-jdk18on 1.87. Device performance and dependency review remain pending.

The master password branch builds on the onboarding branch from PR #2. Use invented examples only. Both clients normalize to NFC, count Unicode code points, enforce the 1,024-byte UTF-8 limit and compare without trimming. The shared sample denylist is deliberately small. Length feedback does not measure resistance to guessing.

Leaving the step clears the controls. React Native handles sample text in JavaScript and neither managed runtime guarantees memory erasure. Before enabling real credentials, review native secret handling, replace the sample denylist, test lifecycle behavior on devices and connect the approved key derivation and vault creation flow.
