# Phase 2 - Local secure vault

**Status** - Both previews validate sample passwords. Windows, Android and iOS have password derivation, root wrapping and record encryption code independent of the UI. Windows and host JVM checks passed. The iOS implementation awaits compilation and testing.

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
- [ ] Add strict serialized envelope decoding, canonical payload validation and expected record identity checks before storage integration.
- [ ] Add SQLCipher storage and OS-protected key handling. Check journals, temporary files and logs for plaintext.
- [ ] Implement manual unlock and lock. Lock on inactivity, backgrounding, sleep and user switching where applicable.
- [ ] Generate a recovery secret and implement encrypted backup export and offline restore.
- [ ] Test interoperability, wrong passwords, tampered records, interrupted writes and recovery failures.

## Completion criteria

Follow sections 13 and 14 of the [security architecture](../architecture/Project-Wallet-Security-Architecture-Specification.md). This note uses its P2 numbering. The [original roadmap](../Welcome-261221.md) calls the local vault Phase 3.

Record evidence for CT-01 through CT-05, ST-01 and ST-02, AU-01 through AU-04, the local portions of RC-01 through RC-03, and DEP-01. Mark untested platforms as pending. Cloud synchronization is outside this phase.


## Password preview

The Windows interoperability executable passed all ten checks with .NET SDK 10.0.405 and BouncyCastle.Cryptography 2.7.0. The password derivation check covers NFC equivalence, significant whitespace, epoch changes, fresh salt, malformed Unicode, oversized input and invalid profiles.

Windows and the host JVM opened the shared record fixture from typed fields and the epoch root. Both sealed fresh edits, rejected duplicate parents and detected a wrong root, changed parent list, substituted object ID, altered ciphertext and altered tag. The record APIs take canonical bytes and generate a new revision UUID and nonce on every seal. Reuse the existing sealed envelope for a retry. The APIs do not parse payload schemas, authorize remote revisions or persist data.

Windows and the host JVM reconstructed the password header and recovered the shared fixture root. Both wrapped a fresh root twice, checked distinct wrapper IDs, salts and nonces, and rejected wrong passwords and changes to the epoch, nonce, ciphertext or tag. These APIs use typed fields in memory. Before unlocking, validate the serialized envelope and verify the recovered root against authenticated vault state. Never persist plaintext roots.

The [mobile runner](../../apps/mobile/README.md) passed the password derivation and rejection checks plus six envelope checks on Zulu JDK 17.0.21.1 with bcprov-jdk18on 1.87. Device performance and dependency review remain pending. Both mobile libraries accept typed profile fields. A strict wrapper decoder must reject duplicate or unknown fields and noncanonical encodings before invoking them.

The master password branch builds on the onboarding branch from PR #2. Use invented examples only. Both clients normalize to NFC, count Unicode code points, enforce the 1,024-byte UTF-8 limit and compare without trimming. The shared sample denylist is deliberately small. Length feedback does not measure resistance to guessing.

Leaving the step clears the controls. React Native handles sample text in JavaScript and neither managed runtime guarantees memory erasure. Before enabling real credentials, review native secret handling, replace the sample denylist, test lifecycle behavior on devices and connect the approved key derivation and vault creation flow.
