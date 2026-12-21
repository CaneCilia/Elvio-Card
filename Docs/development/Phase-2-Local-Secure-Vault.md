# Phase 2 - Local secure vault

**Status** - Onboarding preview implemented for Windows (WinUI 3) and React Native (Android and iOS).

Build an offline vault that users can create, unlock, lock and recover without a cloud account. Use synthetic data until independent security review is complete. Defer platform installation, signing profiles and environment configuration.

## Branch and pull request

1. Merge [PR #1](https://github.com/CaneCilia/Elvio-Card/pull/1) after review.
2. Create `feature/secure-local-vault` from the updated `main`.
3. Commit each milestone separately with its tests. Open a new pull request against `main` with test results and pending platform checks.

## Implementation checklist

- [x] Build welcome and onboarding screens for creating or restoring a vault. Both paths are guides only. Password entry, file selection and storage remain disabled.
- [ ] Add master password creation and confirmation. Preserve whitespace and follow the WLT1 Unicode rules.
- [ ] Derive the password wrapping key with Argon2id and HKDF.
- [ ] Generate an independent random vault root key. Wrap it and encrypt records using the WLT1 AES-256-GCM profile.
- [ ] Add SQLCipher storage and OS-protected key handling. Check journals, temporary files and logs for plaintext.
- [ ] Implement manual unlock and lock. Lock on inactivity, backgrounding, sleep and user switching where applicable.
- [ ] Generate a recovery secret and implement encrypted backup export and offline restore.
- [ ] Test interoperability, wrong passwords, tampered records, interrupted writes and recovery failures.

## Completion criteria

Follow sections 13 and 14 of the [security architecture](../architecture/Project-Wallet-Security-Architecture-Specification.md). This note uses its P2 numbering. The [original roadmap](../Welcome-261221.md) calls the local vault Phase 3.

Record evidence for CT-01 through CT-05, ST-01 and ST-02, AU-01 through AU-04, the local portions of RC-01 through RC-03, and DEP-01. Mark untested platforms as pending. Cloud synchronization is outside this phase.
