# Phase 2 verification, 2026-12-27

**In progress. Synthetic data only.** The [phase checklist](../../Docs/development/Phase-2-Local-Secure-Vault.md) maps to [architecture section 13](../../Docs/architecture/Project-Wallet-Security-Architecture-Specification.md). No live-data or release approval is implied.

## Reproduce from the repository root

Use the dependencies described in the [Windows](../../apps/desktop/README.md) and [mobile](../../apps/mobile/README.md) guides. Run the Windows storage tests only on a disposable development account. The test starts and terminates its own writer process against a temporary vault.

```powershell
node --test shared/contracts/contracts.test.cjs shared/crypto-test-vectors/verify.test.cjs
dotnet run --project apps/desktop/tests/Wallet.Interop.Tests
dotnet build apps/desktop/src/Wallet.App -p:Platform=x64 -r win-x64
node apps/mobile/tests/security/verify-native.cjs
npm --prefix apps/mobile run typecheck
npm --prefix apps/mobile test -- --runInBand
node scripts/phase2-inventory.cjs
npm --prefix apps/mobile audit --package-lock-only --include=dev
dotnet package list --project apps/desktop/src/Wallet.App --include-transitive --vulnerable --no-restore
```

## Observations

| Area | Evidence | Remaining work |
| --- | --- | --- |
| CT-01, CT-02 | 15 Node contract and fixture tests passed. Windows and JDK 17 host runners recovered the shared roots, authenticated records and rejected changes. | Apple build, platform-specific primitive vectors and physical devices. |
| CT-03 | Fresh wraps and record edits produced distinct IDs and nonces. The Windows interruption test exercised SQLCipher rollback. | Instrument key and nonce use across restart and retry. Review randomness and key hierarchy. |
| CT-04 | Windows and JVM checks rejected wrong passwords and recovery secrets. Password profiles and Unicode cases were exercised. | Repeat on devices and test archive-level failure handling. |
| CT-05 | Shared fixture tests rejected missing, duplicated, reordered and altered chunks and a substituted manifest. | Verify the eventual native import and viewing paths before displaying any data. |
| ST-01 | Windows used DELETE journaling and memory temp storage. A child process performed a synthetic write larger than its page cache. The parent inspected live files for UTF-8 and UTF-16LE markers, killed the child, reopened the vault and checked prior history. Database-only and anchor-only rollback failed. Both pending digest outcomes were simulated separately. | Real power loss, other temporary files, stale encrypted staging files, caches, backups and mobile storage. Replacing the entire directory with a matching old pair is undetectable. |
| ST-02 | No release forensic pass. | Inspect release state, logs, notifications, analytics, crash reports and dumps. |
| AU-01 | Windows SQLite vault creation, offline local password verification and reopen worked without an account. | Network-disabled runs with expired sessions and mobile vault integration. |
| AU-02 | Earlier Windows UI checks covered manual and idle lock. All 21 mobile Jest tests passed, including focus loss, inactive, background and idle reset. TypeScript and changed-file ESLint checks passed. | Windows deactivation, suspend, user switching, pending operations, mobile native sessions and device snapshot checks. |
| AU-03, AU-04 | Quick unlock remains disabled. JVM software-provider tests rejected incorrect database key, wrong vault ID, truncation and every single-byte mutation. | Android Keystore, Keychain and mobile SQLCipher integration, clipboard behavior and reauthentication tests. No device authentication claim. |
| RC-01 to RC-03 | Recovery key generation and wrapping passed on Windows and host JVM. A [format proposal](../../shared/crypto-spec/Backup-Format.md) is ready for review. | The architecture requires review before implementing kit checksum and backup serialization. Export, restore, rotation, loss drills and interrupted migration remain pending. |
| DEP-01 | Windows x64 Debug built with zero errors and warnings. NuGet and npm audits reported no known vulnerabilities in the scanned dependencies. The inventory script produced 24 Windows NuGet and 807 mobile npm components in ignored `bin/phase2/*.cdx.json`. | Native Gradle and CocoaPods dependencies, bundled binaries, release SBOM, signing, release inspection and update path. |

The Android build reached Gradle 9.4.1 project configuration with JDK 17 and stopped at missing Android SDK location. No APK was tested. Swift, Xcode, Apple signing and iOS devices were unavailable on the Windows host. The native key components and Swift recovery code have no device test result. Use the mobile guide for the screen privacy checks.
