# Phase 3 verification and privacy review

**Status: open. Fictional data only.** Use the P3 criteria in the [architecture](../architecture/Project-Wallet-Security-Architecture-Specification.md). The debug vault is separate from the walkthrough and sample dashboard.

## Evidence on the Windows development host

| Check | Evidence | Boundary |
| --- | --- | --- |
| Windows | Wallet.Interop.Tests passed, including Windows SQLCipher, DPAPI, checkpoint recovery, private search, wrong password, stale edits and deletion | Interactive WinUI checks below remain open |
| Mobile UI | TypeScript, lint of changed React files, 42 Jest tests and both debug Metro/Hermes bundles passed | The UI workflow test substitutes a test bridge |
| Android records | JVM WLT1 suite passed, including 32 write-policy cases and encrypted create, read, update and delete for four types | The JVM record test uses a memory store |
| Android integration | Java sources and Kotlin package compiled against host dependencies | No full Gradle build or instrumentation run. The Android SDK is missing |
| iOS integration | Added a Swift SQLCipher store and React Native bridge | Needs macOS, CocoaPods, Xcode and device verification |

## Reproduction

- On Windows, run `dotnet run --project apps/desktop/tests/Wallet.Interop.Tests` with the repository dependencies restored.
- In apps/mobile, run `npm run typecheck`, `npm test -- --runInBand --testTimeout=60000` and the [JVM and Swift commands](../../apps/mobile/README.md).
- With the Android SDK and an isolated test device, run `gradlew.bat :app:assembleDebug :app:connectedDebugAndroidTest` from apps/mobile/android. RecordDatabaseTest uses its own random vault ID and tests the device key, database header, reopen, blocked and stale writes, and deletion.
- On macOS, install pods in apps/mobile/ios. Build the Debug scheme in ElvioCard.xcworkspace and run on a passcode-protected iPhone. Confirm the Local test vault action appears only in debug builds. Confirm both mobile release builds exclude access to the module.

## Human verification

Record build, device, OS, tester, date, result and any issue reference for each run. Do not attach real credentials, screen captures of secrets or vault files.

1. On WinUI and both mobile apps, create a disposable vault. Save a note, a login with a fictional password, an ID with suffix 0001 and a payment reference with suffix 0009. Lock, terminate, reopen and verify Unicode titles, leading zeros and dates.
2. Search using mixed case and composed and decomposed forms of Café. Verify that note bodies, usernames, passwords, holders, digits, dates and issuer under a payment nickname do not match. Remove the nickname and verify issuer fallback.
3. Open a record with the wrong password, then the correct password. Confirm masking, reveal and reset on close. Edit and reopen each type. Cancel deletion, then confirm and verify absence after restart. Attempt a stale edit and deletion.
4. Verify note confirmation resets after each field change. On Windows repeat for payment confirmation, check expiry selectors, and lock during a password prompt. On mobile, background or lose focus during a pending operation, while showing a secret and while searching. Check the app switcher, Android capture protection, manual lock and two-minute idle dismissal. Check that a late response never restores the editor.
5. For PM-01, test four ASCII digits, short and long values, full-width digits, bad expiry, numeric labels, unknown fields, full card numbers, CVV, PIN, OTP and attachments. Inspect the reopened store after rejected writes. For PM-02, use the synthetic cases in verify-native.cjs. Confirm no blocked input persists, including after failed edits. Verify that OCR, document import and attachment actions are inaccessible.
6. Verify OS backup exclusions, missing device keys and incorrect passphrases. Check app logs, crash reports, journals and temporary files for fictional markers. Interrupt enrollment, then verify that the app never silently replaces an existing vault.

## Privacy and data-policy review

The local editors collect a title and note body, service and login credentials, ID type, issuer, holder, optional suffix and dates, or payment issuer, optional nickname, last four digits and expiry. Vault passwords and visible record content pass through JavaScript memory. Native code owns the root and database keys. Unlocked lists expose titles, types and opaque IDs to JavaScript. Search uses only titles in memory. The mobile module implements no sync, analytics, export or recovery.

The device stores a vault identifier in preferences, device-protected database key material and a SQLCipher database with the wrapped root and current encrypted records. Deletion removes a row without promising physical erasure. Enrollment interruption can leave orphaned encrypted files or key entries. Mobile does not implement the Windows rollback checkpoint. Root recovery, migrations, key rotation and tamper recovery need separate review before real use. Debug tooling, keyboards and immutable strings can retain sensitive content. iOS app-switcher protection cannot block foreground screenshots.

The payment screen cannot make payments. Content checks can miss unlabeled codes or values split across fields, and can reject legitimate names or credentials. Images and file formats have not been reviewed. Keep import, OCR and attachments disabled.

| Required decision | Reviewer and date | Outcome |
| --- | --- | --- |
| Privacy review of collection, device storage, backup exclusions, deletion and residual exposure | Pending | No approval recorded |
| Data-policy review of PM-01 and PM-02 coverage, false positives, missed content and disabled paths | Pending | No approval recorded |

Keep Phase 3 open until the platform results and decisions are recorded.