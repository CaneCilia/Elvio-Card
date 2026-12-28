# Elvio Card for React Native

For a phone preview without native build tools, follow the [Expo Go instructions](../../README.md#try-it-on-your-phone). Run Expo from `apps/expo-preview`. The instructions below cover the native app.

The preview uses the React Native community template 0.89.1. From apps/mobile with dependencies available, run the following checks.

```sh
npm run typecheck
npm test -- --runInBand
export BCPROV_JAR=/path/to/bcprov-jdk18on-1.87.jar
export GSON_JAR=/path/to/gson-2.13.2.jar
node tests/security/verify-native.cjs
```

The last command uses JDK 17 and the same Bouncy Castle and Gson artifacts as Gradle. Set both paths to JARs from the Gradle cache or Maven Central. The runner exercises password derivation, root wrapping, record serialization, payload validation and envelope fixtures. No key material crosses the React Native bridge.

On macOS, run `node tests/security/verify-native.cjs --swift` after installing the iOS pods. The runner compiles the same portable Argon2 C files as WalletArgon2.podspec. For a standalone test, set ARGON2_SOURCE to the root of a phc-winner-argon2 checkout at commit 62358ba2123abd17fccf2a108a301d4b52c01a7c.

Both native APIs expect strictly decoded wrapper fields and a validated enrollment password. Keep derivation off the UI thread. The sample dashboard and guide do not call these APIs. Temporary buffers are cleared where possible, but strings and library copies may remain in memory.

The platform launch scripts are `npm run android` and `npm run ios` once native tooling is available. Metro reads the shared sample catalog. Backgrounding the app or losing focus on Android returns to welcome and discards sample password input. The Android Back button collapses open details before leaving the preview. No production signing configuration is included.

The preview also returns to welcome after two minutes without a touch or text edit. Reopening a walkthrough or the sample dashboard starts with empty input fields. The same timer dismisses the local test vault and requests a native lock.

### Local test vault

In native Debug builds with the bridge registered, choose **Local test vault** and **Set up test vault**. Use a unique fictional passphrase of at least 15 characters. The debug vault persists locally without recovery. Use a disposable device. The guide and Expo preview remain separate.

The four editors support title search, password checks before opening or changing saved records, and confirmed deletion. File imports, attachments and OCR stay disabled. The encrypted database uses the platform device key and a password-wrapped vault root. See [Phase 3 verification](../../Docs/development/Phase-3-Verification.md) before testing. Native device behavior and privacy review are pending.

### Device database keys

Android uses an Android Keystore AES key to wrap a random 32-byte database key. Native callers use `DeviceDatabaseKey.enroll(context, vaultId)` once and `load(context, vaultId)` to reopen it off the UI thread. Clear the returned bytes immediately after opening SQLCipher. Supply the trusted vault UUID independently. Enrollment verifies the staged file before publishing it in the app's no-backup directory. A collision or unsupported hard link fails enrollment. Reopening never generates a replacement key.

The JVM test uses a software provider and covers a different vault ID, a different key, truncation, trailing data, changes to each byte, interrupted publication and two competing enrollments. Device checks still need to verify Android Keystore, hard link support, backup exclusion and persistence across process restarts. A crash can leave an ignored encrypted staging file.

iOS adds a non-synchronizing, device-only Keychain item requiring a device passcode. Verify duplicate creation fails, locked access fails and a missing item never causes silent re-enrollment. Use disposable test devices for passcode changes.

Neither component stores the vault root or enables quick unlock. Both are wired to the debug SQLCipher adapters and require device testing.

### Android screen capture check

The entire Android activity uses [FLAG_SECURE](https://developer.android.com/security/fraud-prevention/activities#flag_secure), including the welcome screen. Test on a physical device with fictional data only.

1. Open **Create a vault**, enter a made-up password and select **Show passwords**.
2. Try a system screenshot. Check that capture is blocked or the app content is blank.
3. Open Recents and verify that the task thumbnail contains no password. Return to the app and check that welcome appears and the password field is empty when reopened.
4. Repeat with a sample record open, including after rotating the device. Record the device model, Android version and results for both screens.

### iOS app switcher check

The scene delegate places a black cover over the app window while the scene is inactive. This does not block screenshots while the app is active.

On an iPhone, reveal a fictional sample password with the keyboard open and enter the app switcher. Check that the preview is covered and no typed text is visible. Resume the app and verify that welcome appears, the keyboard closes and reopening the form shows empty, masked fields. Repeat with a sample record open and check that the cover also clears after opening and dismissing Control Center.
