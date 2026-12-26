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

Both native APIs expect strictly decoded wrapper fields and a validated enrollment password. Keep derivation off the UI thread. The preview does not call these APIs. Temporary buffers are cleared where possible, but strings and library copies may remain in memory.

The platform launch scripts are `npm run android` and `npm run ios` once native tooling is available. Metro reads the shared sample catalog. Backgrounding the app closes the preview. The Android Back button collapses open details before leaving the preview. No production signing configuration is included.
