# Elvio Card for React Native

The preview uses the React Native community template 0.89.1. From apps/mobile with dependencies available, run the following checks.

```sh
npm run typecheck
npm test -- --runInBand
node tests/security/verify-native.cjs
```

The last command uses JDK 17 to test the Android Java source on a host JVM. On macOS, run `node tests/security/verify-native.cjs --swift` for the CryptoKit source. These checks consume public fixtures through standard input. No key material crosses the React Native bridge.

The platform launch scripts are `npm run android` and `npm run ios` once native tooling is available. Metro reads the shared sample catalog. Backgrounding the app closes the preview. The Android Back button collapses open details before leaving the preview. No production signing configuration is included.
