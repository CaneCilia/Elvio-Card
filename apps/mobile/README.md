# Elvio Card for React Native

The preview uses the React Native community template 0.89.1. From apps/mobile with dependencies available, run the following checks.

```sh
npm run typecheck
npm test -- --runInBand
export BCPROV_JAR=/path/to/bcprov-jdk18on-1.87.jar
node tests/security/verify-native.cjs
```

The last command uses JDK 17 and the same Bouncy Castle artifact as Gradle to test the Android Java source on a host JVM. Set BCPROV_JAR to the JAR from the Gradle cache or Maven Central. The runner checks password derivation against the public WLT1 wrapper and exercises envelope fixtures. No key material crosses the React Native bridge.

On macOS, run `node tests/security/verify-native.cjs --swift` for the CryptoKit source.

The platform launch scripts are `npm run android` and `npm run ios` once native tooling is available. Metro reads the shared sample catalog. Backgrounding the app closes the preview. The Android Back button collapses open details before leaving the preview. No production signing configuration is included.
