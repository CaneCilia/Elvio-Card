# Project Wallet

Elvio Card is a development preview for [Windows](apps/desktop/README.md) and [React Native](apps/mobile/README.md). Select **View samples** to explore six fictional records, search, filter by category and expand details. Closing the preview resets the search and selection.

The sample wallet and mobile preview use [fictional data](shared/preview/records.json). Windows also offers a separate **Create test vault** option for encrypted notes stored under your Windows account. Use made-up passwords and notes only. There is no password recovery, backup, payment processing or cloud sync.

## Try it on your phone

Install [Expo Go](https://expo.dev/go) for SDK 58 and connect your phone and computer to the same Wi-Fi. From the repository root, run

```sh
cd apps/expo-preview
npm ci
npm start
```

Scan the terminal QR code with Expo Go on Android or Camera on iPhone. On later runs, use `npm start` from the same folder. Stop the server with Ctrl+C.

The Expo preview shares the mobile screens and sample JSON. It uses its own React Native dependencies and leaves out the custom native vault libraries. Use fictional passwords only.

- [Project layout and roadmap](Docs/Welcome-261221.md)
- [Security architecture](Docs/architecture/Project-Wallet-Security-Architecture-Specification.md)
- [WLT1 draft and synthetic fixtures](shared/crypto-spec/WLT1-Protocol.md)
