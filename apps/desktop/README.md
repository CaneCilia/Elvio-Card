# Elvio Card for Windows

The WinUI 3 preview targets Windows x64 and .NET 10. Open Wallet.sln or run the following commands from apps/desktop with the Windows build tools available.

```powershell
dotnet build Wallet.sln
dotnet run --project tests/Wallet.Interop.Tests
dotnet run --project src/Wallet.App
```

Use Escape or Close preview to dismiss the dashboard. Deactivating the window also dismisses it. Wallet.Application embeds the fictional catalog and filters it in memory. Only the test executable copies public cryptographic fixtures.

The password wrapper checks reconstruct the HKDF context and authenticated header, recover the public fixture root and round-trip a fresh random root. PasswordWrapperCodec.Recover requires a trusted wrapper ID, record identity and encrypted record digest. The tests supply public fixture values.

On Windows the test executable also creates a disposable empty SQLCipher vault under the current user's temporary directory. It checks current-user DPAPI protection, read-only verification and tamper rejection, then removes its synthetic files. The preview UI does not call this storage prototype. Interactive unlock and record persistence remain pending.

RecordCodec.Open requires an independently supplied RecordIdentity. The local V1 codec checks exact canonical envelope bytes and validates authenticated plaintext against the bundled record schemas. Keep the original encrypted bytes if a newer payload version raises NotSupportedException. The codec does not authorize remote revisions.

Keep real credentials out of the preview. Enrollment must check password policy before calling PasswordWrappingKey.Derive. Generate a fresh profile with NewProfile for each new wrap. Run derivation off the UI thread and clear the returned key with CryptographicOperations.ZeroMemory after use. Managed strings and library internals may retain copies.
