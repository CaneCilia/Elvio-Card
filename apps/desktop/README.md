# Elvio Card for Windows

The WinUI 3 preview targets Windows x64 and .NET 10. Open Wallet.sln or run the following commands from apps/desktop with the Windows build tools available.

```powershell
dotnet build Wallet.sln
dotnet run --project tests/Wallet.Interop.Tests
dotnet run --project src/Wallet.App
```

Use Escape or Close preview to dismiss the dashboard. Deactivating the window also dismisses it. Wallet.Application embeds the fictional catalog and filters it in memory. Only the test executable copies public cryptographic fixtures.

The password check derives the wrapping key from the public sample passphrase and constructs the HKDF context from the wrapper fields. The separate AES checks use precomputed context and header bytes. Vault unlock and complete envelope validation remain pending.

Keep real credentials out of the preview. Enrollment must check password policy before calling PasswordWrappingKey.Derive. Generate a fresh profile with NewProfile for each new wrap. Run derivation off the UI thread and clear the returned key with CryptographicOperations.ZeroMemory after use. Managed strings and library internals may retain copies.
