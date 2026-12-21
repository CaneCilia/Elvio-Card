# Elvio Card for Windows

The WinUI 3 preview targets Windows x64 and .NET 10. Open Wallet.sln or run the following commands from apps/desktop with the Windows build tools available.

```powershell
dotnet build Wallet.sln
dotnet run --project tests/Wallet.Interop.Tests
dotnet run --project src/Wallet.App
```

Use Escape or Close preview to dismiss the dashboard. Deactivating the window also dismisses it. Wallet.Application embeds the fictional catalog and filters it in memory. Only the test executable copies public cryptographic fixtures. The native checks derive keys and authenticate sample ciphertext using precomputed context and header bytes. They do not implement vault unlock or validate a complete envelope.
