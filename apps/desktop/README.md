# Elvio Card for Windows

The WinUI 3 preview targets Windows x64 and .NET 10. Open Wallet.sln or run the following commands from apps/desktop with the Windows build tools available.

```powershell
dotnet build Wallet.sln
dotnet run --project tests/Wallet.Interop.Tests
dotnet run --project src/Wallet.App
```

To produce a self-contained Windows x64 folder from `apps/desktop`, run

```powershell
dotnet publish src/Wallet.App -c Release -r win-x64 -p:Platform=x64 --self-contained true -p:PublishReadyToRun=false -p:PublishTrimmed=false -o bin/ElvioCard
```

Launch `bin/ElvioCard/Wallet.App.exe` and keep all files in its folder together.

## Test notes, logins, identity cards and payment references

Use fictional data only. Before saving, check the record for prohibited payment details and tick the confirmation box. Editing any field resets the confirmation. Search matches note titles, login service names, identity document types and payment labels in the unlocked list. Lock clears the query and results. See the [Phase 3 notes](../../Docs/development/Phase-3-Core-Records.md) for detection limitations.

Choose **Create test vault** and enter a made-up password of at least 15 characters twice. Add a fictional note, save it and select its title to edit it. Deletion requires confirmation and leaves encrypted history in the database. **Lock** or Escape closes the session. Choose **Unlock test vault** to reopen it. Unsaved changes are discarded when the window loses focus or after two minutes of inactivity.

Choose **+ New login** to save a fictional service, username and password. Select the service and re-enter the vault password to edit it. The saved password stays masked unless you use the reveal control. Incorrect reauthentication locks the session. Older notes-only builds cannot list a vault containing logins.

Choose **+ New ID** and enter a fictional document type, holder and issuer. The document type is visible in the unlocked list. Leave the identifier blank or enter just four digits. Optional dates use YYYY-MM-DD. Select the document type and re-enter the vault password to open the card. Older builds without identity support cannot list a vault containing identity cards.

Choose **+ Payment reference** and enter a fictional issuer, the last four digits and expiry. Use a nickname to distinguish references from the same issuer. Both labels must be free of numbers. Only the nickname or, if omitted, the issuer appears in search. Re-enter the vault password to open a reference. Never enter a full card number or payment security code. Older builds without payment-reference support cannot list a vault containing these records.

The app keeps one test vault in `%LOCALAPPDATA%\ElvioCard\TestNotes-v1`. Both the SQLCipher database and the current-user DPAPI file are required. The app reads the vault ID from the local DPAPI file. It cannot detect replacement of the entire directory with an older valid copy. There is no password reset, backup or recovery. Keep real data out of this prototype.

The walkthroughs and **View samples** are independent of the notes vault. Use Escape or Close preview to dismiss the dashboard. Wallet.Application embeds the fictional catalog and filters it in memory. Only the test executable copies public cryptographic fixtures.

## Verification

Writable unlock migrates older test vaults to storage version 2. Older builds cannot read the new checkpoints. Keep both original files together in a separate private test folder before trying the migration. Windows now checks the encrypted revision history against the current DPAPI file. Restoring both files from the same older snapshot is still undetectable. The recovery wrapper is an in-memory library feature only.

The password wrapper checks reconstruct the HKDF context and authenticated header, recover the public fixture root and round-trip a fresh random root. PasswordWrapperCodec.Recover requires a trusted wrapper ID, record identity and encrypted record digest. The tests supply public fixture values.

On Windows the test executable creates disposable SQLCipher vaults under the current user's temporary directory. It checks DPAPI protection, record persistence, stale edits, deletion, rollback, tamper rejection and Unicode note editing, then removes its synthetic files.

Use SqlCipherDatabase.Unlock with an independently retained vault ID. Dispose the returned VaultSession to clear its root key and close the connection. Add and Edit accept canonical V1 JSON bytes. List returns active identities. Load returns plaintext owned by the caller, which must clear the buffer after use. Edit and Delete require the current identity. Reload after a stale revision error. Deletion retains encrypted history.

RecordCodec.Open requires an independently supplied RecordIdentity. The local V1 codec checks exact canonical envelope bytes and validates authenticated plaintext against the bundled record schemas. Keep the original encrypted bytes if a newer payload version raises NotSupportedException. The codec does not authorize remote revisions.

Keep real credentials out of the preview. Enrollment must check password policy before calling PasswordWrappingKey.Derive. Generate a fresh profile with NewProfile for each new wrap. Run derivation off the UI thread and clear the returned key with CryptographicOperations.ZeroMemory after use. Managed strings and library internals may retain copies.
