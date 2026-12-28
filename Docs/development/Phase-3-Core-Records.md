# Phase 3 – Core records

This phase follows P3 in the [security architecture](../architecture/Project-Wallet-Security-Architecture-Specification.md). [Phase 2](Phase-2-Local-Secure-Vault.md) still has open release and recovery checks. Use fictional data only.

## Current status

The debug mobile app now has a separate Local test vault for notes, logins, identity cards and payment references. The shared editor calls native SQLCipher adapters. The original note-only component and file writer below describe earlier work. The current screen uses neither the standalone note writer nor the sample dashboard for storage.

See [verification and privacy review](Phase-3-Verification.md) for host evidence, platform checks, known limits and pending decisions. Platform validation and approvals are outstanding.

## Windows notes and payment checks

Search filters the titles already loaded into the unlocked notes view. Matching ignores case, trims the query and normalizes Unicode. There is no body search or disk index. Lock clears the search box, title array and result controls.

Before saving a note, the user must confirm that they checked both fields for payment details. Editing either field clears the confirmation. The Windows record writer independently checks document and payment-reference text before encryption. An existing encrypted note remains readable for correction or deletion.

The text check recognizes common labels followed by digits and plausible card numbers using the Luhn check. It also rejects long digit runs. It can reject benign identifiers and miss unlabeled codes, unusual formatting or data split across fields. It does not inspect images. The payment-reference schema separately limits the last four digits to ASCII and forbids attachments and unknown fields.

## Windows logins

The editor supports service name, username and password. The service name doubles as the title. Extra credential fields are unsupported to prevent accidental data loss during edits. The list and title search exclude usernames and passwords. Opening a login verifies the vault password again before loading the current revision. The editor masks passwords and checks all three fields for recognizable payment data.

The Windows storage runner verified mixed notes and logins, Unicode and password whitespace, rejection of wrong passwords and record type changes, title-only search, stale deletion rejection, edits and deletion across sessions. This does not establish that managed strings are erased from memory.

## Windows identity cards

The editor uses the V1 identity schema with the document type as the searchable title. Holder and issuer are required. Only the last four ASCII digits of an identifier are supported, and this masked field may be left empty. Optional issue and expiry dates must be valid calendar dates in chronological order. There is no image or attachment input.

Opening a saved card requires the vault password again. As a precaution the editor rejects more than four digits in each descriptive field. This can reject legitimate labels and cannot detect all identifiers disguised as text. Never enter full IDs or real data.

Windows storage tests covered mixed records, search exclusions, wrong passwords, Unicode, leading zeros, invalid dates and identifiers, type changes, reopening, edits, stale deletion and deletion. Interactive verification of the ID editor and its lock behavior is pending.

## Work update for 2026-12-27 – Windows payment references

The Windows test vault now supports four record types together. Choose **+ Payment reference** to add an issuer, optional nickname, exactly four ASCII digits and an expiry month and year. A saved reference requires vault password verification before viewing, editing or deleting it. The last four digits are masked in the editor. The unlocked list and search use the nickname, falling back to the issuer when the nickname is blank.

The editor deliberately excludes full card numbers, security codes, PINs, one-time passwords, attachments and free-form notes. It rejects numeric characters in issuer names and nicknames, which can exclude legitimate names. The year range follows the V1 schema from 2000 through 2199. Expired references are allowed. This prototype cannot make payments. Use fictional records only.

The Windows x64 Debug build succeeded with zero warnings and errors. The Windows storage suite passed with notes, logins, identity cards and payment references in one temporary SQLCipher vault. It checked the following cases.

- Reopen with leading zeros and a Unicode nickname intact, then edit, remove the nickname and verify the issuer fallback.
- Reject wrong passwords, record type changes, stale deletions, invalid expiry values, full card numbers, non-ASCII digits and prohibited text in labels.
- Keep the digits, expiry and issuer out of search when a nickname is present. Confirm deletion across a subsequent reopen.

For the interactive check, add a fictional reference, change a field after confirming and verify that confirmation resets. Search for the nickname, reopen the record, check password masking and lock while the editor is open. Reopen the vault and verify the search and editor are clear. Repeat with a blank nickname. These UI checks are pending.

## Work update for 2026-12-27 – Native mobile record checks

Android and Swift check new notes, credentials, identity cards and payment references before encryption. The read path retains the original V1 schema validation so users can open older records for correction. Android validates and seals a private copy of the supplied bytes, then clears the copy.

The write checks reject plausible card numbers and labeled payment secrets in text, including credential recovery code entries. Payment labels cannot contain numbers. Identity descriptions allow up to four digits per field. Identifier suffixes require four ASCII digits when present, and expiry cannot precede issue. Identity and payment attachments are disabled. Detection cannot reliably classify unlabeled short codes, images or values split across fields.

The initial shared mobile runner supplied 22 synthetic cases to both native implementations. The host JVM passed all 22 cases, including allowed encrypted round trips, schema-valid records that are readable but blocked on write, and malformed payment references. Run `node tests/security/verify-native.cjs` from `apps/mobile` with the [documented dependencies](../../apps/mobile/README.md). The expanded suite now has 32 cases. Swift execution and device testing remain pending.

## Mobile note editor

The standalone React Native NoteEditor requires a nonblank title and body, matching Windows. It passes a plaintext V1 document string to the save callback. The title is trimmed and body whitespace is preserved. The editor test and native runner share an additional example in apps/mobile/tests/security/note.json.

Editing either field or failing to save resets payment confirmation. Use a new VaultSession per unlock and a fresh editorKey for each opening. Calling session.lock() marks the session inactive immediately and unmounts the form. Clear any parent draft too. The session rejects concurrent saves and late success responses. It cannot undo a native write. The native writer must validate the handle at commit and invalidate it on lock. Only tests supply a writer today. The preview does not mount this component. Native storage integration and device checks remain pending.

## Android encrypted note creation

The Java NoteWriter creates a new object and revision on every save. Use it only for new fictional notes. Native code must supply an unlocked root and an app-private no-backup directory. The writer owns a copy of the root and clears that copy on close. A fresh opaque handle identifies each session. A lock during file I/O prevents the final rename. A crash may leave an encrypted .pending file.

The JVM suite writes the mobile fixture to a temporary directory, reopens the ciphertext with the expected identifiers and checks rejected content, fresh IDs and stale handles. This is a standalone blob writer. The debug SQLCipher vault does not import these standalone files.

## Remaining work

- Exercise the WinUI search, confirmation reset and lock behavior interactively.
- Exercise the credential prompt, password masking and lock during pending reauthentication in WinUI.
- Verify payment-reference entry, expiry selectors, reveal and lock behavior interactively.
- Verify the mobile editors and native write controls against encrypted storage on Apple and Android devices. Keep file imports and OCR disabled until their content checks and parser review are complete.
- Complete PM-01 and PM-02 across supported platforms, test encrypted record creation, editing, deletion and search, and obtain privacy and data-policy approval.
