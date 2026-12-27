# Phase 3 – Core records

This phase follows P3 in the [security architecture](../architecture/Project-Wallet-Security-Architecture-Specification.md). [Phase 2](Phase-2-Local-Secure-Vault.md) still has open release and recovery checks. Use fictional data only.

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

## Remaining work

- Exercise the WinUI search, confirmation reset and lock behavior interactively.
- Exercise the credential prompt, password masking and lock during pending reauthentication in WinUI.
- Verify payment-reference entry, expiry selectors, reveal and lock behavior interactively.
- Apply equivalent controls to native mobile writes. Keep file imports and OCR disabled until their content checks and parser review are complete.
- Complete PM-01 and PM-02 across supported platforms, test encrypted record creation, editing, deletion and search, and obtain privacy and data-policy approval.
