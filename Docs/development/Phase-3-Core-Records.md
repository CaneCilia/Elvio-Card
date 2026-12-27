# Phase 3 – Core records

This phase follows P3 in the [security architecture](../architecture/Project-Wallet-Security-Architecture-Specification.md). [Phase 2](Phase-2-Local-Secure-Vault.md) still has open release and recovery checks. Use fictional data only.

## Windows notes and payment checks

Search filters the titles already loaded into the unlocked notes view. Matching ignores case, trims the query and normalizes Unicode. There is no body search or disk index. Lock clears the search box, title array and result controls.

Before saving a note, the user must confirm that they checked both fields for payment details. Editing either field clears the confirmation. The Windows record writer independently checks document and payment-reference text before encryption. An existing encrypted note remains readable for correction or deletion.

The text check recognizes common labels followed by digits and plausible card numbers using the Luhn check. It also rejects long digit runs. It can reject benign identifiers and miss unlabeled codes, unusual formatting or data split across fields. It does not inspect images. The payment-reference schema separately limits the last four digits to ASCII and forbids attachments and unknown fields.

## Remaining work

- Exercise the WinUI search, confirmation reset and lock behavior interactively.
- Add encrypted credential, identity and payment-reference editors with masked lists, safe search and authenticated reveal where required. The notes vault still accepts only its dedicated document format through the UI.
- Apply equivalent controls to native mobile writes. Keep file imports and OCR disabled until their content checks and parser review are complete.
- Complete PM-01 and PM-02 across supported platforms, test encrypted record creation, editing, deletion and search, and obtain privacy and data-policy approval.
