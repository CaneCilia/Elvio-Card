# Wallet shared contracts

Draft JSON Schema Draft 7 contracts for [architecture sections 5 and 10](../../Docs/architecture/Project-Wallet-Security-Architecture-Specification.md). Run npm ci followed by npm test in this directory. Ajv checks formats and rejects unknown schema keywords. These tests use synthetic data.

Select a schema by an explicit allowlist of record types. Map payment_reference to payment-reference.schema.json. Validate decrypted payloads after authentication and before rendering, and validate new records before encryption. Vault describes public metadata only. Checkpoints and signatures require separate verification.

## Decisions for review

- Use lowercase UUIDv4 IDs. References pair an attachment ID with its immutable revision. Allow up to 16 references on identity, ticket and document records only.
- Require an empty attachment_refs array on all other records. Use a neutral title on tombstones. Limit deletion references to two pending conflict review.
- Limit identity identifiers to four trailing digits pending privacy review. Payment expiry years span 2000 through 2199. Expired records can be archived.
- Use record, tombstone, manifest and chunk as provisional envelope kinds. Assume up to 20 chunks of at most 1 MiB each and a 1 MiB ciphertext ceiling per envelope. Confirm these choices before freezing interoperability fixtures.

## Checks outside JSON Schema

Reject duplicate JSON keys before parsing into objects. Bound byte lengths before allocating buffers. Check canonical encoding, decoded lengths, sorted parents, chunk index below count, manifest consistency and authentication in native code. Validate timezone names and date ordering. Enforce QR and OCR limits in UTF-8 bytes. Do not auto-open URLs or barcode content.

Closed field lists cannot detect prohibited values in arbitrary strings or files. Apply the [data handling rules](../../security/threat-model/data-classification.md) separately. Passing schema tests provides no evidence of working encryption or platform enforcement.
