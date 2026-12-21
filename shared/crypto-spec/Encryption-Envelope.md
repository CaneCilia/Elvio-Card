# WLT1 envelope bytes

Only the envelope object travels as the encrypted payload. The surrounding fixture includes plaintext, key material and intermediate bytes for debugging synthetic examples. Never transmit that fixture structure.

1. Validate the [envelope schema](../contracts/schemas/encrypted-envelope.schema.json), sorted unique parents and bounds. For chunks require a zero-based index below count. Other kinds use null for both chunk fields.
2. Use the epoch root key as HKDF-SHA-256 input, the raw 16 vault UUID bytes as salt and the following canonical JSON array as info. Substitute typed values for placeholders. Output 32 bytes.

```text
["Wallet/WLT1/payload", kind, epoch, object_id, revision_id, chunk_index]
```

3. Remove ciphertext and tag from the envelope. Canonicalize all remaining fields including nonce to obtain AAD. AES-256-GCM uses a fresh 12-byte nonce and separate 16-byte tag. Structured plaintext is canonical JSON. Chunks contain raw bytes. Each edit gets a fresh revision UUID. Retry only with identical sealed bytes.
4. Hash the complete canonical envelope with SHA-256 and base64url encode the digest. Sign the following canonical array with ECDSA P-256 and SHA-256 once. The signature is 32-byte big-endian r followed by 32-byte big-endian s. The sample public key uses DER SubjectPublicKeyInfo.

```text
["Wallet/WLT1/revision", vault_id, epoch, device_id, digest]
```

Verify the authorized device and signature before accepting remote data. Never expose unauthenticated plaintext. A fixture public key demonstrates signature verification only.

## Attachments

The encrypted manifest binds filename, mime, byte_length, chunk_count and hashes. Each hashes entry is the digest of a complete canonical chunk envelope in index order. Match vault, epoch, object and revision to the authenticated manifest and the expected record reference. Verify all tags, counts, lengths and ordered hashes before rendering. The tiny two-part example tests framing only. Enforce 1 MiB per chunk and 20 MiB per file separately.
