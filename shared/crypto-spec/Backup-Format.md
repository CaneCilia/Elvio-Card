# Proposed WLT1 offline backup format

Draft for independent review under sections 8 and 14 of the [architecture](../../Docs/architecture/Project-Wallet-Security-Architecture-Specification.md). Export and import remain disabled. The scope is a single offline vault with one epoch and no roster. Reject synchronized vaults, multi-parent histories and unknown versions. Never discard unsupported data to fit the format.

## Recovery kit

Generate an independent random 32-byte recovery secret. Use the [recovery wrapper](Key-Management.md) for the same root, vault and epoch as the password wrapper. Present the following ASCII line with literal dots, a lower-case hyphenated UUID and unpadded base64url fields.

```text
WLT1R.<vault_uuid>.<secret>.<check>
```

The proposed check is the first five bytes of SHA-256 over the ASCII prefix through the secret, excluding the final dot. Reject invalid lengths, alternate encodings, extra characters and mismatched vault IDs. The checksum detects typing mistakes only. Authenticate the manifest before trusting a recovered root. Confirm the complete kit by re-entry before enrollment completes. Keep the kit separate from the archive. Never log it or copy it automatically.

## Container

Use canonical WLT1 JSON, strict UTF-8 and unpadded base64url. Reject duplicate keys, unknown fields, noncanonical bytes and out-of-range integers before use. Every frame is a four-byte unsigned big-endian byte length followed by exactly that many bytes. The file starts with ASCII `WLT1B` and byte 0x01. Follow with one header frame, one sealed manifest frame and the ordered envelope frames. Require exact EOF. No compression, paths, extensions or padding.

Proposed limits are 8 KiB for the header, 16 MiB for the sealed manifest, 1,400,000 bytes per envelope, 65,536 envelopes and 2 GiB overall. Check lengths against both the remaining input and the limits before allocation. Apply the stricter underlying record and attachment limits too.

The header is the following array. Generate a fresh UUIDv4 and 12-byte random nonce for each export. Both wrappers are full canonical wrapper objects with distinct IDs. Require the exact suite and KDF profiles before any derivation. Bind both wrappers to the header vault and epoch.

```text
["Wallet/WLT1/backup",1,vault_id,epoch,backup_id,nonce,password_wrapper,recovery_wrapper]
```

Use HKDF-SHA-256 with the epoch root, network-order vault UUID salt and the canonical context below to derive a 32-byte manifest key. Encrypt with AES-256-GCM using the header nonce. AAD is the six-byte file prefix followed by the complete framed header including its length. The sealed manifest frame contains raw ciphertext followed by the 16-byte tag.

```text
["Wallet/WLT1/backup/manifest",epoch,backup_id]
```

The manifest plaintext is the canonical array below. The first two numbers identify the manifest and payload schema versions. The null slot requires absence of any device roster. Each head is an array of object UUID and latest revision UUID, ordered by object UUID, including tombstones. Each entry is an array of frame payload byte length and base64url SHA-256 digest of that payload. Include every retained revision and referenced attachment envelope once. Sort by lower-case object UUID, revision UUID, kind and numeric chunk index with null before zero. Reject duplicate identities.

```text
[1,1,vault_id,epoch,backup_id,null,heads,entries]
```

## Verification and publication

1. Reauthenticate before export. Read one consistent checkpoint-verified snapshot. Write to a new private staging file. Flush and independently reopen and verify it before atomic publication. Preserve the last verified backup on every failure.
2. On import, use the explicitly selected unlock method. Reject header, manifest or identity mismatches without fallback. Check every length, digest, index and AEAD tag. Validate all payloads and [attachment bindings](Encryption-Envelope.md). Reconstruct single-parent histories and compare the exact head set. Reject cycles, orphans, missing parents, forks, duplicate roots and unreferenced frames.
3. Compare available trusted local history. Warn that a valid archive may be old. Require explicit confirmation to import into a separate new vault. Generate fresh keys, IDs and wrappers, remap references and re-encrypt verified live data in private staging. Never resurrect tombstones or replace the source. Reopen and verify the new vault before publishing. Discard staging on failure. Never change cloud membership.
4. Warn that old copies remain accessible with their old credentials. Without the password, kit or another authorized route, the data is unrecoverable.

Review gates include independent test vectors, parser resource bounds, cross-platform atomic publication, recovery after interruption, attachment reference remapping, empty vaults, Unicode, wrong secrets, truncation at every frame boundary, substitutions and rollback warnings.
