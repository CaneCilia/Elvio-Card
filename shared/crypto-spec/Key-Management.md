# WLT1 key wrapper fixtures

Use a fresh independent 32-byte vault root key. The examples wrap the same synthetic root with two distinct inputs. Only the wrapper envelope may persist. The fixture exposes intermediate keys solely for byte comparisons.

## Password

Normalize the passphrase to NFC, retain case and whitespace, then strictly encode UTF-8. Apply the architecture length and denylist rules at enrollment. The fixture deliberately contains a decomposed accent, emoji and surrounding spaces.

Before allocating KDF memory, require the exact Argon2id profile in argon2id.json. Version 19 uses 65536 KiB, three iterations, four lanes, a fresh 16-byte salt and 32-byte output. Use the output as HKDF input. The example salt is fixed for tests only.

## Recovery

Use an independent random 32-byte secret directly as HKDF input. The draft recovery header uses the raw algorithm marker. Recovery kit formatting and checksums remain undecided.

## Shared wrapping procedure

Generate a new wrapper UUID and nonce for every wrap. Derive 32 bytes with HKDF-SHA-256 using the raw vault UUID as salt and one of the following canonical arrays as info.

```text
["Wallet/WLT1/wrap/password", epoch, wrapper_id]
["Wallet/WLT1/wrap/recovery", epoch, wrapper_id]
```

Authenticate the complete canonical wrapper header including kdf, nonce and wrapper_type. Encrypt the raw root key with AES-256-GCM. Store ciphertext and tag separately alongside the header. Reject profile mismatches and authentication failures without fallback. Verify the recovered root against authenticated vault state before unlocking.
