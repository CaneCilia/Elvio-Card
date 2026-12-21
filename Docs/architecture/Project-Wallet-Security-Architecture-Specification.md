# Project Wallet — Security Architecture Specification

| Document field | Value |
|---|---|
| Document ID | WAL-SEC-001 |
| Version | 0.1.0 |
| Date | 21 December 2026 |
| Status | Proposed architecture — security review required |
| Product | Project Wallet |
| Target release | V1 |
| Mobile | React Native + TypeScript (Android / iOS) |
| Desktop | WinUI 3 + C# / .NET (Windows) |
| Architecture | Local-first; optional client-side encrypted Supabase synchronization |
| Intended audience | Product owner, developers, security reviewers, QA and infrastructure maintainers |

> This document is a design and implementation contract, not an assertion of security, compliance or audit completion. MUST and MUST NOT indicate mandatory release requirements; SHOULD indicates a default that requires a documented exception. Use synthetic records until the relevant release gates are met.

## 1. Purpose and scope

Wallet is a personal digital vault for website/application credentials, identity records, limited payment card references, travel tickets, movie/event passes and private documents. Users must be able to create, view, search, edit, delete and export records offline after unlocking the vault. An account and internet connection are optional until cloud synchronization is enabled.

### 1.1 V1 features

| Module | Permitted data or function |
|---|---|
| Credentials | Service name, username, password, URL, notes and account recovery codes (not payment authentication codes) |
| Payment card references | Issuer, card network, nickname, cardholder name, last four digits and expiration month/year |
| Identity | Passport, driving licence, PAN, employee ID and other permitted identity records; masked Aadhaar references preferred, full Aadhaar handling deferred pending review |
| Tickets | Flight, train, bus, cinema, event and other static passes; original PDF or image, booking reference, issuer, date, location, seat, original QR/barcode |
| Documents | Supported PDFs and images; no active documents, scripts or executable formats |
| Ticket import | PDF upload, image upload, OS share-to-Wallet, QR/barcode scanning and on-device OCR |
| Vault | Master passphrase, optional biometric/device-bound unlock, encrypted local storage, search, encrypted export/import, automatic locking |
| Optional sync | Single-user multi-device encrypted replication, explicitly authorized devices and encrypted backup/recovery |

### 1.2 Explicit exclusions

- Full payment card numbers (PAN), CVV/CVC/CID, ATM/UPI/payment PINs, payment OTPs, magnetic track and chip authentication data.
- Payment card photographs, scans, attachments, free-form payment notes and card OCR in the payment module. Exclusion also applies to intentionally importing these data into generic records.
- Payment processing, wallet balances, fund transfer, bank account linking, card token provisioning, autofill/browser extension and credential sharing.
- Live ticket purchases, cancellations, booking-platform APIs, email import, PKPASS, dynamic barcode synchronization and issuer integrations.
- Server-side OCR, cloud AI analysis of vault contents, advertising SDKs, plaintext analytics and plaintext cloud backups.
- Shared/team vaults, enterprise recovery administrators and browser-based vault access.

No payment authorization will occur in V1. The payment form MUST use an allowlisted schema and accept only four ASCII digits in the card reference field. General notes and documents cannot be perfectly classified; warnings, confirmation, local detection of plausible PANs (e.g. digit length plus Luhn) and rejection/redaction controls MUST prevent known prohibited content from being committed or synced. Detection is best-effort; an image or unlabeled secret can evade it. V1 MUST NOT claim that arbitrary user attachments are guaranteed free of these data. Disable generic document uploads for production if this residual risk is unacceptable.

## 2. Objectives, requirements and boundaries

| ID | Security objective |
|---|---|
| SEC-01 | Confidentiality: encrypt all sensitive persisted data before writing to disk or network |
| SEC-02 | Integrity: authenticate ciphertext and bind it to its intended vault, object and revision |
| SEC-03 | Isolation: no other app user can access a user's vault through any backend or storage interface |
| SEC-04 | Offline availability: cloud failures cannot prevent local master-passphrase unlock |
| SEC-05 | Key separation: account sessions are not decryption keys; device grants cannot bypass cryptographic unlock |
| SEC-06 | Controlled enrollment and recovery: no silent access via account reset or email takeover |
| SEC-07 | Privacy: minimize metadata, permissions, telemetry and plaintext exposure |
| SEC-08 | Safe ingestion: treat tickets, files, QR strings and OCR output as untrusted input |
| SEC-09 | Verifiability: cross-platform cryptographic compatibility, automated security tests and independent review |
| SEC-10 | Lifecycle: explicit backup, deletion, migration, compromise response and supported-version policy |

### Trust assumptions and non-guarantees

Wallet protects data at rest and in transit when the device, implementation and master passphrase have not been compromised. It cannot guarantee secrecy while malware, an administrator/root attacker, accessibility abuse, screen recording, debugging or a malicious OS controls an unlocked device. Encryption does not stop a cloud provider from observing account identifiers, object counts, approximate sizes, access times or traffic patterns, deleting data, denying service or attempting rollback. Physical security and OS updates remain necessary. A saved ticket may not be a valid ticket; rotating or issuer-authenticated barcodes require the issuer's original service.

## 3. Architecture and trust boundaries

```mermaid
flowchart TD
    U[User]
    subgraph D[Trusted user device while unlocked]
      UI[React Native or WinUI 3 UI]
      V[Native vault and crypto service]
      OS[OS key protection and authentication]
      DB[(Encrypted SQLite + encrypted file blobs)]
      I[Local import and isolated parsing]
      S[Ciphertext sync worker]
      UI --> V
      V --> OS
      V --> DB
      I --> V
      DB --> S
    end
    U --> UI
    subgraph C[Optional untrusted-for-confidentiality cloud]
      A[Supabase Auth]
      API[Authorization and sync API]
      P[(PostgreSQL encrypted envelopes)]
      B[(Private Storage encrypted blobs)]
      API --> P
      API --> B
    end
    S <-->|TLS; ciphertext and minimal metadata| API
    S <-->|Account and device authentication| A
```

**Boundary B1:** UI to native vault: return only necessary plaintext for the current screen; keys never cross into React Native JS state. **B2:** app to OS keystore: explicit user authorization and device-bound wrappers. **B3:** import pipeline: untrusted bytes; no script execution or automatic navigation. **B4:** network: TLS, account authentication, device proof and per-vault authorization. **B5:** cloud: ciphertext only for vault contents, no plaintext key, password, OCR, thumbnail or search index. **B6:** export: recipient-controlled location after deliberate confirmation.

### 3.1 Component responsibilities

| Component | Responsibilities |
|---|---|
| Mobile UI | React Native TypeScript, navigation, presentation, validated forms; no persisted secrets in JS |
| Mobile secure runtime | Native Swift/Kotlin or vetted native bindings for CSPRNG, Argon2id, AEAD, file encryption, keychain/keystore, SQLCipher |
| Windows UI | WinUI 3, C#, MVVM; sensitive view models transient, no roaming preferences containing secrets |
| Windows secure runtime | .NET cryptography, vetted Argon2id and SQLCipher bindings, OS key protection, Windows Hello-backed key operations where available |
| Sync service | Ciphertext transport, device proof, authorization, version checks, quotas, manifest and object validation; no decryption |
| Storage | SQLCipher local database; encrypted blobs in app-private directory; optional Postgres plus private cloud bucket |
| Shared contract | Language-neutral JSON schemas, binary formats, test fixtures and error codes; no assumption of direct TS/C# code sharing |

Use cryptographic implementations with a maintenance/security history and supported platform builds. Smoke-test all chosen packages on the actual Android, iOS and Windows targets before locking dependency versions. Do not implement AES, Argon2, HKDF, signing or password hashing primitives yourself.

## 4. Threat model

Use STRIDE (spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege) plus privacy and supply-chain abuse. Revisit on new device enrollment, file parser changes, sync changes and every release.

| ID | Threat / attacker | Impact / priority | Controls | Residual risk |
|---|---|---|---|---|
| T01 | Stolen locked device or copied database | Critical | SQLCipher, encrypted envelopes, device-bound wrapper, passphrase KDF, auto-lock | Weak passphrase; OS bypass |
| T02 | Database/storage breach or malicious cloud insider | Critical | Client encryption, key isolation, opaque IDs, private bucket | Offline guessing, metadata and availability |
| T03 | Account takeover or malicious enrollment | Critical | MFA where supported, device key proof, existing-device approval or recovery, no key in email reset | Social engineering; compromised authorized device |
| T04 | Cross-account object access / IDOR | Critical | Owner and active-device checks, grants, RLS, storage policies, negative tests | Policy/implementation bugs |
| T05 | Envelope tampering, nonce reuse, record swapping | Critical | AES-GCM, derived one-use payload keys, AAD, strict parsers, interop tests | Library bugs; random collisions |
| T06 | Replay, stale sync, malicious rollback or deletion | High | Signed revisions, CAS, revision ancestry, local checkpoint, conflict UI, independent backups | Fresh device cannot independently establish latest state without trusted checkpoint |
| T07 | Malicious PDF, image or crafted QR | High | Format verification, size/page/pixel limits, isolated renderer, no external actions, fuzzing | Parser zero-days |
| T08 | Memory/clipboard/screenshot/accessibility leakage | High | Transient plaintext, no debug logs, lock/mask, OS restrictions, controlled copy | Compromised OS and external cameras |
| T09 | Backup/recovery theft or loss | Critical | Strong random recovery secret, encrypted backup, recovery confirmation, rotation procedure | Lost all secrets means irrecoverable vault |
| T10 | Dependency/build/update compromise | Critical | Signed distribution, locked dependencies, provenance, SBOM, scanning, reviewed CI | Trusted upstream or signing compromise |
| T11 | Denial of service / malicious resource parameters | High | KDF bounds, file quotas, rate limits, cancellation, local operation | Cloud outages and device exhaustion |
| T12 | Insider/admin misuse, logging or analytics leaks | High | Least privilege, no content analytics, secret-free diagnostics, audit access | Metadata exposure |
| T13 | Payment secrets in generic content | High | Strict module schema, no payment attachments, warnings/local detection | Unstructured content cannot be perfectly detected |
| T14 | Device revoked after copying vault keys | Critical | Revoke transport credentials and rekey current data | Previous copies cannot be remotely erased |
| T15 | Data corruption, interrupted migration, clock manipulation | High | Transactions, verified backups, monotonic revision checks, atomic writes | Multiple simultaneous failures |

Threat register MUST record owner, mitigation evidence, test IDs, residual risk and signed acceptance. Critical/high findings block production unless resolved; do not waive a fundamental confidentiality or authorization failure.

## 5. Cryptographic protocol — WLT1 (proposed; review before implementation)

This section defines an interoperable starting profile. Use byte-level test fixtures and independent review before accepting real data. No algorithm negotiation or silent downgrade.

### 5.1 Primitive profile

| Purpose | V1 choice |
|---|---|
| Randomness | OS CSPRNG only; fail closed |
| Vault root key (VRK) | 32 independently random bytes |
| Passphrase KDF | Argon2id v=19; 64 MiB (65536 KiB), t=3, p=4, salt=16 random bytes, output=32 bytes |
| Key separation | HKDF-SHA-256 (RFC 5869), distinct context labels |
| Record and chunk AEAD | AES-256-GCM; 12-byte nonce; 16-byte authentication tag |
| Digest | SHA-256 for ciphertext manifests/checkpoints, not plaintext deduplication |
| Device signing | ECDSA P-256 with SHA-256, IEEE P1363 fixed 64-byte r\|s encoding; platform-protected private key |
| Encoding | UTF-8; base64url without padding for binary fields; UUIDs in lowercase canonical text |
| Canonical structured data | RFC 8785 JSON Canonicalization Scheme (JCS), no duplicate keys or floats in protocol fields |

Argon2id parameters follow the memory-constrained profile in RFC 9106 [R1]. Benchmark low-memory supported phones and Windows devices; propose an unlock target of 0.5–2 seconds on minimum supported hardware, without silently weakening the KDF. Additional parameter profiles require a protocol revision and review. The passphrase is NFC-normalized, then strict UTF-8 encoded; preserve case and whitespace, reject invalid Unicode, never trim or silently truncate. Cap at 1024 UTF-8 bytes, require at least 15 Unicode characters and encourage a long unique passphrase. Use a bundled common-password denylist without transmitting user input.

### 5.2 Key hierarchy

```text
Master passphrase --Argon2id(salt, profile)--> password wrapping key
Random recovery secret --HKDF(context)-----> recovery wrapping key
OS-protected device key -------------------> optional local quick-unlock wrapper
                         | unwrap authenticated copies of VRK
                         v
                  Random VRK (epoch n)
                         | HKDF(domain separation)
                         +--> one-use record revision key
                         +--> one-use attachment chunk key
                         +--> optional manifest authentication key
                         +--> encrypted backup metadata key
                         +--> vault key-envelope protection domains
Random device-local database key --> SQLCipher (not shared or synced)
Device signing key --> authorization proofs and signed revisions
```

A local encrypted database key is independently generated and protected by the OS, with an optional passphrase-gated local wrapper under a distinct context. Opening SQLCipher alone is not equivalent to vault unlock: record ciphertext remains independently encrypted. Never reuse a database, encryption, signing or wrapping key for another purpose. Root key remains native-only while unlocked; clear references and wipe mutable buffers best-effort on lock, since runtimes/OS cannot promise complete memory erasure.

### 5.3 Payload envelope and domain separation

Every record create/edit gets a fresh random revision UUID; every file import gets a fresh random attachment UUID. Never modify authenticated objects in place. Header fields below are public protocol metadata, not titles, categories or filenames.

```json
{
  "v": 1,
  "suite": "WLT1-A256GCM-HKDF-SHA256",
  "vault_id": "00000000-0000-4000-8000-000000000001",
  "epoch": 1,
  "kind": "record",
  "object_id": "00000000-0000-4000-8000-000000000002",
  "revision_id": "00000000-0000-4000-8000-000000000003",
  "parent_ids": [],
  "chunk_index": null,
  "chunk_count": null,
  "nonce": "<12 random bytes encoded base64url>",
  "ciphertext": "<base64url ciphertext>",
  "tag": "<16 bytes encoded base64url>"
}
```

1. Construct header H from all fields except ciphertext and tag. Validate version, enum, canonical UUIDs, safe unsigned integers, sorted unique parent_ids (max two in V1), lengths and type-specific constraints. Record chunk fields are null; attachment chunk count/index are required and bounded.
2. Derive a 32-byte payload key using HKDF-SHA-256 with IKM=VRK of the specified epoch, salt=16 raw bytes decoded from vault_id UUID (RFC 9562 network byte order), info=JCS UTF-8 of the array ["Wallet/WLT1/payload", kind, epoch, object_id, revision_id, chunk_index]. Separate object/revision/chunk identities create distinct encryption keys.
3. Use a new independent random 12-byte nonce and AES-256-GCM with AAD=JCS UTF-8(H). Encrypt UTF-8 canonical JSON for record/manifest/tombstone payloads; raw bytes for file chunks. Keep tag separate. Reject authentication failure before exposing plaintext.
4. Serialize the envelope canonically. For upload retries reuse the exact immutable byte envelope. Never re-encrypt content under a previously committed revision/chunk identity; regenerate IDs for replacements (including abort/retry before commit if encryption state is uncertain).
5. Sign the canonical envelope digest and associated revision metadata using the enrolled device signing key, with a fixed protocol domain and canonical signature format. The signature input is JCS UTF-8 of ["Wallet/WLT1/revision", vault_id, epoch, device_id, SHA-256(JCS envelope) as base64url]. Verify device membership and signature before accepting any remotely obtained envelope. Use native signing APIs with SHA-256 exactly once over these input bytes (not accidental double hashing).

Nonce uniqueness is mandatory [R2]. Unique per-object/revision derived keys reduce shared-key nonce risk; fresh IDs and nonces still MUST be generated by the OS CSPRNG. Never use a timestamp or resettable counter as the only source of nonce uniqueness. Reject duplicate identity with different ciphertext. No unauthenticated decryption fallback. Unknown fields/version must fail closed or be preserved without interpretation by a compatible migration.

### 5.4 Root key wrapping

- Each password-wrapper creation generates a fresh 16-byte Argon2 salt and 12-byte nonce. Derive the KDF key from the passphrase, then derive wrap key with HKDF-SHA-256 (IKM=KDF output, salt=vault UUID bytes, info=JCS ["Wallet/WLT1/wrap/password", epoch, wrapper_id]). wrapper_id is fresh UUID. Encrypt raw 32-byte VRK using AES-GCM and canonical AAD containing v, suite, vault_id, epoch, wrapper_id, wrapper_type, KDF algorithm/version/profile/salt and nonce. Persist only header, wrapped key and tag.
- Recovery wrappers use independently generated 32-byte recovery secrets, no password KDF; HKDF with salt=vault UUID bytes and info=JCS ["Wallet/WLT1/wrap/recovery", epoch, wrapper_id]. Use separate wrapper IDs and nonce, authenticate same header format with recovery-specific KDF marker. Encode recovery secret as base64url with explicit format/version and vault ID; include a short checksum strictly for typo detection, not authentication.
- Password wrapper is the offline unlock route and may be synced as ciphertext, never via plaintext. This deliberately permits offline guessing by someone who steals the wrapper: strong passphrases and Argon2 are essential.
- Reject unknown KDF parameters before allocating memory; WLT1 supports exactly the approved profile. Never persist a separate fast password hash/verifier. Successful AEAD unwrap plus authenticated vault verification establishes correctness.
- Device wrapper is platform-specific and stored only locally. It binds to app, OS user, device and vault epoch; it must be gated by OS-protected cryptographic operations, not merely a Boolean biometric callback. If that cannot be demonstrated, disable quick unlock.

### 5.5 Attachments

Use 1 MiB maximum plaintext chunks, a fresh random attachment ID, immutable revision ID, and chunk keys with distinct chunk indices under the payload profile. Encrypted manifest includes original sanitized filename, MIME, byte length, chunk count and ordered SHA-256 hashes of canonical ciphertext envelopes; record payload references the exact manifest/object IDs. AAD binds every chunk to vault, epoch, attachment, revision and position. Validate expected count, total size, order, tags and hashes; reject missing, reordered, duplicated or substituted chunks. No partial file is released to a viewer before complete verification. Assemble only within protected renderer memory or restricted ephemeral storage with explicit cleanup. Use no plaintext thumbnails, cloud object titles or content-based deduplication.

## 6. Authentication and local vault lifecycle

### 6.1 Separation of concerns

| Mechanism | What it proves | Does NOT prove |
|---|---|---|
| Master passphrase | Ability to unwrap the vault root key | Cloud account ownership |
| OS biometric/device-bound key | Authorized local use of quick-unlock wrapper | Ownership of a remote vault |
| Supabase Auth session | Account identity for remote requests | Ability to decrypt records |
| Device signing proof + approved roster | Authorized transport/sync device | Knowledge of the master passphrase |

Local-first signup is create vault -> choose passphrase -> initialize encrypted storage -> confirm recovery choice -> lock/unlock self-test. No account required. Cloud opt-in creates/link account separately, confirms data upload scope, then enrolls first device. Never reuse the master passphrase as the Supabase account password. Prefer phishing-resistant account authentication if supported by the validated integration; otherwise use separate strong credentials and TOTP MFA. Account OTPs are ephemeral and are not stored in the vault.

### 6.2 Vault state machine

UNINITIALIZED -> LOCKED -> UNLOCKING -> UNLOCKED -> LOCKING -> LOCKED.
RECOVERY and MIGRATING are exclusive, separately confirmed states; failures return to LOCKED without data deletion. A valid account token never triggers automatic vault unlock.

- Default inactivity timeout: 2 minutes; lock immediately on device/session lock, app exit, sleep, user switch and mobile backgrounding. Reauth for master-password change, recovery secret display, archive export, enrollment and sensitive reveal. Allow shorter policies; longer policies require explicit user choice with warnings.
- Use escalating local delay after failed attempts; no automatic destructive wipe. Copying ciphertext bypasses UI rate limits; do not market them as offline brute-force protection.
- Cancel sensitive views/imports, clear screen and search caches, close decrypted database/session handles, dispose root/decrypted buffers and revoke temporary file access on lock.
- Clipboard copy is explicit; mark sensitive on supported platforms and attempt to clear only if clipboard still contains the value after 30 seconds. Warn that clipboard managers or OS history may retain it. Mask secrets by default; never put them in notifications or task switcher previews.
- Do not disable assistive technology globally; minimize exposure of masked values to accessibility trees and require explicit reveal.

### 6.3 Platform controls

| Target | Required approach |
|---|---|
| Android | Android Keystore with user-authentication-bound key; hardware-backed where supported; BiometricPrompt cryptographic flow; invalidate local wrapper on relevant enrollment changes; secure-window flags where available |
| iOS | Keychain with device-only accessibility and user-presence/current-biometry access control as appropriate; LocalAuthentication/Crypto integration; protect app switcher contents; disable sensitive backup paths |
| Windows | Per-user DPAPI for device-local protection where appropriate, TPM-backed keys / Windows Hello protected operation where supported and validated; desktop app must not treat UserConsentVerifier alone as a cryptographic binding; no quick unlock if binding unavailable |
| All | Device security status check and warnings, supported OS policy, no root/jailbreak bypass promises; plaintext excluded from OS backups, roaming profiles and diagnostic bundles; signed release builds |

## 7. Device authorization, synchronization and rollback

Sync is optional and disabled by default. Local functionality and encrypted export MUST work without any account. Do not deploy cloud sync until the local security gates and additional sync gates pass.

### 7.1 Enrollment and device roster

Each device generates a unique ID and an OS-protected P-256 signing key pair. Store public key and status only in backend; private signing key never leaves platform protection. Initial cloud enrollment occurs on the already-unlocked local vault after recent account MFA and master-passphrase verification.

For a new device:

1. Authenticate the cloud account with recent MFA. Generate device key pair and create expiring pending request.
2. Display a fingerprint of public key + request ID as a QR or human-verifiable code. Existing unlocked device independently compares it with the prospective device and confirms the request. Do not approve from email notification alone.
3. Existing trusted device signs a roster update (domain-separated canonical vault ID, previous roster hash, monotonically increasing roster version, operation, device ID, public key, request nonce). It requires recent master-passphrase verification. Server validates signature, previous roster, request expiry and one-time challenge; atomically commits.
4. New device validates the roster chain and fingerprint, receives ciphertext and password wrapper, and requires the master passphrase locally. An approved device does not become unlocked merely by approval. No key transfer over email, push notifications or QR.
5. Sign a fresh server challenge for device proof. Bind signed proof to account, vault, device, HTTP method/path, body digest, nonce and expiry. Replay cache and short expiry are enforced server-side. Pending devices can access only their own pending status and public enrollment data, not blobs/wrappers.

Pin the first trusted roster/genesis on existing devices. For recovery without an existing trusted device establish a new trust anchor via authenticated recovery backup and recent account authentication; see section 8. A malicious server can fork a roster or omit updates; trusted local checkpoints and independent backups detect some but not all cases. Do not claim perfect freshness on a brand-new device.

### 7.2 Access design

Use Edge Functions or a dedicated sync gateway for device proof and roster updates. Supabase user JWT alone does not prove an authorized device. Direct client access to sensitive sync tables and bucket MUST be denied unless equivalent device-aware controls are enforced. Recommended V1: gateway verifies JWT using trusted configuration, verifies one-time device proof and active roster membership, scopes every query to authenticated owner/vault, then accesses private data via least-privilege backend role. If a Supabase service credential is used, it can bypass RLS and MUST stay server-side; gateway checks and cross-user tests are mandatory. Use RLS as defense in depth for any direct authenticated paths, never as substitute for API authorization [R5, R6].

### 7.3 Synchronization algorithm

- Persist ciphertext revisions and retry outbox atomically with local edits.
- Push immutable envelope and signature; compare-and-swap expected head transactionally. Identical request replay is idempotent; conflicting ID/hash is rejected.
- Attachments upload to opaque unique non-overwritable object paths, stage them first, verify encrypted manifest metadata and completeness, then commit a record referencing the manifest; garbage-collect orphan uploads after a documented grace period.
- Pull signed revisions and roster changes since durable server cursor; verify signature, epoch, object identity, ancestry and AEAD before applying; cursor is only a transport hint, not a trust proof.
- Keep highest locally accepted signed head/roster hashes and epoch. Reject regressions; report forks or missing ancestors and quarantine suspicious revisions. Keep encrypted tombstones so offline devices cannot silently resurrect deleted records.
- When two edits share a parent, preserve both as conflict branches; no silent last-write-wins on credentials. User chooses/merges while unlocked and emits new revision with both parents. Deletions versus edits require review. Timestamp is display-only, not freshness authorization.
- Each approved device should acknowledge processed tombstones; purge old revisions/blob references only under explicit retention policy. Retain trusted checkpoints needed for rollback detection (or compact with signed checkpoint after review).
- Rate-limit requests by account/device; quota storage, envelope size and batch size. Handle offline queue, disconnects and retries with exponential backoff. TLS 1.2+ with normal certificate validation, prefer TLS 1.3. No invalid-certificate bypass. Redact headers/tokens from logs.

### 7.4 Revocation and key rotation

Revocation stops future sync for the device: signed roster revocation, revoke relevant sessions, invalidate challenges, reject stale device proofs and remove access to new objects. A previously authorized device might already hold VRK, ciphertext and plaintext. Revocation alone does not restore confidentiality.

For lost/compromised devices, authorize surviving devices, generate a new random VRK and increment epoch. Re-wrap new VRK using current/new passphrase and renewed recovery secret, re-encrypt current live data under new revision IDs, publish signed epoch-change manifest atomically, reject old epoch writes after transition and remove old active wrappers. Surviving devices must reauthenticate and obtain new wrapper; revoke old local quick-unlock wrappers. Offline devices must resync before writing. Preserve data across interrupted rotation using staged ciphertext and resumable journal; verify migration before pruning. Old backups or previously downloaded data remain decryptable with old keys. Explicitly warn users to revoke affected website credentials, and replace exposed identifiers as appropriate.

## 8. Recovery, backups and deletion

### 8.1 Recovery options and consequences

- User is offered an offline recovery kit at vault creation and must confirm understanding by re-entering selected/full recovery secret using safe UI. Kit contains vault ID, recovery secret and format instructions; never auto-upload it or include it beside encrypted backup without warning.
- Export a portable encrypted backup containing authenticated manifest, required root wrappers, encrypted revisions/blobs, roster/checkpoint state, schema/crypto versions and integrity metadata. No plaintext export in V1. Write atomically, verify by parsing and authenticated checks before success, and encourage separate safe offline copies.
- Restore by reading validated backup, checking manifest and object integrity, unlocking via passphrase or recovery wrapper, and restoring into isolated staging. Require user confirmation before replacing an existing vault. Never blindly accept an older cloud snapshot as newest: compare known checkpoints, warn on possible rollback, keep a second copy until inspected.
- Account password reset or MFA reset restores account access only, not vault access. Support cannot decrypt user data. Loss of passphrase, recovery secret and all authorized unlock routes makes data unrecoverable.
- Lost passphrase with surviving unlocked device: require supported OS-bound cryptographic authentication and explicit recovery policy (or recovery secret); do not add an unauthenticated reset. If no suitable fallback is verified, require recovery secret.
- New-device recovery without a trusted device: recent verified account access plus recovery secret and authenticated backup/checkpoint; validate VRK through recovery wrapper and signed snapshot. Reconstruct roster in a recovery mode, notify existing devices, revoke existing transport grants, rotate root key and recovery secret on recovered device. Server-side recovery procedure must not expose ciphertext to unauthorized users or construct trust from unverified roster data. If a trustworthy snapshot is unavailable, restore only available authenticated records as a new separate vault after prominent freshness warning; no silent roster takeover.

### 8.2 Password change, backup protection and retention

Changing an uncompromised passphrase re-wraps VRK with fresh salt, ID, nonce and password wrapper; does not require re-encrypting all records. Remove old active wrappers and invalidate quick-unlock wrappers as needed. Suspected old wrapper/key exposure requires full epoch rotation because older backups may still work with the old passphrase.

Proposed V1 retention: local deletions immediate from active view; encrypted tombstones and orphan objects retained up to configurable 30 days (or longer if needed for offline conflict safety, disclosed). Backups owned by the user follow user retention. Cloud backup retention depends on actual provider plan and deletion behavior; document verified values before launch. Account deletion revokes devices, removes current cloud records, objects and wrappers, schedules provider backup expiry and presents confirmation. Do not promise forensic erasure of SSDs, OS copies, logs or third-party backups. Offer local cryptographic erasure of wrappers and database keys plus app file deletion; deletion is irreversible if remaining recovery material is also destroyed.

## 9. Ticket and document import security

| Input method | Implementation requirement |
|---|---|
| PDF upload | OS picker; validate actual format, page count and bytes; hardened non-scriptable viewer |
| Image upload | OS picker; inspect decoded dimensions and format; strip unnecessary metadata from generated previews; preserve original privately if safe |
| Share to Wallet | Android share intents / iOS share extension; Windows app sharing/file association where feasible; validate type and source URI, explicit user confirmation, encrypted staging |
| QR/barcode scan | On-device camera or selected image; payload as inert data; no automatic browsing, commands, payments or login |
| OCR | On-device text recognition only; no cloud OCR/API; user reviews and corrects extracted fields |

Pipeline: consent/source selection -> bounded quarantine -> signature/type validation -> isolated decode/render -> local QR/OCR extraction -> category and prohibited-data checks -> user review -> authenticated encryption -> atomic commit -> cleanup. Unrecognized QR values are opaque strings. For existing static codes, retain original file or verified decoded format and exact value; do not fabricate issuer codes. Label imported passes as user-stored copies, not verified or guaranteed valid. Original provider may be required for dynamic codes.

### Import constraints (initial engineering defaults)

- Allow PDF, PNG, JPEG only; add formats after security review. Reject archives, SVG, executable content, unsupported encrypted/password-locked PDFs and unexpected MIME/magic-byte combinations. Disable scripts, external resource access, launch actions, embedded attachments and interactive forms in rendering. Prefer isolated lower-privilege renderer; if platform implementation cannot adequately isolate unsafe PDFs, defer PDF support for that target.
- Max file 20 MiB, PDF 100 pages, image 25 megapixels, QR payload 4 KiB, OCR extracted text 128 KiB; reject/degrade safely and allow cancellation. Enforce limits on decoded allocations, not only input length.
- No implicit network access from renderer or QR/OCR. Sanitize display names; use random app-controlled file IDs, prohibit traversal and untrusted filesystem paths. Do not copy external files to unrestricted temp/public folders.
- Share extensions run while vault may be locked. Prefer deferred import after unlock. If OS requires staging, encrypt immediately using a separate device-bound staging key, restrict app-group access, set 24-hour TTL, require explicit unlock/review before vault commit; if safe staging unavailable, reject and ask user to open Wallet.
- Encrypt temporary derivatives or keep them in memory; purge on completion, failure, cancellation, lock and restart. Do not erase original user-managed file; warn that screenshots, downloads and other apps may retain source copies.
- Camera permission only when scanning; use OS file picker rather than broad storage access. QR links show destination and ask before opening through OS; no embedded webview; disallow non-HTTPS links by default.
- Ticket notifications show generic “You have an upcoming ticket” only; date/location/title remain encrypted until unlocked. On-device status calculations are informational.

## 10. Database and file schema

Logical schema; generate platform-specific migrations and review indexes, constraints and transaction boundaries. IDs are randomly generated UUIDs. All record payloads, types, titles, PNRs, issuer, OCR, dates, usernames, passwords, filenames, thumbnails and document fields stay encrypted. Local query/search index is either in-memory while unlocked or protected inside SQLCipher and physically unavailable while locked; V1 prefers in-memory search to reduce persisted plaintext.

### 10.1 Local SQLCipher schema

| Table | Columns (logical types) | Constraints and purpose |
|---|---|---|
| vault_meta | vault_id uuid PK, schema_version int, protocol_version int, epoch int, checkpoint blob | No content metadata. Checkpoint authenticated and validated |
| key_wrappers | wrapper_id uuid PK, vault_id uuid FK, epoch int, kind enum, header blob, encrypted_key blob, tag blob | Wrapper only, no raw key |
| revisions | vault_id uuid, object_id uuid, revision_id uuid, epoch int, envelope blob, signature blob, device_id uuid | PK(vault_id, revision_id), unique immutable identities |
| heads | vault_id uuid, object_id uuid, revision_id uuid | PK(vault_id, object_id, revision_id); multiple conflict heads allowed |
| attachments | attachment_id uuid, revision_id uuid, vault_id uuid, encrypted_manifest blob, state enum | PK(attachment_id, revision_id); no plaintext names |
| attachment_chunks | attachment_id uuid, revision_id uuid, chunk_index int, ciphertext_path text, digest blob | PK(attachment_id, revision_id, chunk_index); opaque local paths |
| device_roster | vault_id uuid, roster_version int, signed_document blob, digest blob | Append-only; validate signature chain |
| sync_outbox | operation_id uuid PK, vault_id uuid, revision_id uuid, status enum, retry_count int | No plaintext payload; reconstruct from encrypted object |
| sync_checkpoint | vault_id uuid PK, cursor text, sealed_checkpoint blob | Detect known rollback; transactional updates |
| security_events | event_id uuid PK, event_type enum, timestamp int, outcome enum | No record identifiers, values, file paths, tokens or passwords |
| migration_journal | migration_id uuid PK, stage enum, progress int | Atomic migration recovery, no plaintext |

Enforce foreign keys, bound BLOB sizes, strict CHECK constraints where feasible and parameterized SQL. Use SQLCipher rather than plain SQLite; disable plaintext journal/temp artifacts or validate encrypted handling in actual build. WAL/SHM, cache, crash dumps and database export must be inspected. Store encrypted files under app-private opaque IDs with safe permissions and atomic rename, never trust a path from user input.

### 10.2 Encrypted record payloads (stored inside AEAD envelope)

Common: payload_schema=1, record_type enum, title, optional created_at/updated_at, archived boolean, fields (type-specific allowlist), attachment_refs. All fields below are confidential.

| Type | Fields |
|---|---|
| credential | service, username, password, url, notes, recovery_codes[] |
| payment_reference | issuer, network, nickname, cardholder_name, last4, expiry_month, expiry_year; no extensions or attachments |
| identity | issuer, document_type, holder, allowed identifier, issued_on, expires_on, attachment_refs |
| ticket | category, issuer, booking_reference, holder, event_start, timezone, origin, destination, venue, seat, barcode_format, barcode_value, attachment_refs, optional extracted_text |
| document | category, title, permitted notes, attachment_refs |
| tombstone | deleted_object_id and deleted_revision_refs; encrypted reason optional |

Schema validator MUST reject unknown sensitive fields, invalid types, unsupported record versions and prohibited payment keys recursively. For payment references define last4 regex ^[0-9]{4}$, expiry_month 1..12, expiry_year bounded, max field lengths and no extras. For ticket category restrict to known enum plus other; validate times without assuming scanner validity. Use dummy sample payloads in tests.

### 10.3 Cloud PostgreSQL schema (optional)

| Table | Columns / keys | Notes |
|---|---|---|
| vaults | vault_id uuid PK, owner_id uuid FK auth.users, active_epoch int, genesis_hash bytea, status enum | Single owner, no vault title |
| devices | vault_id uuid FK, device_id uuid, public_key bytea, state enum, enrolled_at timestamptz, revoked_at timestamptz | PK(vault_id,device_id); verified roster controls status |
| enrollment_requests | request_id uuid PK, vault_id uuid, pending_device_id uuid, public_key bytea, challenge_digest bytea, expires_at timestamptz, status enum | Short expiry; single-use |
| roster_events | vault_id uuid, version bigint, signed_roster bytea, previous_hash bytea, digest bytea | PK(vault_id,version), transactionally append |
| wrapped_keys | vault_id uuid, wrapper_id uuid, epoch int, wrapper_header bytea, ciphertext bytea, tag bytea | PK(vault_id,wrapper_id); never store device wrapper |
| object_revisions | vault_id uuid, object_id uuid, revision_id uuid, epoch int, envelope bytea, device_id uuid, signature bytea, server_seq bigint | PK(vault_id,revision_id); unique server cursor per vault |
| object_heads | vault_id uuid, object_id uuid, revision_id uuid | PK(vault_id,object_id,revision_id); CAS update |
| blob_index | vault_id uuid, attachment_id uuid, revision_id uuid, encrypted_manifest bytea, status enum, byte_count bigint | PK(vault_id,attachment_id,revision_id); opaque |
| device_acks | vault_id uuid, device_id uuid, acknowledged_seq bigint | Tombstone/pruning safety |
| replay_challenges | challenge_digest bytea PK, device_id uuid, expires_at timestamptz, used boolean | Transactional one-time use |
| security_audit | event_id uuid PK, owner_id uuid, device_id uuid nullable, event_type enum, outcome enum, timestamp timestamptz | Minimal operational metadata, limited retention |

Private bucket: wallet-encrypted; object key = opaque owner_id/vault_id/attachment_id/revision_id/chunk_index. No original name or MIME; serve application/octet-stream. No public URLs. Prefer gateway-streamed ciphertext or short-lived single-object signed URLs issued only after active device authorization; signed URLs remain valid until expiry, so keep TTL short. Use upload size quotas and no overwrites. Reconcile database and bucket staging states.

RLS examples below show defense-in-depth ownership checks. They are not stand-alone production migrations. In the recommended gateway-only mode revoke direct grants from anon/authenticated; server role permissions and device-aware API checks must be separately implemented and tested.

```sql
alter table public.vaults enable row level security;
alter table public.object_revisions enable row level security;
revoke all on public.vaults, public.object_revisions from anon, authenticated;
-- Repeat for all exposed wallet tables; no direct bucket policy for normal clients.
-- If an ownership-filtered authenticated read path is later deliberately enabled:
create policy wallet_owner_read on public.vaults
  for select to authenticated using (owner_id = (select auth.uid()));
create policy wallet_revision_owner_read on public.object_revisions
  for select to authenticated using (
    exists (select 1 from public.vaults v
            where v.vault_id = object_revisions.vault_id
              and v.owner_id = (select auth.uid()))
  );
-- These policies alone do NOT enforce enrolled-device proof.
-- Do not grant SELECT until equivalent device-proof enforcement exists.
```

Enforce composite FKs to prevent objects/devices from crossing vault boundaries, check payload lengths and epoch, avoid writable owner/device fields in generic APIs, restrict security definer functions, pin search_path and review permissions. Service credentials bypass RLS in common deployments [R5, R6]; never ship them inside apps, CI artifacts or public repositories.

## 11. API contract and operational security

The endpoints below describe logical gateway routes, not guaranteed Supabase built-ins. Version all routes under /v1. All requests require account authentication except intentionally public health/version endpoints. Enforce device proof for vault operations, recent MFA and explicit confirmation where required, per-vault authorization and strict request schemas.

| Endpoint | Purpose / authorization |
|---|---|
| POST /vaults | First enrollment, recent MFA, authenticated owner, signed genesis, no existing vault takeover |
| POST /devices/pending | New-device pending registration; account auth + MFA, rate limit |
| GET /devices/pending/{id} | Pending status restricted to initiating request and approver |
| POST /devices/{id}/approve | Existing active device proof, signed roster update, fresh challenge |
| POST /devices/{id}/revoke | Active authorized device, signed roster, account reauth; recovery handled separately |
| POST /challenge | Generate bounded short-lived challenge bound to account and device |
| GET /wrappers | Active enrolled device only; ciphertext only |
| POST /wrappers | Active enrolled device; signed, versioned wrapper-set update; validate epoch |
| POST /sync/push | Device proof; immutable batch, expected heads, signatures |
| GET /sync/pull | Device proof; bounded cursor and checkpoint, encrypted revisions/roster |
| POST /blobs/stage | Device proof; opaque references, size/quotas |
| POST /blobs/commit | Device proof; validated references, complete stage and signed encrypted manifest |
| GET /blobs/{id} | Device proof; authorized object only; ciphertext |
| POST /vault/rekey | Device proof; staged epoch transition, signed checkpoint, atomic commit |
| POST /vault/delete | Recent MFA and device authorization or documented account-deletion procedure; destructive confirmation |

Return generic errors (LOCKED, AUTH_REQUIRED, DEVICE_PENDING, DEVICE_REVOKED, CONFLICT, INVALID_ENVELOPE, UNSUPPORTED_VERSION, LIMIT_EXCEEDED, OFFLINE, INTEGRITY_FAILURE). Never echo secret payloads. Avoid verbose DB errors in production. Reject requests with missing or altered binding, expired proof, unapproved device, wrong user/vault, unknown epoch and invalid signature. Use short-lived access tokens and secure refresh token storage; sign-out clears cloud credentials without deleting local vault by default. Disable direct alternate routes, including Storage listing, Realtime publication and database RPCs that bypass the gateway. Configure separate dev/test/prod projects; use synthetic data only in CI.

For wrapper sets, roster and epoch checkpoints, design explicit signed canonical documents with domain-specific labels different from record signatures, prior digest, monotonic counter and active epoch. Signatures identify signer device and authenticated operation; verify signatures and authorization against the preceding trusted roster. Bind initial genesis to first locally trusted device and ensure monotonic transitions are transactional. The exact canonical control-document and device challenge schemas are required companion specifications before implementation of sync; do not invent formats independently in mobile/desktop.

A recovery reset of the cloud account's roster is a separate sensitive service operation. It requires recent account authentication and an explicit documented recovery procedure; possession of VRK is checked client-side, not inferred by the server. The cloud cannot validate a secret it does not possess unless an independently reviewed recovery authentication protocol is added. Until that protocol is specified and reviewed, support offline backup restore into a separate new vault only when no active trusted device survives. Never introduce a server escrow key to simplify recovery. Neither account deletion nor a reset should silently establish a trusted cryptographic roster.

## 12. Privacy, secure development and incident response

### 12.1 Privacy

- Publish a data inventory and privacy notice explaining what is encrypted, what metadata is visible, retention, purpose, cloud opt-in/out, recovery limits and account deletion. No advertising, behavioral tracking or user content analytics.
- Log only required security events (unlock result count, enrollment/revocation, synchronization status, integrity errors). Do not include vault content, biometric templates, passwords, OCR, QR, decrypted names, raw tokens, account recovery secrets or stack variables. Use redacted error telemetry only if opted in and validated; disable sensitive crash dumps. Cloud logging retention and access controls require documented settings.
- Minimize identity collection. Defer full Aadhaar and any specialized regulated identity fields until legal/privacy review for India and supported jurisdictions. Evaluate applicability of India's DPDP framework, relevant UIDAI/RBI rules, GDPR where relevant, and PCI DSS scope with qualified counsel. Excluding sensitive payment fields reduces risk but does not certify regulatory compliance [R7]. Do not advertise regulatory approval.
- Device permission prompts explain purpose. Make sync optional, export/deletion accessible, and data processing on-device by default.

### 12.2 Supply-chain and deployment controls

- GitHub protected main branches, peer review for security changes, least-privilege access, developer MFA, secret scanning and short-lived CI credentials. Never commit production secrets, real vault samples, signing private keys, Supabase service keys or recovery fixtures derived from real users.
- Lock dependency versions, generate SBOM for npm/NuGet/native dependencies, continuously scan vulnerabilities; review native crypto bindings and parser provenance. Pin CI actions to reviewed revisions. Run SAST, dependency scanning, license review and static secret scanning; validate resolved transitive dependencies.
- Disable debug/dev menus and verbose logs in release. Sign Android/iOS and Windows MSIX packages through protected build pipeline. Test installer upgrade/uninstall and rollback behavior without key exposure. For Windows and mobile platform backup/restore, verify actual release packaging and permissions.
- Separate test and prod credentials and databases; rotate keys for infrastructure compromise; restrict deployment permissions and review migrations. Disable public storage; least privileged database roles; monitor anomalous access without recording payloads.
- Establish minimum supported OS and patch levels after device compatibility tests. Signed update policy, dependency patch owner, vulnerability reporting contact and triage process. Target remediation within 24 hours for actively exploitable critical issues or disable the affected feature; document actual operational SLA before launch.

### 12.3 Incident playbook

| Incident | Immediate response | Follow-up |
|---|---|---|
| Cloud breach | Contain compromised sessions/credentials, audit access, preserve redacted evidence | Assess ciphertext/wrapper exposure, notify users according to applicable obligations; advise rotation if key/passphrase risk |
| Device theft | Revoke device and sessions, warn user of cached data | Guide epoch rekey, rotate website credentials if exposed |
| Crypto flaw | Stop affected sync/export/update paths, notify users, preserve encrypted backups | Reviewed migration, release patch, independent retest |
| Malicious parser | Disable vulnerable format/import route, patch renderer | Fuzz and regression test, review prior exposure |
| Data loss/rollback | Freeze destructive sync actions; preserve device copies and logs | Recover from authenticated backup, reconcile conflicts, verify checkpoint |
| Signing/build compromise | Revoke compromised signing/access credentials, block distribution where possible | Rebuild clean artifacts, rotate signing trust following platform policy, notify users |

## 13. Security testing strategy

No real passwords or identity data in fixtures. Maintain evidence in CI artifacts with no secrets. Map mobile tests to OWASP MASVS/MASTG and backend tests to OWASP ASVS [R3, R4]. Desktop testing also covers OS-specific data protection and packaging.

### 13.1 Cryptographic interoperability

Create committed public test vectors with fixed dummy master passphrase, salts, VRK, UUIDs, headers and nonce, using separately reviewed reference implementation. Fixed randomness is permitted ONLY in test builds. Production CSPRNG is never injectable through UI/network configuration.

Test vectors MUST include Argon2id output, HKDF PRK/OKM, exact JCS header bytes, AES-GCM ciphertext and tag, password/recovery wrapper, multi-chunk attachment, signed envelope input, signature verification, Unicode/NFC passphrase and JSON escaping, and version migration examples. Verify primitive implementations against RFC/NIST vectors, then verify mobile -> desktop and desktop -> mobile encrypt/decrypt and signatures. Verify iOS -> Android and Windows -> both mobile platforms. Device signature output may be randomized; compare canonical message bytes and verify signatures rather than requiring identical signature bytes.

### 13.2 Acceptance test matrix

| ID | Test and acceptance criteria |
|---|---|
| CT-01 | Official primitive known-answer vectors pass on Windows, Android and iOS; independent protocol fixture bytes match across platforms |
| CT-02 | Modified header, ciphertext, tag, nonce, epoch, vault/object/revision/chunk identity fails authentication; no plaintext returned |
| CT-03 | Instrumented randomized encryption tests and simulated restart/crash/retry show no repeated key/nonce pair or differing envelopes under same immutable identity; review CSPRNG/key hierarchy, not statistical test alone |
| CT-04 | Wrong master passphrase, recovery secret, wrong Unicode encoding and malformed KDF parameter fail safely; malicious memory/CPU parameters rejected before allocation |
| CT-05 | Missing, changed, reordered, duplicated chunks and substituted attachment manifests rejected before viewer receives data |
| ST-01 | Inspect database, WAL/SHM, app files, temp, backups and caches after create/edit/import/lock/crash; no recognizable dummy plaintext or unwrapped key |
| ST-02 | Inspect release JS persisted state, native logs, crash reports, analytics, Windows dumps and notifications; no secrets or recovery material |
| AU-01 | Account login alone cannot decrypt records; offline master-passphrase unlock succeeds with network disabled and expired account session |
| AU-02 | Lock on background, idle, sleep and user switch; UI masked, app switcher sanitized where possible; stale plaintext/search sessions invalidated |
| AU-03 | Device-bound quick unlock genuinely enforces key access; callback-only bypass, biometric enrollment change and OS user switch fail as designed; disable unsupported quick unlock |
| AU-04 | Clipboard timeout/replacement behavior tested; if protection unavailable warnings shown; reveal/export/recovery/device approval require reauthentication |
| SY-01 | User A cannot access user B records, wrappers, enrollment, manifests, blobs, listing or RPCs using modified IDs, valid own token or malformed proofs |
| SY-02 | Valid account JWT without active device proof cannot fetch sensitive ciphertext/wrappers; expired, replayed, revoked or altered proof denied; no direct route bypass |
| SY-03 | Enrollment requires verified fingerprint, one-time request, MFA and active trusted signature; wrong fingerprint, forged proof and self-approval denied |
| SY-04 | Tampered signature, stale roster, wrong epoch, known lower checkpoint and fork detected/quarantined; fresh-device rollback limitation displayed/documented |
| SY-05 | Offline concurrent edits preserve branches; same envelope retry idempotent; edits versus deletion not silently resurrected; network interruption safe |
| SY-06 | Revoked device cannot sync; staged epoch rotation resumes safely after crash; old epoch writes rejected; surviving authorized devices decrypt new epoch only after unlock |
| RC-01 | Backup export/restore round trip on each supported OS, including attachments and Unicode; wrong secret/tampered/truncated archive rejected |
| RC-02 | Password reset does not decrypt vault; recovery with authenticated backup works; loss of all secrets is documented; no-active-device cloud roster reset blocked until reviewed protocol |
| RC-03 | Interrupted rewrap/migration preserves prior verified state; key rotation invalidates old active wrappers; old backup limitation clearly communicated |
| IM-01 | PDF with scripts, embedded resources, malformed offsets, traversal filenames or huge page counts rejected or rendered inert; no external URL launch |
| IM-02 | Oversized or malformed image, high pixel count, QR or OCR payload fails safely; scanner never auto-executes payload or performs network call |
| IM-03 | Import/share cancellation, background and process crash leave only encrypted staging; expired staging automatically cleaned |
| IM-04 | OCR is offline on supported target after installation/model availability; permission denied path works; no content transmitted by renderer |
| PM-01 | Payment record accepts strictly last4 and permitted fields; full PAN, CVV, PIN, OTP, unknown fields and payment attachments rejected |
| PM-02 | Known prohibited sample content in OCR/document/note paths rejected or safely redacted with no original saved; residual classifier limitations disclosed |
| PR-01 | Enabling sync explicit; no vault network requests while local-only; generic notifications; account deletion and local erase tested |
| DEP-01 | Signed release package, no exposed dev menus/service credentials, SBOM and scans produced; verified security update path |
| PERF-01 | On minimum supported hardware, KDF and import stay within validated memory/time budgets, UI responsive, no silent KDF downgrade |

Perform static analysis, filesystem inspection, network capture of test accounts, fuzzing of envelope/backup parsers, bounded file import fuzzing, API authorization tests and independent penetration testing. Test on physical Android/iOS devices and Windows systems with/without TPM/Hello and differing OS key-store availability. Verify hardware-backed claims rather than assuming all devices support them.

## 14. Implementation roadmap and release gates

| Phase | Build outputs | Gate / evidence |
|---|---|---|
| P0 — Requirements & threat review | Threat register, data classification, allowed schemas, dependency/platform feasibility | Product and security owner approve scope; identify unresolved controls |
| P1 — Crypto prototype | Native crypto services, exact byte contract, key wrappers, immutable envelope, shared fixtures | CT-01..05 pass on initial target platforms; independent crypto design review before real data |
| P2 — Local secure vault | SQLCipher, OS protection, master unlock, locking, recovery export/import, lifecycle | ST-01..02, AU-01..04, RC-01..03 (local subset), DEP-01 pass; no live data until review |
| P3 — Core record modules | Credentials, limited payment reference, identity, safe document UI | PM-01..02, encrypted CRUD/search, privacy and data-policy approval |
| P4 — Tickets | PDF, image, OS share, QR, OCR; archive/expiry | IM-01..04; parser review and fuzzing; unsupported platform features disabled |
| P5 — Optional sync | Account auth, device roster, gateway, RLS/storage policies, conflict handling, rekey | SY-01..06, RC-02 (cloud subset); complete control-document/recovery specs; independent backend review |
| P6 — Release readiness | Privacy notice, incident runbooks, dependency scans, signed builds, audit | All applicable tests pass, PERF-01, PR-01, no unresolved critical/high findings, recovery drill, independent pentest |

### Release acceptance checklist

- [ ] Security owner approves threat model and formally reviews WLT1 envelope/key protocol.
- [ ] Native libraries selected, versions pinned, licensing and security maintenance checked.
- [ ] Deterministic interop fixtures independently generated and verified on every shipped platform.
- [ ] All persisted sensitive fields and attachments are encrypted; filesystem/log inspection evidence retained.
- [ ] Master passphrase, device quick unlock and account authentication are demonstrably separate.
- [ ] Approved recovery flows verified across reinstall and device loss; no master password escrow or bypass.
- [ ] Payment exclusions enforced; no payment camera/card scanning or free-form payment field.
- [ ] All five ticket imports validated on the platforms where released; dynamic-code limitation disclosed.
- [ ] Optional sync tested for malicious, unauthorized, cross-account, replay and rollback scenarios.
- [ ] Device revocation and epoch rotation tested with offline/crashed devices; prior-copy limits disclosed.
- [ ] RLS, database grants, API proof and Storage permissions tested independently; no client service keys.
- [ ] Dependency and application security scans show no unresolved critical/high issues.
- [ ] Independent security review/penetration test completed, findings remediated and retested.
- [ ] Privacy, legal applicability, provider retention and product support documentation signed off.
- [ ] Signed release packages, rollback/recovery plan and incident owner ready.

Release local-only first if P0–P4 and corresponding P6 gates pass. Keep sync disabled by feature flag until P5 security gates pass; a production local vault is not a license to enable unreviewed remote features. Disable any unsupported target-specific feature rather than falling back insecurely.

## 15. Proposed repository layout

```text
Project-Wallet/
  apps/
    mobile/               # React Native UI + native modules (Kotlin/Swift)
    desktop/              # WinUI 3, C#/.NET
      Wallet.App/
      Wallet.Core/
      Wallet.Security/
      Wallet.Data/
      Wallet.Tests/
  shared/
    contracts/            # JSON Schema, API/error definitions
    crypto-spec/          # WLT1 format, key lifecycle, canonical byte rules
    crypto-test-vectors/  # Public synthetic fixtures, expected bytes
  backend/
    supabase/
      migrations/
      functions/
      tests/              # RLS, device proof, authorization tests
  security/
    threat-model/
    test-evidence/
    incident-runbooks/
    dependency-sbom/
  docs/
    architecture/
    privacy/
    security/
      Project-Wallet-Security-Architecture-Specification.md
```

## 16. Design decisions requiring confirmation

| Decision | Proposed default / open issue |
|---|---|
| Minimum platforms | Validate Android and Windows first on available hardware; iOS requires macOS/Xcode and device validation |
| Cloud provider | Supabase optional; gateway and device-aware authorization feasibility/operating cost not yet proven |
| Crypto core | Vetted native libraries per platform plus shared byte contract; consider one audited native core if interop maintenance becomes too risky |
| Exact control documents | Device proof, roster, wrapper-set signatures, recovery kit checksum, backup serialization, epoch-change and signed checkpoints require byte-level companion specs and review before implementation |
| Recovery without trusted device | Offline restore into new vault initially; cloud roster takeover deferred until reviewed recovery authorization protocol |
| Local quick unlock | Only if OS-bound cryptographic enforcement is demonstrated; Windows Hello implementation feasibility pending |
| Identity policy | Masked Aadhaar references by default; full Aadhaar and jurisdiction-specific rules pending qualified privacy review |
| Documents | Generic PDF/images with best-effort payment-secret detection; disable feature if strict content exclusion cannot be met |
| Limits and retention | 20 MiB, 100 pages, 25 MP, 2-minute lock and 30-day deletion grace are engineering defaults; verify usability, threat impact and actual backend retention |
| Audit and cost | Independent reviewer, penetration test coverage, incident response and funding still need assignment |

## 17. References

Use these standards and official documentation as implementation/review inputs. This specification applies selected controls; references do not imply certification. Validate current platform API availability and SDK support during implementation.

- [R1] IETF RFC 9106 — Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications: https://www.rfc-editor.org/rfc/rfc9106.html
- [R2] NIST SP 800-38D — Galois/Counter Mode and GMAC: https://csrc.nist.gov/pubs/sp/800/38/d/final (check revision status at implementation).
- [R3] OWASP Mobile Application Security Verification Standard and Testing Guide: https://mas.owasp.org/MASVS/ and https://mas.owasp.org/MASTG/
- [R4] OWASP Application Security Verification Standard: https://asvs.owasp.org/
- [R5] Supabase Postgres Row Level Security: https://supabase.com/docs/guides/database/postgres/row-level-security
- [R6] Supabase Storage access control: https://supabase.com/docs/guides/storage/security/access-control
- [R7] PCI SSC FAQ on sensitive authentication data: https://www.pcisecuritystandards.org/faqs/1533/
- IETF RFC 5869 — HKDF: https://www.rfc-editor.org/rfc/rfc5869.html
- IETF RFC 8785 — JSON Canonicalization Scheme: https://www.rfc-editor.org/rfc/rfc8785.html
- IETF RFC 9562 — UUIDs: https://www.rfc-editor.org/rfc/rfc9562.html
- Android Keystore: https://developer.android.com/privacy-and-security/keystore
- Apple Keychain Services: https://developer.apple.com/documentation/security/keychain-services
- Microsoft Data Protection API: https://learn.microsoft.com/en-us/windows/win32/secauthn/data-protection
- Microsoft .NET AES-GCM API: https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm
- SQLCipher: https://www.zetetic.net/sqlcipher/

---

**Approval status:** Draft — no security audit, implementation, platform compatibility validation, regulatory determination or test execution has been performed. All implementation acceptance criteria remain open.
