# Wallet V1 threat register

Draft for product and security review. All risks remain open. Priorities and evidence IDs follow [the architecture](../../Docs/architecture/Project-Wallet-Security-Architecture-Specification.md) sections 4 and 13. Owners below are proposed roles.

The unlocked client sees plaintext. Treat import sources, other apps, local storage, backups and sync responses as untrusted. Account access alone grants no decryption rights. A compromised OS or unlocked client can expose content.

| ID | Priority | Boundary and failure | Owner | Evidence needed before closing |
| --- | --- | --- | --- | --- |
| T01 | Critical | Copied database or stolen device | Native client | ST-01, AU-02/03. Inspect storage and verify lock and device binding on real hardware. |
| T02 | Critical | Cloud operator reads vault | Sync | PR-01 plus inspect uploaded objects and logs for plaintext and keys. Document visible sizes and timing. |
| T03 | Critical | Account takeover authorizes new device | Identity | AU-01, SY-02/03. Demonstrate that a password reset cannot enroll a device alone. |
| T04 | Critical | Cross-account reads or writes | Backend | SY-01/02. Repeat denied requests against storage and direct database APIs. |
| T05 | Critical | Modified, swapped or reused encrypted objects | Crypto | CT-01 through CT-05. Verify both clients reject malformed objects before release of plaintext. |
| T06 | High | Server replays or discards revisions | Sync | SY-04 through SY-06. Exercise rollback and conflicts. Document limits on a fresh device. |
| T07 | High | Crafted import compromises viewer | Import | IM-01 through IM-04. Test parser isolation, allocation limits and cleanup. |
| T08 | High | Plaintext persists after lock | Client | ST-02, AU-02/04. Inspect logs, clipboard, task previews and persisted state. |
| T09 | Critical | Stolen backup or lost recovery material | Recovery | RC-01 through RC-03. Drill offline restore and interrupted rotation. Explain irreversible loss. |
| T10 | Critical | Dependency or signing compromise | Release | DEP-01 plus review pinned dependencies, build provenance and signing access. |

Record platform, build, test ID, result and sanitized evidence under security/test-evidence. Revisit after changes to enrollment, parsers or sync and before release. No runtime controls have been verified by schema tests.
