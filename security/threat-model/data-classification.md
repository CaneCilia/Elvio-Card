# V1 data handling draft

Apply the highest applicable classification to derived data, including thumbnails, OCR, indexes, exports and temporary files.

| Class | Examples | Handling |
| --- | --- | --- |
| Prohibited | Full payment numbers, security codes, payment PINs or OTPs, track or chip data, payment images | Reject before persistence or sync. No payment OCR, attachments or notes. |
| Unlock secrets | Master password, raw vault keys, recovery secret | Keep transient on the client. Use OS protection for device keys. Only wrapped vault keys may persist. Keep user-held recovery material separate from backups. |
| Confidential content | Credentials, record titles, personal identifiers, last four digits, ticket codes, filenames, extracted text | Decrypt only for authorized local use. Encrypt records and attachments before storage, backup or optional sync. Clear transient views on lock. |
| Restricted metadata | Opaque IDs, epoch, parent links, ciphertext sizes, timestamps, device roster | Expose only protocol-required fields. Restrict access by owner and active device. Keep identifiers out of logs. |
| Operational events | Event type, time, outcome | Allowlist these fields. Exclude payloads, tokens, record IDs, paths and raw errors. |

Before commit or upload, apply local content checks to generic fields and imports. Reject or redact known prohibited content and require user confirmation. Detection can miss image content. Keep generic uploads disabled if the residual risk is unacceptable. Test PM-01 and PM-02 separately.

Pending approval covers identity retention, attachment policy, backup deletion windows and event retention. Use synthetic fixtures until review.
