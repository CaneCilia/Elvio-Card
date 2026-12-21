# WLT1 draft interoperability profile

This profile exercises sections 5 and 13 of the [security architecture](../../Docs/architecture/Project-Wallet-Security-Architecture-Specification.md). All material in [the fixtures](../crypto-test-vectors/) is public, including keys and passphrases. Never import the generator or fixtures into an application build.

## Reproduce the checks

From the repository root, use Node 26 with the shared contract dependencies installed.

```sh
npm ci --prefix shared/contracts
node --test shared/contracts/contracts.test.cjs shared/crypto-test-vectors/verify.test.cjs
```

Only regenerate fixtures during deliberate protocol review. The generator overwrites seven JSON files. It was tested with Python 3.13 and cryptography 50.0.2.

```sh
python shared/crypto-test-vectors/generate.py
git diff -- shared/crypto-test-vectors
```

Python generates the expected bytes. Node independently reconstructs headers, keys, ciphertext, tags and signature input. Both runtimes may use OpenSSL. Native Android, iOS and Windows tests and independent review remain open. The HKDF example follows [RFC 5869 Appendix A.1](https://www.rfc-editor.org/rfc/rfc5869.html#appendix-A.1).

## Encoding and versions

Use strict UTF-8 without BOM. Binary fields use unpadded base64url. UUIDs use lowercase canonical text and network byte order when decoded. Structured bytes use JCS. Reject duplicate keys, invalid Unicode, floats and unsafe integers before processing. Fixture serializers only cover ASCII property names and the value types in these examples.

V1 accepts envelope v=1 and payload_schema=1. For example, a V1 envelope with payload_schema=2 must remain opaque after authentication. Preserve its original bytes and require a compatible client. Reject v=0 or v=2 before decryption. There is no supported legacy conversion. A future approved migration must write a fresh revision and retain the original until the replacement is verified.

See [envelopes](Encryption-Envelope.md) and [key management](Key-Management.md). The wrapper fields, attachment manifest names and signature transport are provisional. Device enrollment, recovery kit serialization, backup framing, crash-safe nonce handling and release approval remain outside these fixtures.
