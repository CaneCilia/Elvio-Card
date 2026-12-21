"""Generate public synthetic WLT1 fixtures. Never import into application code."""
import base64
import hashlib
import hmac
import json
import unicodedata
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def b(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def canonical(value):
    # Fixture subset only: ASCII keys, Unicode strings and safe integers, no floats.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def save(name, value):
    path = Path(__file__).with_name(name + ".json")
    path.write_bytes((json.dumps(value, indent=2) + "\n").encode())


def uid(i):
    return f"12345678-9abc-4def-8123-{i:012x}"


def derive(ikm, salt, info, length=32):
    prk = hmac.digest(salt, ikm, "sha256")
    key = HKDF(hashes.SHA256(), length, salt, info).derive(ikm)
    return key, dict(ikm=b(ikm), salt=b(salt), info=b(info), prk=b(prk), okm=b(key))


def seal(header, source, context, plaintext):
    info = canonical(context)
    key, kdf = derive(source, UUID(header["vault_id"]).bytes, info)
    aad = canonical(header)
    nonce = base64.urlsafe_b64decode(header["nonce"])
    result = AESGCM(key).encrypt(nonce, plaintext, aad)
    envelope = dict(header, ciphertext=b(result[:-16]), tag=b(result[-16:]))
    return dict(hkdf=kdf, aad=b(aad), plaintext=b(plaintext), envelope=envelope,
                digest=b(hashlib.sha256(canonical(envelope)).digest()))


BASE = dict(v=1, suite="WLT1-A256GCM-HKDF-SHA256", vault_id=uid(1), epoch=1)
ROOT = bytes(range(32))


def payload(kind, obj, rev, nonce, data, index=None, count=None):
    header = dict(BASE, kind=kind, object_id=uid(obj), revision_id=uid(rev),
                  parent_ids=[], chunk_index=index, chunk_count=count, nonce=b(bytes([nonce])*12))
    context = ["Wallet/WLT1/payload", kind, BASE["epoch"], uid(obj), uid(rev), index]
    return seal(header, ROOT, context, data)


def wrapper(kind, i, source, kdf):
    header = dict(BASE, wrapper_type=kind, wrapper_id=uid(i), kdf=kdf, nonce=b(bytes([i])*12))
    return seal(header, source, ["Wallet/WLT1/wrap/" + kind, BASE["epoch"], uid(i)], ROOT)


def main():
    # RFC 5869 Appendix A.1
    _, hkdf = derive(b"\x0b"*22, bytes(range(13)), bytes(range(240, 250)), 42)
    save("hkdf", hkdf)
    encrypted = AESGCM(bytes(32)).encrypt(bytes(12), bytes(16), b"")
    save("aes-gcm", dict(key=b(bytes(32)), nonce=b(bytes(12)), plaintext=b(bytes(16)),
                         ciphertext=b(encrypted[:-16]), tag=b(encrypted[-16:])))
    phrase = "  Demo cafe\u0301 wallet \U0001f512  "
    encoded = unicodedata.normalize("NFC", phrase).encode()
    salt = bytes(range(32, 48))
    profile = dict(algorithm="argon2id", version=19, memory_kib=65536, iterations=3,
                   lanes=4, length=32, salt=b(salt))
    password_key = Argon2id(salt=salt, length=32, iterations=3, lanes=4,
                            memory_cost=65536).derive(encoded)
    save("argon2id", dict(passphrase=phrase, normalized=b(encoded), profile=profile,
                         output=b(password_key)))
    save("password-wrapper", wrapper("password", 2, password_key, profile))
    save("recovery-wrapper", wrapper("recovery", 3, bytes(range(64, 96)), {"algorithm": "raw"}))

    data = dict(payload_schema=1, record_type="credential", archived=False,
                title='Demo "caf\u00e9"', fields=dict(service="Example", notes="one\ntwo\\three"),
                attachment_refs=[])
    record = payload("record", 4, 5, 4, canonical(data))
    device = uid(6)
    message = canonical(["Wallet/WLT1/revision", uid(1), 1, device, record["digest"]])
    signing = ec.derive_private_key(42, ec.SECP256R1())
    der = signing.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = utils.decode_dss_signature(der)
    public = signing.public_key().public_bytes(serialization.Encoding.DER,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
    record["signature"] = dict(device_id=device, input=b(message), spki=b(public),
                               p1363=b(r.to_bytes(32, "big") + s.to_bytes(32, "big")))
    save("record-encryption", record)
    parts = [b"synthetic ", b"attachment\n"]
    chunks = [payload("chunk", 7, 8, 5+i, part, i, len(parts)) for i, part in enumerate(parts)]
    manifest = dict(filename="demo.bin", mime="application/octet-stream",
                    byte_length=sum(map(len, parts)), chunk_count=len(parts),
                    hashes=[c["digest"] for c in chunks])
    save("attachment-encryption", dict(chunks=chunks,
         manifest=payload("manifest", 7, 8, 7, canonical(manifest))))


if __name__ == "__main__":
    main()
