// Test fixtures only. No production key handling or untrusted input.
const { test } = require('node:test')
const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const argon = require('./argon2id.json')
const record = require('./record-encryption.json')
const attachment = require('./attachment-encryption.json')
const decode = value => Buffer.from(value, 'base64url')
const encode = value => Buffer.from(value).toString('base64url')
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('base64url')
const root = Buffer.from(Array.from({length: 32}, (_, i) => i))

// Only the fixture subset of JCS. Keys are ASCII and numbers are safe integers.
function canonical(value) {
  return Buffer.from(JSON.stringify(value, (_, item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return item
    return Object.fromEntries(Object.keys(item).sort().map(k => [k, item[k]]))
  }))
}

function derive(vector, input, salt, info, size = 32) {
  assert.equal(encode(input), vector.ikm)
  assert.equal(encode(salt), vector.salt)
  assert.equal(encode(info), vector.info)
  assert.equal(crypto.createHmac('sha256', salt).update(input).digest('base64url'), vector.prk)
  const key = Buffer.from(crypto.hkdfSync('sha256', input, salt, info, size))
  assert.equal(encode(key), vector.okm)
  return key
}

function open(key, envelope, aad) {
  const cipher = crypto.createDecipheriv('aes-256-gcm', key, decode(envelope.nonce),
    {authTagLength: 16})
  cipher.setAAD(aad)
  cipher.setAuthTag(decode(envelope.tag))
  return Buffer.concat([cipher.update(decode(envelope.ciphertext)), cipher.final()])
}

function check(vector, input = root) {
  const {ciphertext, tag, ...h} = vector.envelope
  const context = h.wrapper_type
    ? ['Wallet/WLT1/wrap/' + h.wrapper_type, h.epoch, h.wrapper_id]
    : ['Wallet/WLT1/payload', h.kind, h.epoch, h.object_id, h.revision_id, h.chunk_index]
  const salt = Buffer.from(h.vault_id.replaceAll('-', ''), 'hex')
  const key = derive(vector.hkdf, input, salt, canonical(context))
  const aad = canonical(h)
  assert.equal(encode(aad), vector.aad)
  const plain = open(key, vector.envelope, aad)
  assert.equal(encode(plain), vector.plaintext)
  assert.equal(hash(canonical(vector.envelope)), vector.digest)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, decode(h.nonce))
  cipher.setAAD(aad)
  assert.equal(encode(Buffer.concat([cipher.update(plain), cipher.final()])), ciphertext)
  assert.equal(encode(cipher.getAuthTag()), tag)
  return plain
}

test('HKDF RFC 5869 A.1 and AES-256-GCM zero inputs', () => {
  const h = require('./hkdf.json')
  const okm = derive(h, decode(h.ikm), decode(h.salt), decode(h.info), 42)
  assert.equal(okm.toString('hex'),
    '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865')
  const v = require('./aes-gcm.json')
  assert.deepEqual(open(Buffer.alloc(32), v, Buffer.alloc(0)), decode(v.plaintext))
  assert.equal(decode(v.ciphertext).toString('hex'), 'cea7403d4d606b6e074ec5d3baf39d18')
  assert.equal(decode(v.tag).toString('hex'), 'd0d1c8a799996bf0265b98b5d48ab919')
})

function passwordKey(profile, phrase) {
  assert.deepEqual(profile, {algorithm:'argon2id', version:19, memory_kib:65536,
    iterations:3, lanes:4, length:32, salt:argon.profile.salt})
  const message = Buffer.from(phrase.normalize('NFC'))
  return crypto.argon2Sync('argon2id', {message, nonce:decode(profile.salt),
    parallelism:4, passes:3, memory:65536, tagLength:32})
}

test('NFC, whitespace, fixed Argon2id profile and distinct wrappers', () => {
  const password = require('./password-wrapper.json')
  const recovery = require('./recovery-wrapper.json')
  assert.equal(encode(Buffer.from(argon.passphrase.normalize('NFC'))), argon.normalized)
  assert.deepEqual(password.envelope.kdf, argon.profile)
  assert.throws(() => passwordKey({...argon.profile, memory_kib:1}, argon.passphrase))
  const input = passwordKey(argon.profile, argon.passphrase)
  assert.equal(encode(input), argon.output)
  assert.deepEqual(check(password, input), root)
  assert.deepEqual(check(recovery, decode(recovery.hkdf.ikm)), root)
  for (const [v, wrong] of [[password, passwordKey(argon.profile, argon.passphrase.trim())],
    [recovery, Buffer.alloc(32)]]) {
    const key = crypto.hkdfSync('sha256', wrong, decode(v.hkdf.salt), decode(v.hkdf.info), 32)
    assert.throws(() => open(key, v.envelope, decode(v.aad)))
  }
})

test('canonical record and P1363 device signature', () => {
  const plain = check(record)
  assert.deepEqual(canonical(JSON.parse(plain)), plain)
  const sig = record.signature
  const {vault_id, epoch} = record.envelope
  const message = canonical(['Wallet/WLT1/revision', vault_id, epoch, sig.device_id, record.digest])
  assert.equal(encode(message), sig.input)
  const key = crypto.createPublicKey({key:decode(sig.spki), type:'spki', format:'der'})
  const verify = bytes => crypto.verify('sha256', bytes,
    {key, dsaEncoding:'ieee-p1363'}, decode(sig.p1363))
  assert.ok(verify(message))
  message[0] ^= 1
  assert.equal(verify(message), false)
})

test('modified authenticated fields, ciphertext and tag fail', () => {
  const {ciphertext, tag, ...header} = record.envelope
  const key = decode(record.hkdf.okm)
  for (const field of Object.keys(header)) {
    const changed = {...header, [field]: 'changed'}
    assert.throws(() => open(key, record.envelope, canonical(changed)))
  }
  for (const field of ['ciphertext','tag','nonce']) {
    const changed = decode(record.envelope[field])
    changed[0] ^= 1
    assert.throws(() => open(key, {...record.envelope, [field]: encode(changed)}, canonical(header)))
  }
})

function assemble(chunks, supplied = attachment.manifest) {
  // The reference digest comes from the trusted fixture, never from the received manifest.
  assert.equal(hash(canonical(supplied.envelope)), attachment.manifest.digest)
  const manifest = JSON.parse(check(supplied))
  const expected = attachment.manifest.envelope
  assert.equal(chunks.length, manifest.chunk_count)
  const parts = chunks.map((chunk, index) => {
    const h = chunk.envelope
    for (const field of ['vault_id','epoch','object_id','revision_id'])
      assert.equal(h[field], expected[field])
    assert.equal(h.kind, 'chunk')
    assert.equal(h.chunk_index, index)
    assert.equal(h.chunk_count, chunks.length)
    assert.equal(hash(canonical(h)), manifest.hashes[index])
    return check(chunk)
  })
  const data = Buffer.concat(parts)
  assert.equal(data.length, manifest.byte_length)
  return data
}

test('attachment requires complete ordered authenticated chunks', () => {
  const [a,b] = attachment.chunks
  assert.equal(assemble([a,b]).toString(), 'synthetic attachment\n')
  const altered = structuredClone(b)
  altered.envelope.ciphertext = 'AA'
  for (const invalid of [[a], [b,a], [a,a], [a,altered]])
    assert.throws(() => assemble(invalid))
})

test('attachment rejects substituted manifests even when the substitute authenticates', () => {
  check(record)
  assert.throws(() => assemble(attachment.chunks, record))
  const altered = structuredClone(attachment.manifest)
  altered.envelope.revision_id = record.envelope.revision_id
  altered.digest = hash(canonical(altered.envelope))
  assert.throws(() => assemble(attachment.chunks, altered))
})
