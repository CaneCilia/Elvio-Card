const { test } = require('node:test')
const assert = require('node:assert/strict')
const Ajv = require('ajv')
const ajv = require('ajv-formats')(new Ajv({ strict: true }))
const id = '00000000-0000-4000-8000-000000000001'
const revision = id.slice(0,-1) + '2'
const attachment = { attachment_id: id, revision_id: revision }
const payment = { issuer: 'Demo', last4: '0123', expiry_month: 12, expiry_year: 2030 }
const examples = {
  credential: { service: 'Demo', recovery_codes: ['dummy'] },
  payment_reference: payment,
  identity: { issuer: 'Demo', document_type: 'employee', holder: 'Example' },
  document: { category: 'certificate' },
  ticket: { category: 'flight', issuer: 'Demo', event_start: '2030-01-01T12:00:00Z' },
  tombstone: { deleted_object_id: id, deleted_revision_refs: [revision] }
}
for (const [type, fields] of Object.entries(examples)) {
  test(type, () => {
    const validate = ajv.compile(require('./schemas/' + type.replace('_', '-') + '.schema.json'))
    const sample = { payload_schema: 1, record_type: type, title: 'Demo', archived: false,
      fields, attachment_refs: ['ticket','identity','document'].includes(type) ? [attachment] : [] }
    assert.ok(validate(sample))
    for (const patch of [{payload_schema: 2}, {record_type: 'unknown'}, {archived: 1},
      {cvv: '000'}, {fields: {...fields, pin: '0000'}}, {fields: {}},
      {attachment_refs: [{...attachment, pan: 'dummy'}]}, {created_at: 'invalid'}]) {
      assert.equal(validate({...sample, ...patch}), false)
    }
    const reject = patch => assert.equal(validate({...sample, fields: {...fields, ...patch}}), false)
    if (type === 'payment_reference') {
      assert.equal(validate({...sample, attachment_refs: [attachment]}), false)
      for (const last4 of ['123','12345','1234\n','abcd',1234,'\uFF11123']) reject({last4})
      for (const expiry_month of [0,13,1.5]) reject({expiry_month})
      for (const expiry_year of [1999,2200]) reject({expiry_year})
      reject({notes: 'dummy'})
      reject({nickname: {cvv: '000'}})
    }
    if (type === 'ticket') {
      reject({category: 'unsupported'})
      reject({event_start: '2030-02-30T12:00:00Z'})
    }
    if (type === 'identity') reject({identifier_last4: '123456789012'})
  })
}
test('vault metadata', () => {
  const validate = ajv.compile(require('./schemas/vault.schema.json'))
  const vault = {vault_id: id, epoch: 1, schema_version: 1, protocol_version: 1}
  assert.ok(validate(vault))
  for (const patch of [{epoch: 0}, {vault_id: 'bad'}, {title: 'private'}, {protocol_version: 2}])
    assert.equal(validate({...vault, ...patch}), false)
})
test('envelope structure only', () => {
  const validate = ajv.compile(require('./schemas/encrypted-envelope.schema.json'))
  const record = {v: 1, suite: 'WLT1-A256GCM-HKDF-SHA256', vault_id: id, epoch: 1,
    kind: 'record', object_id: id.slice(0,-1)+'3', revision_id: revision, parent_ids: [],
    chunk_index: null, chunk_count: null, nonce: 'A'.repeat(16), ciphertext: 'AA', tag: 'A'.repeat(22)}
  assert.ok(validate(record))
  assert.ok(validate({...record,kind:'chunk',chunk_index:0,chunk_count:1}))
  for (const patch of [{v:2}, {suite:'other'}, {kind:'chunk'}, {chunk_count:1},
    {parent_ids:[id,id]}, {nonce:'short'}, {tag:'short'}, {ciphertext:'AA=='}, {title:'private'},
    {kind:'chunk',chunk_index:0,chunk_count:21}])
    assert.equal(validate({...record,...patch}), false)
})

test('WLT1 fixtures conform to V1 and reject unsupported versions', () => {
  const record = require('../crypto-test-vectors/record-encryption.json')
  const {manifest, chunks} = require('../crypto-test-vectors/attachment-encryption.json')
  const envelope = ajv.compile(require('./schemas/encrypted-envelope.schema.json'))
  const credential = ajv.compile(require('./schemas/credential.schema.json'))
  for (const item of [record, manifest, ...chunks]) {
    assert.ok(envelope(item.envelope), ajv.errorsText(envelope.errors))
    for (const v of [0, 2]) assert.equal(envelope({...item.envelope, v}), false)
  }
  const payload = JSON.parse(Buffer.from(record.plaintext, 'base64url'))
  assert.ok(credential(payload))
  assert.equal(credential({...payload, payload_schema: 2}), false)
})
