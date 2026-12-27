const { execFileSync } = require('node:child_process');
const { cpSync, mkdtempSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, delimiter, resolve } = require('node:path');
const load = name =>
  require('../../../../shared/crypto-test-vectors/' + name + '.json');
const attachment = load('attachment-encryption');
const password = load('password-wrapper');
const record = load('record-encryption');
const { kdf, vault_id, epoch, wrapper_id } = password.envelope;
const sample = [
  Buffer.from(load('argon2id').passphrase).toString('base64url'),
  kdf.salt,
  vault_id,
  epoch,
  wrapper_id,
  password.hkdf.okm,
  kdf.algorithm,
  kdf.version,
  kdf.memory_kib,
  kdf.iterations,
  kdf.lanes,
  kdf.length,
  password.envelope.nonce,
  password.envelope.ciphertext,
  password.envelope.tag,
  password.plaintext,
  record.envelope.vault_id,
  record.envelope.epoch,
  record.envelope.object_id,
  record.envelope.revision_id,
  record.digest,
  password.digest,
  load('recovery-wrapper').envelope.wrapper_id,
].join(' ');
const input =
  [
    record,
    load('password-wrapper'),
    load('recovery-wrapper'),
    attachment.manifest,
    ...attachment.chunks,
  ]
    .map(({ hkdf, envelope, aad, plaintext }) =>
      [
        hkdf.ikm,
        hkdf.salt,
        hkdf.info,
        hkdf.okm,
        envelope.nonce,
        aad,
        envelope.ciphertext,
        envelope.tag,
        plaintext,
      ].join(' '),
    )
    .join('\n') + '\n';

const dir = mkdtempSync(join(tmpdir(), 'elvio-test-'));
const run = (tool, args) =>
  execFileSync(tool, args, {
    cwd: __dirname,
    input: sample + '\n' + input,
    stdio: ['pipe', 'inherit', 'inherit'],
  });
try {
  const native = '../../native/wallet-security/';
  if (process.argv.includes('--swift')) {
    const binary = join(dir, 'verify');
    cpSync(
      resolve(__dirname, '../../../../shared/contracts/schemas'),
      join(dir, 'schemas'),
      {
        recursive: true,
      },
    );
    const source = resolve(
      process.env.ARGON2_SOURCE ||
        join(__dirname, '../../ios/Pods/WalletArgon2'),
    );
    const objects = [
      'argon2',
      'core',
      'encoding',
      'ref',
      'thread',
      'blake2/blake2b',
    ].map((file, i) => {
      const object = join(dir, i + '.o');
      run('clang', [
        '-O2',
        '-I',
        join(source, 'include'),
        '-c',
        join(source, 'src', file + '.c'),
        '-o',
        object,
      ]);
      return object;
    });
    writeFileSync(
      join(dir, 'module.modulemap'),
      'module WalletArgon2 { header "' +
        join(source, 'include/argon2.h') +
        '" export * }\n',
    );
    run('swiftc', [
      '-I',
      dir,
      native + 'ios/Wlt1.swift',
      native + 'ios/RecordCodec.swift',
      native + 'ios/DeviceDatabaseKey.swift',
      'main.swift',
      ...objects,
      '-o',
      binary,
    ]);
    run(binary, []);
  } else {
    if (!process.env.BCPROV_JAR)
      throw new Error('Set BCPROV_JAR to bcprov-jdk18on-1.87.jar');
    if (!process.env.GSON_JAR)
      throw new Error('Set GSON_JAR to gson-2.13.2.jar');
    const jar = [
      resolve(process.env.BCPROV_JAR),
      resolve(process.env.GSON_JAR),
      resolve(__dirname, '../../../../shared/contracts/schemas'),
    ].join(delimiter);
    run('javac', [
      '-encoding',
      'UTF-8',
      '-cp',
      jar,
      '-d',
      dir,
      native + 'android/com/elviocard/security/Wlt1.java',
      native + 'android/com/elviocard/security/DatabaseKeyEnvelope.java',
      native + 'android/com/elviocard/security/DatabaseKeyStore.java',
      'VerifyDatabaseKey.java',
      native + 'android/com/elviocard/security/PasswordWrappingKey.java',
      native + 'android/com/elviocard/security/PasswordWrapper.java',
      native + 'android/com/elviocard/security/RecoveryWrapper.java',
      native + 'android/com/elviocard/security/PasswordWrapperCodec.java',
      native + 'android/com/elviocard/security/RecordEnvelope.java',
      native + 'android/com/elviocard/security/RecordCodec.java',
      'VerifyWlt1.java',
    ]);
    run('java', ['-cp', dir + delimiter + jar, 'VerifyWlt1']);
    run('java', [
      '-cp',
      dir + delimiter + jar,
      'com.elviocard.security.VerifyDatabaseKey',
    ]);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
