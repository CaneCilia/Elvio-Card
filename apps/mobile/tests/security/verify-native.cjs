const { execFileSync } = require('node:child_process');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, delimiter, resolve } = require('node:path');
const load = name =>
  require('../../../../shared/crypto-test-vectors/' + name + '.json');
const attachment = load('attachment-encryption');
const password = load('password-wrapper');
const { kdf, vault_id, epoch, wrapper_id } = password.envelope;
const sample = [
  Buffer.from(load('argon2id').passphrase).toString('base64url'),
  kdf.salt, vault_id, epoch, wrapper_id, password.hkdf.okm,
  kdf.algorithm, kdf.version, kdf.memory_kib, kdf.iterations, kdf.lanes, kdf.length,
].join(' ');
const input =
  [
    load('record-encryption'),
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
    input: process.argv.includes('--swift') ? input : sample + '\n' + input,
    stdio: ['pipe', 'inherit', 'inherit'],
  });
try {
  const native = '../../native/wallet-security/';
  if (process.argv.includes('--swift')) {
    const binary = join(dir, 'verify');
    run('swiftc', [native + 'ios/Wlt1.swift', 'main.swift', '-o', binary]);
    run(binary, []);
  } else {
    if (!process.env.BCPROV_JAR) throw new Error('Set BCPROV_JAR to bcprov-jdk18on-1.87.jar');
    const jar = resolve(process.env.BCPROV_JAR);
    run('javac', [
      '-cp', jar,
      '-d',
      dir,
      native + 'android/com/elviocard/security/Wlt1.java',
      native + 'android/com/elviocard/security/PasswordWrappingKey.java',
      'VerifyWlt1.java',
    ]);
    run('java', ['-cp', dir + delimiter + jar, 'VerifyWlt1']);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
