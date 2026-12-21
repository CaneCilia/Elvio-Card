const { execFileSync } = require('node:child_process');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const load = name =>
  require('../../../../shared/crypto-test-vectors/' + name + '.json');
const attachment = load('attachment-encryption');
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
    input,
    stdio: ['pipe', 'inherit', 'inherit'],
  });
try {
  const native = '../../native/wallet-security/';
  if (process.argv.includes('--swift')) {
    const binary = join(dir, 'verify');
    run('swiftc', [native + 'ios/Wlt1.swift', 'main.swift', '-o', binary]);
    run(binary, []);
  } else {
    run('javac', [
      '-d',
      dir,
      native + 'android/com/elviocard/security/Wlt1.java',
      'VerifyWlt1.java',
    ]);
    run('java', ['-cp', dir, 'VerifyWlt1']);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
