// Generate development dependency inventories after Windows restore. No network access required.
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');
const root = path.resolve(__dirname, '..');
const output = path.join(root, 'bin/phase2');
const assets = require('../apps/desktop/src/Wallet.App/obj/project.assets.json');
const target = Object.keys(assets.targets).find(key => key.endsWith('/win-x64'));
if (!target) throw new Error('Restore Wallet.App for win-x64 first');

const components = Object.entries(assets.targets[target])
  .filter(([, value]) => value.type === 'package')
  .map(([id]) => {
    const [name, version] = id.split('/');
    const purl = 'pkg:nuget/' + name + '@' + version;
    const digest = Buffer.from(assets.libraries[id].sha512, 'base64');
    if (digest.length !== 64) throw new Error('Invalid package hash for ' + id);
    return {type: 'library', name, version, purl, 'bom-ref': purl,
      hashes: [{alg: 'SHA-512', content: digest.toString('hex')}]};
  });
const windows = {bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, components};
const mobile = JSON.parse(execFileSync(process.platform === 'win32' ? 'cmd.exe' : 'npm',
  [...(process.platform === 'win32' ? ['/d', '/c', 'npm.cmd'] : []),
    'sbom', '--package-lock-only', '--include=dev', '--sbom-format=cyclonedx', '--offline'],
  {cwd: path.join(root, 'apps/mobile'), maxBuffer: 16 * 1024 * 1024, windowsHide: true}));
for (const name of Object.keys(require('../apps/mobile/package.json').dependencies)) {
  if (!mobile.components.some(component => component.name === name))
    throw new Error('Missing direct dependency ' + name);
}
fs.mkdirSync(output, {recursive: true});
for (const [name, bom] of Object.entries({windows, mobile})) {
  if (bom.bomFormat !== 'CycloneDX' || !bom.components.length) throw new Error('Empty inventory');
  fs.writeFileSync(path.join(output, name + '.cdx.json'), JSON.stringify(bom, null, 2) + '\n');
  console.log(name, bom.components.length, 'components');
}
