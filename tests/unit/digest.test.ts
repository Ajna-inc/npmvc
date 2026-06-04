import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { createTempDir, cleanupTempDir } from '../setup.js';
import {
  computePackageContentDigest,
  computeInstalledContentDigest,
  DIGEST_ALG,
} from '../../src/bundle/digest.js';

describe('package content digest', () => {
  let dir: string;
  before(async () => {
    dir = createTempDir();
    await fs.writeFile(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'digest-fixture', version: '1.0.0', files: ['lib'] }, null, 2),
    );
    await fs.mkdir(join(dir, 'lib'));
    await fs.writeFile(join(dir, 'lib', 'index.js'), 'export const x = 1;\n');
    await fs.writeFile(join(dir, 'lib', 'extra.txt'), 'extra\n');
  });
  after(() => cleanupTempDir(dir));

  it('attest-time and install-time digest agree for the same tree', async () => {
    const attestView = await computePackageContentDigest(dir);
    const installView = await computeInstalledContentDigest(dir);
    assert.equal(attestView.alg, DIGEST_ALG);
    assert.equal(installView.alg, DIGEST_ALG);
    assert.equal(attestView.hex, installView.hex);
  });

  it('attestations.jsonld is excluded — adding it does not change the digest', async () => {
    const before = await computeInstalledContentDigest(dir);
    await fs.mkdir(join(dir, '.npmvc'), { recursive: true });
    await fs.writeFile(join(dir, '.npmvc', 'attestations.jsonld'), '{"any":"content"}');
    const after = await computeInstalledContentDigest(dir);
    assert.equal(after.hex, before.hex);
  });

  it('tampering a real file changes the digest', async () => {
    const before = await computeInstalledContentDigest(dir);
    await fs.writeFile(join(dir, 'lib', 'extra.txt'), 'TAMPERED\n');
    const after = await computeInstalledContentDigest(dir);
    assert.notEqual(after.hex, before.hex);
  });

  it('nested node_modules is excluded from the install-time walk', async () => {
    const base = await computeInstalledContentDigest(dir);
    await fs.mkdir(join(dir, 'node_modules', 'foo'), { recursive: true });
    await fs.writeFile(join(dir, 'node_modules', 'foo', 'index.js'), 'whatever');
    const after = await computeInstalledContentDigest(dir);
    assert.equal(after.hex, base.hex);
  });
});
