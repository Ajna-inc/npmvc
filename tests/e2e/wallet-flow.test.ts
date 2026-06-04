import { describe, it, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { createTempDir, cleanupTempDir, runCli, createTestKey, createTestPackage } from '../setup.js';

describe('E2E: Wallet export → import → env var', () => {
  let dir: string;
  let keyPath: string;
  let originalDid: string;

  before(() => {
    dir = createTempDir();
    const key = createTestKey(dir);
    keyPath = key.keyPath;
    originalDid = key.did;
  });
  after(() => cleanupTempDir(dir));

  it('export produces encrypted blob', () => {
    const output = runCli(`wallet export --passphrase test12345678 --key-path ${keyPath}`);
    const blob = JSON.parse(output.trim());
    assert.equal(blob.v, 1);
    assert.ok(blob.salt);
    assert.ok(blob.iv);
    assert.ok(blob.ct);
  });

  it('import restores same DID', () => {
    const encPath = join(dir, 'exported.enc');
    const output = runCli(`wallet export --passphrase mypassphrase1 --key-path ${keyPath}`);
    writeFileSync(encPath, output.trim());

    const importPath = join(dir, 'imported-key.json');
    runCli(`wallet import --passphrase mypassphrase1 --input ${encPath} --key-path ${importPath}`);

    const imported = JSON.parse(readFileSync(importPath, 'utf8'));
    assert.equal(imported.did, originalDid);
  });

  it('NPMVC_KEY env var works for attest', () => {
    const keyJson = readFileSync(keyPath, 'utf8');
    const pkgDir = createTestPackage(dir, 'env-test', '1.0.0');
    const output = runCli('attest --skip-sbom', {
      cwd: pkgDir,
      env: { NPMVC_KEY: keyJson },
    });
    assert.ok(output.includes('attested env-test@1.0.0'));
  });
});
