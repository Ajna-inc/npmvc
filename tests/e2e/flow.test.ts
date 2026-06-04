import { describe, it, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createTempDir, cleanupTempDir, runCli, runCliExpectFail, createTestKey, createTestPackage } from '../setup.js';

describe('E2E: init → attest → verify', () => {
  let dir: string;
  let keyPath: string;
  let pkgDir: string;

  before(() => {
    dir = createTempDir();
    const key = createTestKey(dir);
    keyPath = key.keyPath;
    pkgDir = createTestPackage(dir);

    // Create a fake lockfile + node_modules so verify has something to check
    writeFileSync(join(pkgDir, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { dependencies: {} },
      },
    }));
  });
  after(() => cleanupTempDir(dir));

  it('init creates a valid DID', () => {
    const keyData = JSON.parse(readFileSync(keyPath, 'utf8'));
    assert.ok(keyData.did.startsWith('did:key:'));
    assert.equal(keyData.version, 1);
    assert.equal(keyData.algorithm, 'Ed25519');
  });

  it('attest creates attestation bundle', () => {
    runCli(`attest --key-path ${keyPath} --skip-sbom`, { cwd: pkgDir });
    const bundlePath = join(pkgDir, '.npmvc', 'attestations.jsonld');
    assert.ok(existsSync(bundlePath));
    const bundle = JSON.parse(readFileSync(bundlePath, 'utf8'));
    assert.equal(bundle.schema, 'https://npmvc.com/schemas/attestation-bundle/v1');
    assert.ok(bundle.envelopes.length >= 2); // Provenance + Lifecycle
  });

  it('verify in warn mode allows install', () => {
    // Create policy with warn mode
    writeFileSync(join(pkgDir, 'npmvc-policy.json'), JSON.stringify({
      enforcement: 'warn',
      transitive: true,
      minAge: '0s',
      unattested: 'allow',
    }));
    const output = runCli(`verify --policy ${join(pkgDir, 'npmvc-policy.json')}`, { cwd: pkgDir });
    assert.ok(output.includes('install allowed'));
  });
});
