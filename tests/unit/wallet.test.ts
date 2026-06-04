import { describe, it, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { createTempDir, cleanupTempDir } from '../setup.js';
import { LocalKeyStore } from '../../src/wallet/local.js';
import { EnvKeyStore } from '../../src/wallet/env.js';

describe('LocalKeyStore', () => {
  let dir: string;
  before(() => { dir = createTempDir(); });
  after(() => { cleanupTempDir(dir); });

  it('creates key with valid format', async () => {
    const ks = new LocalKeyStore(`${dir}/key.json`);
    const key = await ks.createKey({ method: 'key' });
    assert.ok(key.did.startsWith('did:key:z'));
    assert.equal(key.publicKey.length, 32);
    assert.equal(key.algorithm, 'Ed25519');
  });

  it('file has mode 0600', () => {
    const stat = statSync(`${dir}/key.json`);
    const mode = (stat.mode & 0o777).toString(8);
    assert.equal(mode, '600');
  });

  it('loads existing key with same DID', async () => {
    const ks = new LocalKeyStore(`${dir}/key.json`);
    const key = await ks.currentKey();
    assert.ok(key.did.startsWith('did:key:z'));
  });

  it('sign and verify roundtrip', async () => {
    const ks = new LocalKeyStore(`${dir}/key.json`);
    const key = await ks.currentKey();
    const data = new TextEncoder().encode('hello supply chain');
    const sig = await ks.sign(data);
    assert.equal(sig.length, 64);
    const valid = await ks.verify({ publicKey: key.publicKey, algorithm: 'Ed25519' }, data, sig);
    assert.ok(valid);
  });

  it('wrong key rejects signature', async () => {
    const ks = new LocalKeyStore(`${dir}/key.json`);
    const data = new TextEncoder().encode('test');
    const sig = await ks.sign(data);
    const fakeKey = new Uint8Array(32).fill(42);
    const valid = await ks.verify({ publicKey: fakeKey, algorithm: 'Ed25519' }, data, sig);
    assert.equal(valid, false);
  });

  it('throws on missing key file', async () => {
    const ks = new LocalKeyStore(`${dir}/nonexistent.json`);
    await assert.rejects(() => ks.currentKey(), /No key found/);
  });
});

describe('EnvKeyStore', () => {
  let dir: string;
  before(() => { dir = createTempDir(); });
  after(() => { cleanupTempDir(dir); });

  it('parses raw JSON', async () => {
    const ks = new LocalKeyStore(`${dir}/envkey.json`);
    await ks.createKey({ method: 'key' });
    const json = readFileSync(`${dir}/envkey.json`, 'utf8');
    const envKs = new EnvKeyStore(json);
    const key = await envKs.currentKey();
    assert.ok(key.did.startsWith('did:key:'));
  });

  it('parses base64-encoded JSON', async () => {
    const json = readFileSync(`${dir}/envkey.json`, 'utf8');
    const b64 = Buffer.from(json).toString('base64');
    const envKs = new EnvKeyStore(b64);
    const key = await envKs.currentKey();
    assert.ok(key.did.startsWith('did:key:'));
  });

  it('throws on invalid input', () => {
    assert.throws(() => new EnvKeyStore('not json at all'), /invalid JSON/i);
  });

  it('cannot create keys', async () => {
    const json = readFileSync(`${dir}/envkey.json`, 'utf8');
    const envKs = new EnvKeyStore(json);
    await assert.rejects(() => envKs.createKey({ method: 'key' }), /Cannot create/);
  });
});
