import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { createTempDir, cleanupTempDir } from '../setup.js';
import { LocalKeyStore } from '../../src/wallet/local.js';

describe('LocalKeyStore at-rest encryption', () => {
  let dir: string;
  before(() => { dir = createTempDir(); });
  after(() => cleanupTempDir(dir));

  it('createKey with encrypt requires a passphrase', async () => {
    const ks = new LocalKeyStore(`${dir}/no-pass.json`);
    await assert.rejects(() => ks.createKey({ method: 'key', encrypt: true }));
  });

  it('createKey with encrypt + passphrase writes encryptedPrivateKey and no plaintext', async () => {
    const keyPath = `${dir}/enc.json`;
    const ks = new LocalKeyStore(keyPath, { passphrase: 'open sesame' });
    const key = await ks.createKey({ method: 'key', encrypt: true });
    assert.ok(key.did.startsWith('did:key:'));
    const raw = JSON.parse(await fs.readFile(keyPath, 'utf8')) as {
      privateKeyHex?: string;
      encryptedPrivateKey?: { kdf: string };
    };
    assert.equal(raw.privateKeyHex, undefined);
    assert.equal(raw.encryptedPrivateKey?.kdf, 'scrypt');
  });

  it('sign works on encrypted key with passphrase', async () => {
    const keyPath = `${dir}/sign-enc.json`;
    const ks = new LocalKeyStore(keyPath, { passphrase: 'pwpwpwpw1' });
    await ks.createKey({ method: 'key', encrypt: true });
    const sig = await ks.sign(new TextEncoder().encode('payload'));
    assert.equal(sig.length, 64);
  });

  it('sign fails on encrypted key without passphrase', async () => {
    const keyPath = `${dir}/no-passphrase.json`;
    const setup = new LocalKeyStore(keyPath, { passphrase: 'minepass1' });
    await setup.createKey({ method: 'key', encrypt: true });
    // Re-open with no passphrase
    const reopened = new LocalKeyStore(keyPath);
    await assert.rejects(() => reopened.sign(new TextEncoder().encode('payload')));
  });

  it('sign fails on encrypted key with WRONG passphrase', async () => {
    const keyPath = `${dir}/wrong-pass.json`;
    const setup = new LocalKeyStore(keyPath, { passphrase: 'rightpass' });
    await setup.createKey({ method: 'key', encrypt: true });
    const wrong = new LocalKeyStore(keyPath, { passphrase: 'wrongpass' });
    await assert.rejects(() => wrong.sign(new TextEncoder().encode('payload')));
  });

  it('encryptAtRest converts a plaintext key in place', async () => {
    const keyPath = `${dir}/upgrade.json`;
    const ks = new LocalKeyStore(keyPath);
    await ks.createKey({ method: 'key' });
    const before = JSON.parse(await fs.readFile(keyPath, 'utf8'));
    assert.ok(before.privateKeyHex);
    await new LocalKeyStore(keyPath).encryptAtRest('pwpwpwpw2');
    const after = JSON.parse(await fs.readFile(keyPath, 'utf8'));
    assert.equal(after.privateKeyHex, undefined);
    assert.equal(after.encryptedPrivateKey?.kdf, 'scrypt');
  });

  it('decryptAtRest restores plaintext (with correct passphrase)', async () => {
    const keyPath = `${dir}/decrypt.json`;
    const ks = new LocalKeyStore(keyPath, { passphrase: 'pwpwpwpw3' });
    await ks.createKey({ method: 'key', encrypt: true });
    await new LocalKeyStore(keyPath, { passphrase: 'pwpwpwpw3' }).decryptAtRest('pwpwpwpw3');
    const after = JSON.parse(await fs.readFile(keyPath, 'utf8'));
    assert.ok(after.privateKeyHex);
    assert.equal(after.encryptedPrivateKey, undefined);
  });

  it('round-trip: plaintext → encrypt → decrypt → same DID, same key material', async () => {
    const keyPath = `${dir}/roundtrip.json`;
    const ks1 = new LocalKeyStore(keyPath);
    const originalKey = await ks1.createKey({ method: 'key' });
    const sig1 = await ks1.sign(new TextEncoder().encode('canonical input'));

    await new LocalKeyStore(keyPath).encryptAtRest('rtpassword');
    await new LocalKeyStore(keyPath, { passphrase: 'rtpassword' }).decryptAtRest('rtpassword');

    const ks2 = new LocalKeyStore(keyPath);
    const restoredKey = await ks2.currentKey();
    const sig2 = await ks2.sign(new TextEncoder().encode('canonical input'));

    assert.equal(restoredKey.did, originalKey.did);
    // Ed25519 sigs are deterministic — same key + same input = same sig.
    assert.deepEqual(Array.from(sig1), Array.from(sig2));
  });

  it('uses NPMVC_KEY_PASSPHRASE env var as fallback', async () => {
    const keyPath = `${dir}/env-pass.json`;
    const ks = new LocalKeyStore(keyPath, { passphrase: 'envtestpass' });
    await ks.createKey({ method: 'key', encrypt: true });
    const prev = process.env.NPMVC_KEY_PASSPHRASE;
    process.env.NPMVC_KEY_PASSPHRASE = 'envtestpass';
    try {
      const ks2 = new LocalKeyStore(keyPath);
      const sig = await ks2.sign(new TextEncoder().encode('x'));
      assert.equal(sig.length, 64);
    } finally {
      if (prev === undefined) delete process.env.NPMVC_KEY_PASSPHRASE;
      else process.env.NPMVC_KEY_PASSPHRASE = prev;
    }
  });
});
