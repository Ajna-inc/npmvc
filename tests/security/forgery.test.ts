import { describe, it, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { createTempDir, cleanupTempDir } from '../setup.js';
import { LocalKeyStore } from '../../src/wallet/local.js';
import { signEnvelope, verifyEnvelope } from '../../src/credentials/envelope.js';

describe('Signature Forgery Attacks', () => {
  let dir: string;
  let keyA: LocalKeyStore;
  let keyB: LocalKeyStore;

  before(async () => {
    dir = createTempDir();
    keyA = new LocalKeyStore(`${dir}/keyA.json`);
    keyB = new LocalKeyStore(`${dir}/keyB.json`);
    await keyA.createKey({ method: 'key' });
    await keyB.createKey({ method: 'key' });
  });
  after(() => cleanupTempDir(dir));

  it('sign with A, verify with B fails', async () => {
    const cred = { issuer: 'did:key:A', data: 'secret' };
    const envelope = await signEnvelope(keyA, cred);
    const bKey = await keyB.currentKey();
    const result = await verifyEnvelope(keyB, envelope, bKey);
    assert.equal(result.valid, false);
  });

  it('tampered credential subject fails', async () => {
    const cred = { issuer: 'did:key:A', subject: { name: 'original' } };
    const envelope = await signEnvelope(keyA, cred);
    // Tamper
    const tampered = { issuer: 'did:key:A', subject: { name: 'EVIL' } };
    envelope.payload = Buffer.from(JSON.stringify(tampered)).toString('base64');
    const aKey = await keyA.currentKey();
    const result = await verifyEnvelope(keyA, envelope, aKey);
    assert.equal(result.valid, false);
  });

  it('empty signatures array returns invalid', async () => {
    const cred = { issuer: 'did:key:A' };
    const envelope = await signEnvelope(keyA, cred);
    envelope.signatures = [];
    const aKey = await keyA.currentKey();
    const result = await verifyEnvelope(keyA, envelope, aKey);
    assert.equal(result.valid, false);
    assert.ok(result.reason?.includes('no signatures'));
  });

  it('extra attacker signature is ignored when issuer key resolves correctly', async () => {
    const aKey = await keyA.currentKey();
    const cred = { issuer: aKey.did, type: ['VerifiableCredential', 'Test'] };
    const envelope = await signEnvelope(keyA, cred);

    // Add a fake signature from key B (should be ignored)
    const bKey = await keyB.currentKey();
    envelope.signatures.push({
      keyid: bKey.keyId,
      alg: 'Ed25519',
      sig: Buffer.from(new Uint8Array(64)).toString('base64'),
    });

    // Verify should still pass (using the real sig from key A)
    const result = await verifyEnvelope(keyA, envelope, aKey);
    assert.ok(result.valid);
  });

  it('signature from wrong key with matching keyid fails', async () => {
    const aKey = await keyA.currentKey();
    const cred = { issuer: aKey.did };
    const envelope = await signEnvelope(keyA, cred);

    // Replace signature bytes with random (keeping keyid the same)
    envelope.signatures[0]!.sig = Buffer.from(new Uint8Array(64).fill(1)).toString('base64');
    const result = await verifyEnvelope(keyA, envelope, aKey);
    assert.equal(result.valid, false);
  });
});
