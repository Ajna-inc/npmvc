import { describe, it, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { createTempDir, cleanupTempDir } from '../setup.js';
import { LocalKeyStore } from '../../src/wallet/local.js';
import { signEnvelope, verifyEnvelope } from '../../src/credentials/envelope.js';
import { verifyCredentialEnvelope } from '../../src/credentials/verify.js';

describe('DSSE Envelope', () => {
  let dir: string;
  let ks: LocalKeyStore;

  before(async () => {
    dir = createTempDir();
    ks = new LocalKeyStore(`${dir}/key.json`);
    await ks.createKey({ method: 'key' });
  });
  after(() => cleanupTempDir(dir));

  it('sign and verify roundtrip', async () => {
    const cred = { type: ['VerifiableCredential', 'Test'], issuer: 'did:key:test', data: 'hello' };
    const envelope = await signEnvelope(ks, cred);
    const key = await ks.currentKey();
    const result = await verifyEnvelope(ks, envelope, key);
    assert.ok(result.valid);
  });

  it('payload is base64 of JSON', async () => {
    const cred = { foo: 'bar' };
    const envelope = await signEnvelope(ks, cred);
    const decoded = JSON.parse(Buffer.from(envelope.payload, 'base64').toString('utf8'));
    assert.equal(decoded.foo, 'bar');
  });

  it('has correct payloadType', async () => {
    const envelope = await signEnvelope(ks, { test: true });
    assert.equal(envelope.payloadType, 'application/vc+json');
  });

  it('wrong key fails verification', async () => {
    const cred = { issuer: 'did:key:test' };
    const envelope = await signEnvelope(ks, cred);
    const fakeKey = { did: 'fake', keyId: 'fake#1', publicKey: new Uint8Array(32).fill(99), algorithm: 'Ed25519' as const };
    const result = await verifyEnvelope(ks, envelope, fakeKey);
    assert.equal(result.valid, false);
  });

  it('tampered payload fails', async () => {
    const cred = { issuer: 'did:key:test', data: 'original' };
    const envelope = await signEnvelope(ks, cred);
    // Tamper with payload
    const tampered = { ...cred, data: 'tampered' };
    envelope.payload = Buffer.from(JSON.stringify(tampered)).toString('base64');
    const key = await ks.currentKey();
    const result = await verifyEnvelope(ks, envelope, key);
    assert.equal(result.valid, false);
  });

  it('rejects wrong payloadType', async () => {
    const envelope = await signEnvelope(ks, { test: true });
    envelope.payloadType = 'text/plain';
    const key = await ks.currentKey();
    const result = await verifyEnvelope(ks, envelope, key);
    assert.equal(result.valid, false);
    assert.ok(result.reason?.includes('payloadType'));
  });

  it('empty signatures returns invalid', async () => {
    const envelope = await signEnvelope(ks, { test: true });
    envelope.signatures = [];
    const key = await ks.currentKey();
    const result = await verifyEnvelope(ks, envelope, key);
    assert.equal(result.valid, false);
  });
});
