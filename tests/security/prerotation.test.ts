import { describe, it, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { createTempDir, cleanupTempDir, createTestWebVHKey } from '../setup.js';
import { rotateWebVHKey } from '../../src/did/webvh-update.js';
import { computeNextKeyHash } from '../../src/did/webvh-create.js';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(ed as any).etc.sha512Sync = (...m: Uint8Array[]) => {
  const total = m.reduce((n: number, c: Uint8Array) => n + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of m) { out.set(c, off); off += c.length; }
  return sha512(out);
};

describe('Pre-rotation Attacks', () => {
  let dir: string;

  before(() => { dir = createTempDir(); });
  after(() => { cleanupTempDir(dir); });

  it('rotation with correct backup key succeeds', async () => {
    const { keyPath, didLogPath } = createTestWebVHKey(`${dir}/rot-correct`);
    const keyData = JSON.parse(readFileSync(keyPath, 'utf8'));

    const newPriv = ed.utils.randomPrivateKey();
    const newPub = await ed.getPublicKeyAsync(newPriv);

    // Backup key was committed at creation
    const result = await rotateWebVHKey({
      didLogPath,
      oldPrivateKeyHex: keyData.privateKeyHex,
      newPublicKeyHex: keyData.backupPublicKeyHex,
      newPrivateKeyHex: keyData.backupPrivateKeyHex,
    });

    assert.ok(result.newDid);
    const log = readFileSync(didLogPath, 'utf8');
    const entries = log.trim().split('\n').filter(Boolean);
    assert.equal(entries.length, 2);
  });

  it('rotation with wrong key when pre-rotation active throws', async () => {
    const subdir = `${dir}/prerot-wrong`;
    const { keyPath, didLogPath } = createTestWebVHKey(subdir);
    const keyData = JSON.parse(readFileSync(keyPath, 'utf8'));

    // Generate an ATTACKER key (not the committed backup)
    const attackerPriv = ed.utils.randomPrivateKey();
    const attackerPub = await ed.getPublicKeyAsync(attackerPriv);

    await assert.rejects(
      () => rotateWebVHKey({
        didLogPath,
        oldPrivateKeyHex: keyData.privateKeyHex,
        newPublicKeyHex: Buffer.from(attackerPub).toString('hex'),
        newPrivateKeyHex: Buffer.from(attackerPriv).toString('hex'),
      }),
      /Pre-rotation violation/,
    );
  });

  it('rotation on deactivated DID throws', async () => {
    const subdir = `${dir}/deactivated`;
    const { keyPath, didLogPath } = createTestWebVHKey(subdir);
    const keyData = JSON.parse(readFileSync(keyPath, 'utf8'));

    // Manually mark as deactivated by modifying the last entry
    const log = readFileSync(didLogPath, 'utf8');
    const entry = JSON.parse(log.trim());
    entry.parameters.deactivated = true;
    writeFileSync(didLogPath, JSON.stringify(entry));

    await assert.rejects(
      () => rotateWebVHKey({
        didLogPath,
        oldPrivateKeyHex: keyData.privateKeyHex,
        newPublicKeyHex: keyData.backupPublicKeyHex,
        newPrivateKeyHex: keyData.backupPrivateKeyHex,
      }),
      /deactivated/i,
    );
  });
});
