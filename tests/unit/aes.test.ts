import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { createTempDir, cleanupTempDir } from '../setup.js';
import {
  encryptWithPassphrase,
  decryptWithPassphrase,
  encryptWithMachineKey,
  decryptWithMachineKey,
  isEncryptedBlob,
} from '../../src/util/aes.js';

describe('passphrase-encrypted blobs', () => {
  it('round-trips a plaintext through encrypt/decrypt', () => {
    const blob = encryptWithPassphrase('hello world', 'correct horse battery staple');
    assert.equal(blob.alg, 'aes-256-gcm');
    assert.equal(blob.kdf, 'scrypt');
    assert.ok(blob.salt);
    const back = decryptWithPassphrase(blob, 'correct horse battery staple');
    assert.equal(back, 'hello world');
  });

  it('rejects wrong passphrase', () => {
    const blob = encryptWithPassphrase('secret', 'rightpass');
    assert.throws(() => decryptWithPassphrase(blob, 'wrongpass'));
  });

  it('rejects machine-mode blob when passphrase is required', () => {
    const blob = encryptWithPassphrase('secret', 'rightpass');
    blob.kdf = 'machine';
    assert.throws(() => decryptWithPassphrase(blob, 'rightpass'));
  });

  it('refuses passphrases shorter than 8 characters', () => {
    assert.throws(() => encryptWithPassphrase('x', ''));
    assert.throws(() => encryptWithPassphrase('x', 'short'));
  });

  it('isEncryptedBlob validates shape', () => {
    assert.equal(isEncryptedBlob(null), false);
    assert.equal(isEncryptedBlob({ v: 1, alg: 'aes-256-gcm' }), false);
    const blob = encryptWithPassphrase('x', 'pwpwpwpw');
    assert.equal(isEncryptedBlob(blob), true);
  });
});

describe('machine-key-encrypted blobs', () => {
  let tmp: string;
  let savedHome: string | undefined;
  before(() => {
    tmp = createTempDir();
    savedHome = process.env.HOME;
    process.env.HOME = tmp;
  });
  after(() => {
    if (savedHome !== undefined) process.env.HOME = savedHome;
    else delete process.env.HOME;
    cleanupTempDir(tmp);
  });

  it('round-trips through encrypt/decrypt with implicit key creation', async () => {
    const blob = await encryptWithMachineKey('top secret');
    assert.equal(blob.kdf, 'machine');
    assert.equal(blob.salt, undefined);
    const back = await decryptWithMachineKey(blob);
    assert.equal(back, 'top secret');
  });

  it('machine-key file is created at expected path', async () => {
    const { promises: fs } = await import('node:fs');
    const exists = await fs
      .stat(join(tmp, '.npmvc', '.machine-key'))
      .then(() => true)
      .catch(() => false);
    assert.equal(exists, true);
  });
});
