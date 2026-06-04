import { describe, it, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { createTempDir, cleanupTempDir, runCli, runCliExpectFail } from '../setup.js';

describe('Encryption Attacks', () => {
  let dir: string;
  let keyPath: string;

  before(() => {
    dir = createTempDir();
    keyPath = `${dir}/key.json`;
    runCli(`init --key-path ${keyPath} --force`);
  });
  after(() => cleanupTempDir(dir));

  it('correct passphrase roundtrip', () => {
    const encPath = `${dir}/key.enc`;
    const output = runCli(`wallet export --passphrase strongpass123 --key-path ${keyPath}`);
    writeFileSync(encPath, output);
    const keyBefore = readFileSync(keyPath, 'utf8');
    const importKeyPath = `${dir}/imported.json`;
    runCli(`wallet import --passphrase strongpass123 --input ${encPath} --key-path ${importKeyPath}`);
    const keyAfter = JSON.parse(readFileSync(importKeyPath, 'utf8'));
    const keyOrig = JSON.parse(keyBefore);
    assert.equal(keyAfter.did, keyOrig.did);
  });

  it('wrong passphrase throws', () => {
    const encPath = `${dir}/key.enc`;
    const output = runCli(`wallet export --passphrase correctpass --key-path ${keyPath}`);
    writeFileSync(encPath, output);
    const importPath = `${dir}/wrongpass.json`;
    const err = runCliExpectFail(`wallet import --passphrase WRONGPASS --input ${encPath} --key-path ${importPath}`);
    // AES-GCM should fail with auth tag mismatch
    assert.ok(err.length > 0);
  });

  it('truncated ciphertext throws', () => {
    const encPath = `${dir}/trunc.enc`;
    const output = runCli(`wallet export --passphrase testpass --key-path ${keyPath}`);
    const blob = JSON.parse(output.trim());
    blob.ct = blob.ct.slice(0, 10); // truncate
    writeFileSync(encPath, JSON.stringify(blob));
    const importPath = `${dir}/trunc-import.json`;
    const err = runCliExpectFail(`wallet import --passphrase testpass --input ${encPath} --key-path ${importPath}`);
    assert.ok(err.length > 0);
  });

  it('modified ciphertext throws', () => {
    const encPath = `${dir}/mod.enc`;
    const output = runCli(`wallet export --passphrase testpass --key-path ${keyPath}`);
    const blob = JSON.parse(output.trim());
    // Flip a byte in the ciphertext
    const ctBuf = Buffer.from(blob.ct, 'hex');
    ctBuf[0] = ctBuf[0]! ^ 0xff;
    blob.ct = ctBuf.toString('hex');
    writeFileSync(encPath, JSON.stringify(blob));
    const importPath = `${dir}/mod-import.json`;
    const err = runCliExpectFail(`wallet import --passphrase testpass --input ${encPath} --key-path ${importPath}`);
    assert.ok(err.length > 0);
  });
});
