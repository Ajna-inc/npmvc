import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { base58btc } from 'multiformats/bases/base58';
import { KeyStoreError, type KeyStore, type PublicKeyMaterial } from './keystore.js';

// @noble/ed25519 v2 needs sha512 configured
// eslint-disable-next-line @typescript-eslint/no-explicit-any
(ed as any).etc.sha512Sync = (...m: Uint8Array[]) => sha512(concat(m));

/**
 * KeyStore backed by the NPMVC_KEY environment variable.
 *
 * Parses the key JSON directly from the env var value (raw JSON or
 * base64-encoded JSON). No file on disk needed — perfect for CI
 * where secrets are injected as environment variables.
 *
 * Usage in GitHub Actions:
 *   env:
 *     NPMVC_KEY: ${{ secrets.NPMVC_KEY }}
 *   run: npmvc attest
 */

interface StoredKeyV1 {
  version: 1;
  algorithm: 'Ed25519';
  did: string;
  keyId: string;
  publicKeyHex: string;
  privateKeyHex: string;
  createdAt: string;
}

export class EnvKeyStore implements KeyStore {
  readonly label = 'env:NPMVC_KEY';
  private parsed: StoredKeyV1;

  constructor(envValue: string) {
    let json: string;
    // Try raw JSON first, then base64
    if (envValue.trim().startsWith('{')) {
      json = envValue;
    } else {
      try {
        json = Buffer.from(envValue, 'base64').toString('utf8');
      } catch {
        throw new KeyStoreError('NPMVC_KEY is not valid JSON or base64-encoded JSON');
      }
    }

    try {
      this.parsed = JSON.parse(json) as StoredKeyV1;
    } catch {
      throw new KeyStoreError('NPMVC_KEY contains invalid JSON');
    }

    if (this.parsed.version !== 1 || this.parsed.algorithm !== 'Ed25519') {
      throw new KeyStoreError(`Unsupported key format in NPMVC_KEY: version=${this.parsed.version}`);
    }
    if (!this.parsed.did || !this.parsed.keyId || !this.parsed.publicKeyHex || !this.parsed.privateKeyHex) {
      throw new KeyStoreError('NPMVC_KEY missing required fields: did, keyId, publicKeyHex, privateKeyHex');
    }
  }

  async createKey(_params: { method: 'key' | 'web' }): Promise<PublicKeyMaterial> {
    throw new KeyStoreError('Cannot create keys via NPMVC_KEY env var. Use `npmvc init` locally first.');
  }

  async currentKey(): Promise<PublicKeyMaterial> {
    return {
      did: this.parsed.did,
      keyId: this.parsed.keyId,
      publicKey: fromHex(this.parsed.publicKeyHex),
      algorithm: 'Ed25519',
    };
  }

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    const privBytes = fromHex(this.parsed.privateKeyHex);
    try {
      return await ed.signAsync(payload, privBytes);
    } finally {
      privBytes.fill(0);
    }
  }

  async verify(
    signer: Pick<PublicKeyMaterial, 'publicKey' | 'algorithm'>,
    payload: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean> {
    if (signer.algorithm !== 'Ed25519') return false;
    return ed.verifyAsync(signature, payload, signer.publicKey);
  }
}

function fromHex(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) { out.set(c, offset); offset += c.length; }
  return out;
}
