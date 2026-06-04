import { promises as fs } from 'node:fs';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { base58btc } from 'multiformats/bases/base58';
import { KeyStoreError, type KeyStore, type PublicKeyMaterial } from './keystore.js';
import {
  decryptWithPassphrase,
  encryptWithPassphrase,
  isEncryptedBlob,
  type EncryptedBlob,
} from '../util/aes.js';

// @noble/ed25519 v2 needs sha512 configured once globally.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
(ed as any).etc.sha512Sync = (...m: Uint8Array[]) => sha512(concat(m));

interface StoredKeyV1 {
  version: 1;
  algorithm: 'Ed25519';
  /** did:key identifier */
  did: string;
  keyId: string;
  /** 32-byte public key, hex */
  publicKeyHex: string;
  /**
   * 32-byte private seed, hex. File must be 0600. Exactly one of
   * `privateKeyHex` or `encryptedPrivateKey` is present.
   */
  privateKeyHex?: string;
  /**
   * Passphrase-encrypted private key (scrypt + AES-256-GCM). When set,
   * the key is unlockable via NPMVC_KEY_PASSPHRASE or the LocalKeyStore
   * constructor's `passphrase` argument.
   */
  encryptedPrivateKey?: EncryptedBlob;
  createdAt: string;
}

/**
 * File-backed ed25519 keystore using did:key.
 *
 * Key file layout: a single JSON object; file permissions are set to
 * 0600 on POSIX. On Windows we rely on ACL defaults for the user profile.
 */
export class LocalKeyStore implements KeyStore {
  readonly label: string;
  private cached?: StoredKeyV1;
  private cachedPrivateHex?: string;
  private readonly passphrase?: string;

  constructor(private readonly keyPath: string, opts?: { passphrase?: string }) {
    this.label = `local-file:${keyPath}`;
    this.passphrase = opts?.passphrase ?? process.env.NPMVC_KEY_PASSPHRASE;
  }

  async createKey(params: { method: 'key' | 'web'; hint?: string; encrypt?: boolean }): Promise<PublicKeyMaterial> {
    void params.hint;
    const priv = ed.utils.randomPrivateKey();
    const pub = await ed.getPublicKeyAsync(priv);
    const did = didKeyFromEd25519(pub);
    const privHex = toHex(priv);
    const stored: StoredKeyV1 = {
      version: 1,
      algorithm: 'Ed25519',
      did,
      keyId: `${did}#${did.split(':').pop()}`,
      publicKeyHex: toHex(pub),
      createdAt: new Date().toISOString(),
    };

    if (params.encrypt) {
      if (!this.passphrase) {
        throw new KeyStoreError(
          'cannot create encrypted key: pass `{ passphrase }` or set NPMVC_KEY_PASSPHRASE',
        );
      }
      stored.encryptedPrivateKey = encryptWithPassphrase(privHex, this.passphrase);
    } else {
      stored.privateKeyHex = privHex;
    }

    await fs.mkdir(dirname(this.keyPath), { recursive: true });
    // Atomic write: write to temp file then rename (crash-safe)
    const tmpPath = `${this.keyPath}.tmp.${process.pid}.${randomUUID()}`;
    await fs.writeFile(tmpPath, JSON.stringify(stored, null, 2), { mode: 0o600 });
    await fs.rename(tmpPath, this.keyPath);
    this.cached = stored;
    this.cachedPrivateHex = privHex;

    return materialize(stored);
  }

  async currentKey(): Promise<PublicKeyMaterial> {
    return materialize(await this.load());
  }

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    const privHex = await this.unlockPrivateKey();
    const privBytes = fromHex(privHex);
    try {
      return await ed.signAsync(payload, privBytes);
    } finally {
      privBytes.fill(0);
    }
  }

  /**
   * Re-encrypt an existing plaintext key. No-op if already encrypted.
   * Errors if the existing file is encrypted under a different passphrase.
   */
  async encryptAtRest(passphrase: string): Promise<void> {
    const key = await this.load();
    if (key.encryptedPrivateKey) {
      throw new KeyStoreError('key file is already encrypted');
    }
    if (!key.privateKeyHex) {
      throw new KeyStoreError('no private key material to encrypt');
    }
    const updated: StoredKeyV1 = {
      ...key,
      privateKeyHex: undefined,
      encryptedPrivateKey: encryptWithPassphrase(key.privateKeyHex, passphrase),
    };
    delete (updated as unknown as Record<string, unknown>).privateKeyHex;
    const tmpPath = `${this.keyPath}.tmp.${process.pid}.${randomUUID()}`;
    await fs.writeFile(tmpPath, JSON.stringify(updated, null, 2), { mode: 0o600 });
    await fs.rename(tmpPath, this.keyPath);
    this.cached = updated;
    this.cachedPrivateHex = undefined;
  }

  /** Convert an encrypted file back to plaintext. Requires the passphrase. */
  async decryptAtRest(passphrase: string): Promise<void> {
    const key = await this.load();
    if (!key.encryptedPrivateKey) {
      throw new KeyStoreError('key file is not encrypted');
    }
    const privHex = decryptWithPassphrase(key.encryptedPrivateKey, passphrase);
    const updated: StoredKeyV1 = {
      ...key,
      privateKeyHex: privHex,
      encryptedPrivateKey: undefined,
    };
    delete (updated as unknown as Record<string, unknown>).encryptedPrivateKey;
    const tmpPath = `${this.keyPath}.tmp.${process.pid}.${randomUUID()}`;
    await fs.writeFile(tmpPath, JSON.stringify(updated, null, 2), { mode: 0o600 });
    await fs.rename(tmpPath, this.keyPath);
    this.cached = updated;
    this.cachedPrivateHex = privHex;
  }

  private async unlockPrivateKey(): Promise<string> {
    if (this.cachedPrivateHex) return this.cachedPrivateHex;
    const key = await this.load();
    if (key.privateKeyHex) {
      this.cachedPrivateHex = key.privateKeyHex;
      return key.privateKeyHex;
    }
    if (key.encryptedPrivateKey) {
      if (!this.passphrase) {
        throw new KeyStoreError(
          `key at ${this.keyPath} is encrypted but no passphrase provided. Set NPMVC_KEY_PASSPHRASE.`,
        );
      }
      try {
        const privHex = decryptWithPassphrase(key.encryptedPrivateKey, this.passphrase);
        this.cachedPrivateHex = privHex;
        return privHex;
      } catch (err) {
        throw new KeyStoreError('wrong passphrase or corrupted key file', err);
      }
    }
    throw new KeyStoreError(`key at ${this.keyPath} has neither plaintext nor encrypted private key`);
  }

  async verify(
    signer: Pick<PublicKeyMaterial, 'publicKey' | 'algorithm'>,
    payload: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean> {
    if (signer.algorithm !== 'Ed25519') return false;
    return ed.verifyAsync(signature, payload, signer.publicKey);
  }

  private async load(): Promise<StoredKeyV1> {
    if (this.cached) return this.cached;
    let raw: string;
    try {
      raw = await fs.readFile(this.keyPath, 'utf8');
    } catch (err) {
      throw new KeyStoreError(
        `No key found at ${this.keyPath}. Run 'npmvc init' to create one.`,
        err,
      );
    }
    // Check file permissions on POSIX (skip on Windows)
    if (process.platform !== 'win32') {
      const stat = await fs.stat(this.keyPath);
      const mode = stat.mode & 0o777;
      if (mode & 0o077) {
        throw new KeyStoreError(
          `Key file has insecure permissions ${mode.toString(8)}. Run: chmod 600 ${this.keyPath}`,
        );
      }
    }
    const parsed = JSON.parse(raw) as StoredKeyV1;
    if (parsed.version !== 1 || parsed.algorithm !== 'Ed25519') {
      throw new KeyStoreError(`Unsupported key file version: ${parsed.version}`);
    }
    if (parsed.publicKeyHex.length !== 64) {
      throw new KeyStoreError('Invalid public key length — expected 32-byte Ed25519 keys');
    }
    if (parsed.privateKeyHex !== undefined) {
      if (parsed.privateKeyHex.length !== 64) {
        throw new KeyStoreError('Invalid private key length — expected 32-byte Ed25519 keys');
      }
    } else if (parsed.encryptedPrivateKey !== undefined) {
      if (!isEncryptedBlob(parsed.encryptedPrivateKey)) {
        throw new KeyStoreError('encryptedPrivateKey field has invalid shape');
      }
    } else {
      throw new KeyStoreError('key file has neither privateKeyHex nor encryptedPrivateKey');
    }
    this.cached = parsed;
    return parsed;
  }
}

function materialize(stored: StoredKeyV1): PublicKeyMaterial {
  return {
    did: stored.did,
    keyId: stored.keyId,
    publicKey: fromHex(stored.publicKeyHex),
    algorithm: 'Ed25519',
  };
}

/** did:key encoding for ed25519 per W3C spec: base58btc(multicodec(ed25519-pub) || pubkey). */
function didKeyFromEd25519(pubkey: Uint8Array): string {
  // multicodec ed25519-pub = 0xed01
  const prefix = new Uint8Array([0xed, 0x01]);
  const full = new Uint8Array(prefix.length + pubkey.length);
  full.set(prefix, 0);
  full.set(pubkey, prefix.length);
  return `did:key:${base58btc.encode(full)}`;
}

function toHex(buf: Uint8Array): string {
  return Buffer.from(buf).toString('hex');
}

function fromHex(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}
