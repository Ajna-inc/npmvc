import { promises as fs, openSync, closeSync, fstatSync, readFileSync, constants as fsConstants } from 'node:fs';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';
import { randomUUID, scryptSync, createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

/**
 * Small symmetric-crypto helper used by both the wallet (passphrase-
 * protected private key) and the registry-token store (machine-key-
 * protected). Two derivation modes:
 *
 *   passphrase mode  — scrypt(passphrase, salt) → 32-byte key
 *   machine mode     — read 32 random bytes from ~/.npmvc/.machine-key
 *
 * Output blob format (JSON):
 *   { v: 1, alg: "aes-256-gcm", kdf: "scrypt|machine",
 *     salt?: hex, iv: hex, tag: hex, ct: hex }
 */

export interface EncryptedBlob {
  v: 1;
  alg: 'aes-256-gcm';
  kdf: 'scrypt' | 'machine';
  /** Hex-encoded salt; only present when `kdf === 'scrypt'`. */
  salt?: string;
  iv: string;
  tag: string;
  ct: string;
}

const SCRYPT_N = 1 << 15; // 32768 — interactive-login friendly, ~50ms on modern hardware
const SCRYPT_r = 8;
const SCRYPT_p = 1;
// Node's scrypt defaults to maxmem = 32MB, just below what our params
// need (128 * N * r ≈ 32MB). Raise to 64MB so the call doesn't fail.
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

/** Minimum passphrase length enforced at encrypt time. */
export const MIN_PASSPHRASE_LENGTH = 8;

export function encryptWithPassphrase(plaintext: string, passphrase: string): EncryptedBlob {
  if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
  }
  const salt = randomBytes(16);
  const key = scryptSync(passphrase, salt, 32, {
    N: SCRYPT_N,
    r: SCRYPT_r,
    p: SCRYPT_p,
    maxmem: SCRYPT_MAXMEM,
  });
  const { iv, tag, ct } = aesGcmEncrypt(plaintext, key);
  return {
    v: 1,
    alg: 'aes-256-gcm',
    kdf: 'scrypt',
    salt: salt.toString('hex'),
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    ct: ct.toString('hex'),
  };
}

export function decryptWithPassphrase(blob: EncryptedBlob, passphrase: string): string {
  if (blob.kdf !== 'scrypt' || !blob.salt) {
    throw new Error(`encryptedBlob is not passphrase-protected (kdf=${blob.kdf})`);
  }
  const salt = Buffer.from(blob.salt, 'hex');
  const key = scryptSync(passphrase, salt, 32, {
    N: SCRYPT_N,
    r: SCRYPT_r,
    p: SCRYPT_p,
    maxmem: SCRYPT_MAXMEM,
  });
  return aesGcmDecrypt(blob, key);
}

export async function encryptWithMachineKey(plaintext: string): Promise<EncryptedBlob> {
  const key = await getOrCreateMachineKey();
  const { iv, tag, ct } = aesGcmEncrypt(plaintext, key);
  return {
    v: 1,
    alg: 'aes-256-gcm',
    kdf: 'machine',
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    ct: ct.toString('hex'),
  };
}

export async function decryptWithMachineKey(blob: EncryptedBlob): Promise<string> {
  if (blob.kdf !== 'machine') {
    throw new Error(`encryptedBlob is not machine-protected (kdf=${blob.kdf})`);
  }
  const key = await getOrCreateMachineKey();
  return aesGcmDecrypt(blob, key);
}

function aesGcmEncrypt(plaintext: string, key: Buffer): { iv: Buffer; tag: Buffer; ct: Buffer } {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { iv, tag, ct };
}

function aesGcmDecrypt(blob: EncryptedBlob, key: Buffer): string {
  const iv = Buffer.from(blob.iv, 'hex');
  const tag = Buffer.from(blob.tag, 'hex');
  const ct = Buffer.from(blob.ct, 'hex');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return pt.toString('utf8');
}

/**
 * Machine-key file: 32 random bytes at `~/.npmvc/.machine-key`, mode 0600.
 * Lazily generated on first use. Provides at-rest protection against
 * casual leaks (backup archives, accidental commits) — does NOT protect
 * against an attacker with same-UID access to the user's home directory.
 *
 * Hardening:
 *   - reads use `O_NOFOLLOW` so a symlink swap can't redirect the read
 *     at a sensitive file (e.g. /etc/passwd)
 *   - `fstat` the open handle so the mode check is on the same inode
 *     we just read (no TOCTOU window)
 *   - creates use `wx` (exclusive); if a concurrent process wins the
 *     race, fall back to reading the winning file
 */
export async function getOrCreateMachineKey(): Promise<Buffer> {
  const path = machineKeyPath();
  if (existsSync(path)) {
    return readMachineKeySafely(path);
  }
  await fs.mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const key = randomBytes(32);
  try {
    // Exclusive create — fails if another process beat us to it.
    await fs.writeFile(path, key, { mode: 0o600, flag: 'wx' });
    return key;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
      // Lost the race. Read whatever the winner wrote so subsequent
      // decrypts that depend on this key (encrypted by the winner) work.
      return readMachineKeySafely(path);
    }
    throw err;
  }
}

function readMachineKeySafely(path: string): Buffer {
  // O_NOFOLLOW so a malicious symlink can't redirect us to another file.
  // O_NOFOLLOW is POSIX; on Windows openSync ignores the flag, which is
  // acceptable since the threat model there is different anyway.
  const fd = openSync(
    path,
    fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0),
  );
  try {
    if (process.platform !== 'win32') {
      const st = fstatSync(fd);
      if ((st.mode & 0o777) & 0o077) {
        throw new Error(
          `machine key has insecure permissions ${(st.mode & 0o777).toString(8)}. Run: chmod 600 ${path}`,
        );
      }
    }
    const buf = readFileSync(fd);
    if (buf.length !== 32) {
      throw new Error(`machine key at ${path} has invalid length ${buf.length}`);
    }
    return buf;
  } finally {
    closeSync(fd);
  }
}

function machineKeyPath(): string {
  return join(homedir(), '.npmvc', '.machine-key');
}

/** Shape guard for parsed JSON before treating it as EncryptedBlob. */
export function isEncryptedBlob(x: unknown): x is EncryptedBlob {
  if (!x || typeof x !== 'object') return false;
  const o = x as Record<string, unknown>;
  return (
    o.v === 1 &&
    o.alg === 'aes-256-gcm' &&
    (o.kdf === 'scrypt' || o.kdf === 'machine') &&
    typeof o.iv === 'string' &&
    typeof o.tag === 'string' &&
    typeof o.ct === 'string'
  );
}
