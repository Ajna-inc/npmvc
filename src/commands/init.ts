import pc from 'picocolors';
import { promises as fs } from 'node:fs';
import { dirname, join } from 'node:path';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { LocalKeyStore } from '../wallet/local.js';
import { defaultKeyPath } from '../wallet/factory.js';
import { createWebVHDid, computeNextKeyHash } from '../did/webvh-create.js';
import { verifyGuardian, type RecoveryConfig } from '../wallet/recovery.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(ed as any).etc.sha512Sync = (...m: Uint8Array[]) => sha512(concat(m));

export interface InitOptions {
  force?: boolean;
  keyPath?: string;
  method?: 'key' | 'webvh';
  registry?: string;
  guardians?: string;
  threshold?: number;
  backupPassphrase?: string;
  backupPath?: string;
  /**
   * Encrypt the key file at rest using `passphrase`. Subsequent
   * `npmvc attest` / `verify` etc. then require `NPMVC_KEY_PASSPHRASE`.
   */
  encrypt?: boolean;
  passphrase?: string;
}

export async function initCommand(opts: InitOptions): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  const method = opts.method ?? 'key';

  // Check existing key
  if (!opts.force) {
    try {
      const existing = JSON.parse(await fs.readFile(keyPath, 'utf8')) as { did?: string };
      if (existing.did) {
        console.log(pc.yellow('Key already exists:'), existing.did);
        console.log('Use --force to overwrite.');
        return;
      }
    } catch { /* no key */ }
  }

  // Resolve at-rest encryption preference.
  let encryption: { passphrase: string } | null = null;
  if (opts.encrypt) {
    const pass = opts.passphrase ?? process.env.NPMVC_KEY_PASSPHRASE;
    if (!pass) {
      console.error(
        pc.red('--encrypt requires --passphrase or NPMVC_KEY_PASSPHRASE env var'),
      );
      process.exitCode = 1;
      return;
    }
    encryption = { passphrase: pass };
  }

  // Create the key
  let keyData: Record<string, unknown>;
  if (method === 'webvh') {
    if (encryption) {
      console.log(pc.yellow('⚠ --encrypt is not yet supported for did:webvh; key written plaintext.'));
    }
    keyData = await createWebVHKey(keyPath, opts);
  } else {
    keyData = await createDidKey(keyPath, encryption);
  }

  if (!keyData.did) return; // error during creation

  // --- Guardian setup ---
  if (opts.guardians) {
    const guardianDids = opts.guardians.split(',').map((d) => d.trim()).filter(Boolean);
    if (guardianDids.length < 2) {
      console.log(pc.yellow('⚠ at least 2 guardians recommended for recovery'));
    }
    const threshold = opts.threshold ?? 2;
    if (threshold > guardianDids.length) {
      console.error(pc.red(`threshold (${threshold}) cannot exceed guardian count (${guardianDids.length})`));
      process.exitCode = 1;
      return;
    }

    console.log();
    console.log(pc.bold('Verifying guardians...'));
    const guardians = [];
    for (const did of guardianDids) {
      const result = await verifyGuardian(did, opts.registry);
      guardians.push({
        did,
        addedAt: new Date().toISOString(),
        verified: result.verified,
      });
      const icon = result.verified ? pc.green('✓') : pc.yellow('⚠');
      console.log(`  ${icon} ${did.length > 44 ? did.slice(0, 40) + '...' : did}  ${pc.dim(result.reason)}`);
    }

    const recovery: RecoveryConfig = { threshold, guardians };
    keyData.recovery = recovery;

    // Re-write key file with recovery config
    const tmpPath = `${keyPath}.tmp.${process.pid}`;
    await fs.writeFile(tmpPath, JSON.stringify(keyData, null, 2), { mode: 0o600 });
    await fs.rename(tmpPath, keyPath);

    console.log();
    console.log(pc.green(`✓ Recovery guardians configured (${threshold} of ${guardians.length})`));
  }

  // --- Encrypted backup ---
  if (opts.backupPassphrase) {
    if (opts.backupPassphrase.length < 8) {
      console.log(pc.yellow('⚠ passphrase is very short — use 8+ characters'));
    }
    const { webcrypto } = await import('node:crypto');
    const crypto = webcrypto as unknown as Crypto;
    const keyJson = await fs.readFile(keyPath, 'utf8');

    const salt = new Uint8Array(16);
    crypto.getRandomValues(salt);
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);

    const keyMaterial = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(opts.backupPassphrase), 'PBKDF2', false, ['deriveKey'],
    );
    const aesKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: salt as BufferSource, iterations: 100_000, hash: 'SHA-256' },
      keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt'],
    );
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv as BufferSource }, aesKey,
        new TextEncoder().encode(keyJson) as BufferSource,
      ),
    );

    const blob = JSON.stringify({
      v: 1,
      salt: Buffer.from(salt).toString('hex'),
      iv: Buffer.from(iv).toString('hex'),
      ct: Buffer.from(ct).toString('hex'),
    });

    const backupPath = opts.backupPath ?? join(dirname(keyPath), 'key.enc');
    await fs.writeFile(backupPath, blob, { mode: 0o600 });

    console.log();
    console.log(pc.green('✓ Encrypted backup saved'));
    console.log(`  backup:  ${backupPath}`);
    console.log(pc.dim(`  restore: npmvc wallet import --passphrase "..." --input ${backupPath}`));
  }

  // --- Final guidance ---
  const did = keyData.did as string;
  if (!opts.guardians && !opts.backupPassphrase) {
    console.log();
    console.log(pc.yellow('⚠ No backup or recovery configured.'));
    console.log(pc.yellow('  If you lose this key, you lose your publisher identity.'));
    console.log();
    console.log(pc.dim('Set up now:'));
    console.log(pc.dim('  npmvc wallet add-guardian --did did:key:z6MkFRIEND...'));
    console.log(pc.dim('  npmvc wallet export --passphrase "..." > key.enc'));
  }

  console.log();
  console.log(pc.dim('Next:'));
  console.log(pc.dim(`  1. Add "publisher": "${did}" to your package.json`));
  console.log(pc.dim('  2. npm pkg set scripts.prepack="npmvc attest"'));
  if (opts.registry) {
    console.log(pc.dim(`  3. npmvc register --name <name> --registry ${opts.registry}`));
  }
}

// --- did:key creation ---

async function createDidKey(
  keyPath: string,
  encryption: { passphrase: string } | null,
): Promise<Record<string, unknown>> {
  const keystore = new LocalKeyStore(keyPath, encryption ?? undefined);
  const key = await keystore.createKey({ method: 'key', encrypt: !!encryption });
  console.log(pc.green('✓ DID created (did:key)'));
  console.log(`  did:     ${key.did}`);
  console.log(`  stored:  ${keyPath}${encryption ? '  (encrypted)' : ''}`);
  if (encryption) {
    console.log(
      pc.dim('  every npmvc command now needs NPMVC_KEY_PASSPHRASE set.'),
    );
  }
  return JSON.parse(await fs.readFile(keyPath, 'utf8'));
}

// --- did:webvh creation ---

async function createWebVHKey(keyPath: string, opts: InitOptions): Promise<Record<string, unknown>> {
  const registry = opts.registry;
  if (!registry) {
    console.error(pc.red('--registry is required for did:webvh'));
    process.exitCode = 1;
    return {};
  }

  const privKey = ed.utils.randomPrivateKey();
  const pubKey = await ed.getPublicKeyAsync(privKey);
  const backupPriv = ed.utils.randomPrivateKey();
  const backupPub = await ed.getPublicKeyAsync(backupPriv);
  const nextKeyHash = computeNextKeyHash(toHex(backupPub));
  const domain = registry.replace(/^https?:\/\//, '');
  const issuerName = inferIssuerName();

  const result = await createWebVHDid(toHex(privKey), toHex(pubKey), {
    domain, path: `issuers/${issuerName}`, nextKeyHash, portable: true,
  });

  const keyData: Record<string, unknown> = {
    version: 1, algorithm: 'Ed25519',
    did: result.did, keyId: `${result.did}#key-1`,
    publicKeyHex: result.publicKeyHex, privateKeyHex: result.privateKeyHex,
    createdAt: new Date().toISOString(),
    method: 'webvh', scid: result.scid, publicKeyMultibase: result.publicKeyMultibase,
    backupPublicKeyHex: toHex(backupPub), backupPrivateKeyHex: toHex(backupPriv), nextKeyHash,
  };

  await fs.mkdir(dirname(keyPath), { recursive: true });
  const tmpPath = `${keyPath}.tmp.${process.pid}`;
  await fs.writeFile(tmpPath, JSON.stringify(keyData, null, 2), { mode: 0o600 });
  await fs.rename(tmpPath, keyPath);

  const didLogPath = join(dirname(keyPath), 'did.jsonl');
  await fs.writeFile(didLogPath, result.didLogEntry + '\n');

  console.log(pc.green('✓ DID created (did:webvh)'));
  console.log(`  did:     ${result.did}`);
  console.log(`  scid:    ${result.scid}`);
  console.log(`  key:     ${keyPath}`);
  console.log(`  prerot:  ${pc.dim('backup key committed')}`);
  return keyData;
}

function inferIssuerName(): string {
  try {
    const { execSync } = require('node:child_process') as typeof import('node:child_process');
    const remote = execSync('git remote get-url origin', { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
    const match = remote.match(/[/:]([^/]+?)(?:\.git)?$/);
    if (match?.[1]) return match[1].toLowerCase();
  } catch { /* ignore */ }
  return `issuer-${Date.now().toString(36)}`;
}

function toHex(buf: Uint8Array): string { return Buffer.from(buf).toString('hex'); }

function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) { out.set(c, offset); offset += c.length; }
  return out;
}
