import pc from 'picocolors';
import { promises as fs } from 'node:fs';
import { existsSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { defaultKeyPath } from '../wallet/factory.js';
import { LocalKeyStore } from '../wallet/local.js';

const crypto = webcrypto as unknown as Crypto;

/**
 * `npmvc wallet export --passphrase "..."` — encrypt the key file
 * with AES-256-GCM and print to stdout.
 *
 * The output is safe to store in 1Password, a git repo, or anywhere
 * else — it cannot be decrypted without the passphrase.
 */
export async function walletExportCommand(opts: {
  passphrase: string;
  keyPath?: string;
}): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  if (!existsSync(keyPath)) {
    throw new Error(`No key found at ${keyPath}. Run 'npmvc init' first.`);
  }
  if (opts.passphrase.length < 8) {
    const pc = (await import('picocolors')).default;
    console.error(pc.yellow('⚠ passphrase is very short — use 8+ characters for security'));
  }
  const keyJson = await fs.readFile(keyPath, 'utf8');
  const encrypted = await encryptKey(keyJson, opts.passphrase);
  // Print to stdout so it can be piped: npmvc wallet export > key.enc
  process.stdout.write(encrypted + '\n');
}

/**
 * `npmvc wallet import --passphrase "..." --input key.enc` — decrypt
 * an exported key and store it.
 */
export async function walletImportCommand(opts: {
  passphrase: string;
  input: string;
  keyPath?: string;
}): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  const encrypted = await fs.readFile(opts.input, 'utf8');
  const keyJson = await decryptKey(encrypted.trim(), opts.passphrase);

  // Validate it's a real key file
  const parsed = JSON.parse(keyJson) as { did?: string; version?: number };
  if (!parsed.did || parsed.version !== 1) {
    throw new Error('Decrypted content is not a valid key file.');
  }

  await fs.mkdir(keyPath.replace(/\/[^/]+$/, ''), { recursive: true });
  await fs.writeFile(keyPath, keyJson, { mode: 0o600 });

  console.log(pc.green('✓ key imported'));
  console.log(`  did:    ${parsed.did}`);
  console.log(`  stored: ${keyPath}  (mode 0600)`);
}

// --- AES-256-GCM encryption using webcrypto (zero deps) ---

interface EncryptedBlob {
  v: 1;
  salt: string;  // hex
  iv: string;    // hex
  ct: string;    // hex (ciphertext + tag)
}

async function encryptKey(plaintext: string, passphrase: string): Promise<string> {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations: 100_000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      aesKey,
      new TextEncoder().encode(plaintext) as BufferSource,
    ),
  );

  const blob: EncryptedBlob = {
    v: 1,
    salt: toHex(salt),
    iv: toHex(iv),
    ct: toHex(ct),
  };
  return JSON.stringify(blob);
}

async function decryptKey(encrypted: string, passphrase: string): Promise<string> {
  const blob = JSON.parse(encrypted) as EncryptedBlob;
  if (blob.v !== 1) throw new Error(`Unsupported encrypted key version: ${blob.v}`);

  const salt = fromHex(blob.salt);
  const iv = fromHex(blob.iv);
  const ct = fromHex(blob.ct);

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations: 100_000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );

  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    aesKey,
    ct as BufferSource,
  );

  return new TextDecoder().decode(plaintext);
}

/**
 * `npmvc wallet rotate` — rotate the publisher key using did:webvh
 * pre-rotation. The old key signs the rotation, the backup key becomes
 * the new active key, and a new backup is generated.
 */
export async function walletRotateCommand(opts: {
  keyPath?: string;
  registry?: string;
}): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  if (!existsSync(keyPath)) {
    throw new Error(`No key at ${keyPath}. Run 'npmvc init --method webvh' first.`);
  }

  const keyData = JSON.parse(await fs.readFile(keyPath, 'utf8')) as {
    method?: string;
    did: string;
    privateKeyHex: string;
    backupPublicKeyHex?: string;
    backupPrivateKeyHex?: string;
  };

  if (keyData.method !== 'webvh') {
    console.error(pc.red('Key rotation requires did:webvh.'));
    console.error(pc.dim('Recreate with: npmvc init --method webvh --registry https://npmvc.com --force'));
    process.exitCode = 1;
    return;
  }

  if (!keyData.backupPublicKeyHex || !keyData.backupPrivateKeyHex) {
    console.error(pc.red('No backup key found for pre-rotation. Cannot rotate.'));
    process.exitCode = 1;
    return;
  }

  const { dirname, join } = await import('node:path');
  const didLogPath = join(dirname(keyPath), 'did.jsonl');
  if (!existsSync(didLogPath)) {
    console.error(pc.red(`No DID log at ${didLogPath}. Cannot rotate.`));
    process.exitCode = 1;
    return;
  }

  // Generate a new backup key for the NEXT rotation
  const ed = await import('@noble/ed25519');
  const { sha512 } = await import('@noble/hashes/sha512');
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (ed as any).etc.sha512Sync = (...m: Uint8Array[]) => {
    const total = m.reduce((n, c) => n + c.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const c of m) { out.set(c, offset); offset += c.length; }
    return sha512(out);
  };

  const newBackupPriv = ed.utils.randomPrivateKey();
  const newBackupPub = await ed.getPublicKeyAsync(newBackupPriv);
  const { computeNextKeyHash } = await import('../did/webvh-create.js');
  const nextNextKeyHash = computeNextKeyHash(toHex(newBackupPub));

  // Rotate: old key signs, backup key becomes active
  const { rotateWebVHKey } = await import('../did/webvh-update.js');
  const result = await rotateWebVHKey({
    didLogPath,
    oldPrivateKeyHex: keyData.privateKeyHex,
    newPublicKeyHex: keyData.backupPublicKeyHex,
    newPrivateKeyHex: keyData.backupPrivateKeyHex,
    nextNextKeyHash,
  });

  // Update key file: backup becomes active, new backup generated
  const updatedKey = {
    ...keyData,
    publicKeyHex: result.newPublicKeyHex,
    privateKeyHex: result.newPrivateKeyHex,
    keyId: `${result.newDid}#key-${countLogEntries(didLogPath)}`,
    backupPublicKeyHex: toHex(newBackupPub),
    backupPrivateKeyHex: toHex(newBackupPriv),
    nextKeyHash: nextNextKeyHash,
    rotatedAt: new Date().toISOString(),
  };
  await fs.writeFile(keyPath, JSON.stringify(updatedKey, null, 2), { mode: 0o600 });

  console.log(pc.green('✓ key rotated'));
  console.log(`  did:     ${result.newDid}  (unchanged)`);
  console.log(`  log:     ${didLogPath}  (new entry appended)`);
  console.log(`  prerot:  new backup key committed`);

  if (opts.registry) {
    console.log(pc.dim(`  Upload the updated did.jsonl to your registry.`));
  }
}

function countLogEntries(path: string): number {
  try {
    const content = require('node:fs').readFileSync(path, 'utf8') as string;
    return content.trim().split('\n').filter(Boolean).length;
  } catch { return 1; }
}

// --- Guardian management ---

export async function walletAddGuardianCommand(opts: {
  did: string;
  keyPath?: string;
  registry?: string;
}): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  if (!existsSync(keyPath)) throw new Error(`No key at ${keyPath}. Run 'npmvc init' first.`);

  const recoveryMod = await import('../wallet/recovery.js');
  const keyData = JSON.parse(await fs.readFile(keyPath, 'utf8'));
  const recovery: { threshold: number; guardians: Array<{ did: string; addedAt: string; verified: boolean }> } = keyData.recovery ?? { threshold: 2, guardians: [] };

  if (recovery.guardians.some((g: { did: string }) => g.did === opts.did)) {
    console.log(pc.yellow('Guardian already added:'), opts.did.slice(0, 40));
    return;
  }

  const result = await recoveryMod.verifyGuardian(opts.did, opts.registry);
  const icon = result.verified ? pc.green('✓') : pc.yellow('⚠');
  console.log(`  ${icon} ${opts.did.length > 44 ? opts.did.slice(0, 40) + '...' : opts.did}  ${pc.dim(result.reason)}`);

  recovery.guardians.push({ did: opts.did, addedAt: new Date().toISOString(), verified: result.verified });
  keyData.recovery = recovery;

  const tmpPath = `${keyPath}.tmp.${process.pid}`;
  await fs.writeFile(tmpPath, JSON.stringify(keyData, null, 2), { mode: 0o600 });
  await fs.rename(tmpPath, keyPath);

  console.log(pc.green(`✓ guardian added (${recovery.guardians.length} total, threshold ${recovery.threshold})`));
}

export async function walletSetThresholdCommand(opts: {
  threshold: number;
  keyPath?: string;
}): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  if (!existsSync(keyPath)) throw new Error(`No key at ${keyPath}.`);

  const keyData = JSON.parse(await fs.readFile(keyPath, 'utf8'));
  const recovery = keyData.recovery as { threshold: number; guardians: Array<{ did: string }> } | undefined;

  if (!recovery || recovery.guardians.length === 0) {
    console.error(pc.red('No guardians configured. Add guardians first:'));
    console.error(pc.dim('  npmvc wallet add-guardian --did did:key:z6Mk...'));
    process.exitCode = 1;
    return;
  }

  if (opts.threshold < 1) {
    console.error(pc.red('Threshold must be at least 1.'));
    process.exitCode = 1;
    return;
  }

  if (opts.threshold > recovery.guardians.length) {
    console.error(pc.red(`Threshold (${opts.threshold}) cannot exceed guardian count (${recovery.guardians.length}).`));
    process.exitCode = 1;
    return;
  }

  const oldThreshold = recovery.threshold;
  recovery.threshold = opts.threshold;
  keyData.recovery = recovery;

  const tmpPath = `${keyPath}.tmp.${process.pid}`;
  await fs.writeFile(tmpPath, JSON.stringify(keyData, null, 2), { mode: 0o600 });
  await fs.rename(tmpPath, keyPath);

  console.log(pc.green(`✓ threshold changed: ${oldThreshold} → ${opts.threshold} (of ${recovery.guardians.length} guardians)`));
}

export async function walletGuardiansCommand(opts: { keyPath?: string }): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  if (!existsSync(keyPath)) throw new Error(`No key at ${keyPath}.`);

  const keyData = JSON.parse(await fs.readFile(keyPath, 'utf8'));
  const recovery = keyData.recovery as { threshold: number; guardians: Array<{ did: string; addedAt: string; verified: boolean }> } | undefined;

  if (!recovery || recovery.guardians.length === 0) {
    console.log(pc.dim('No recovery guardians configured.'));
    console.log(pc.dim('Add one: npmvc wallet add-guardian --did did:key:z6Mk...'));
    return;
  }

  console.log(`Recovery: ${recovery.threshold} of ${recovery.guardians.length} guardians required`);
  console.log();
  for (const g of recovery.guardians) {
    const icon = g.verified ? pc.green('✓') : pc.yellow('⚠');
    console.log(`  ${icon} ${g.did.length > 50 ? g.did.slice(0, 46) + '...' : g.did}`);
    console.log(pc.dim(`    added ${g.addedAt}${g.verified ? '' : ' (unverified)'}`));
  }
}

// --- Recovery flow ---

export async function walletRecoverCommand(opts: { keyPath?: string }): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  const { createRecoveryRequest } = await import('../wallet/recovery.js');
  const ed = await import('@noble/ed25519');

  // Prompt for old DID
  const oldDid = process.argv.find((a, i) => process.argv[i - 1] === '--old-did') ?? '';
  if (!oldDid) {
    console.error(pc.red('--old-did is required (your publisher DID from package.json)'));
    process.exitCode = 1;
    return;
  }

  // Prompt for guardians
  const guardiansArg = process.argv.find((a, i) => process.argv[i - 1] === '--guardians') ?? '';
  if (!guardiansArg) {
    console.error(pc.red('--guardians is required (comma-separated guardian DIDs)'));
    process.exitCode = 1;
    return;
  }
  const guardianDids = guardiansArg.split(',').map((d) => d.trim()).filter(Boolean);

  const threshold = parseInt(process.argv.find((a, i) => process.argv[i - 1] === '--threshold') ?? '2', 10);

  // Generate new key pair
  const { sha512 } = await import('@noble/hashes/sha512');
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (ed as any).etc.sha512Sync = (...m: Uint8Array[]) => {
    const total = m.reduce((n: number, c: Uint8Array) => n + c.length, 0);
    const out = new Uint8Array(total);
    let off = 0; for (const c of m) { out.set(c, off); off += c.length; }
    return sha512(out);
  };

  const newPriv = ed.utils.randomPrivateKey();
  const newPub = await ed.getPublicKeyAsync(newPriv);

  const config = {
    threshold,
    guardians: guardianDids.map((did) => ({ did, addedAt: '', verified: true })),
  };

  const request = (await import("../wallet/recovery.js")).createRecoveryRequest(oldDid, Buffer.from(newPub).toString('hex'), config);

  // Save request + pending key
  const { dirname, join } = await import('node:path');
  const dir = dirname(keyPath);
  await fs.mkdir(dir, { recursive: true });
  await fs.writeFile(join(dir, 'recovery-request.json'), JSON.stringify(request, null, 2));
  await fs.writeFile(join(dir, 'recovery-pending.json'), JSON.stringify({
    newPublicKeyHex: Buffer.from(newPub).toString('hex'),
    newPrivateKeyHex: Buffer.from(newPriv).toString('hex'),
  }, null, 2), { mode: 0o600 });

  console.log(pc.green('✓ Recovery request created'));
  console.log(`  request:  ${join(dir, 'recovery-request.json')}`);
  console.log(`  expires:  ${request.expiresAt}`);
  console.log();
  console.log('Send recovery-request.json to your guardians. They run:');
  console.log(pc.dim('  npmvc wallet approve-recovery --request recovery-request.json'));
  console.log();
  console.log(`You need ${threshold} approvals. Then run:`);
  console.log(pc.dim('  npmvc wallet apply-recovery --approvals approval1.json,approval2.json'));
}

export async function walletApproveRecoveryCommand(opts: { request: string; keyPath?: string }): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  if (!existsSync(keyPath)) throw new Error(`No key at ${keyPath}. You need your own key to approve.`);
  if (!existsSync(opts.request)) throw new Error(`Request file not found: ${opts.request}`);

  const recoveryMod2 = await import('../wallet/recovery.js');
  const request = JSON.parse(await fs.readFile(opts.request, 'utf8')) as any;
  const keyData = JSON.parse(await fs.readFile(keyPath, 'utf8'));

  if (new Date(request.expiresAt) < new Date()) {
    console.error(pc.red('Recovery request has expired.'));
    process.exitCode = 1;
    return;
  }

  console.log('Recovery request:');
  console.log(`  from:      ${request.oldDid.slice(0, 40)}...`);
  console.log(`  new key:   ${request.newPublicKeyHex.slice(0, 20)}...`);
  console.log(`  requested: ${request.requestedAt}`);
  console.log(`  expires:   ${request.expiresAt}`);
  console.log();
  console.log(pc.yellow('⚠ Only approve if you have personally verified this person\'s identity.'));
  console.log();

  const approval = await recoveryMod2.signRecoveryApproval(request, keyData.did, keyData.privateKeyHex);
  const outPath = `recovery-approval-${Date.now()}.json`;
  await fs.writeFile(outPath, JSON.stringify(approval, null, 2));

  console.log(pc.green('✓ Signed recovery approval'));
  console.log(`  file: ${outPath}`);
  console.log(pc.dim('  Send this file back to the requester.'));
}

export async function walletApplyRecoveryCommand(opts: { approvals: string; keyPath?: string }): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  const { dirname, join } = await import('node:path');
  const dir = dirname(keyPath);

  const requestPath = join(dir, 'recovery-request.json');
  const pendingPath = join(dir, 'recovery-pending.json');
  if (!existsSync(requestPath)) throw new Error(`No recovery request at ${requestPath}. Run 'npmvc wallet recover' first.`);
  if (!existsSync(pendingPath)) throw new Error(`No pending key at ${pendingPath}.`);

  const recoveryMod3 = await import('../wallet/recovery.js');
  const request = JSON.parse(await fs.readFile(requestPath, 'utf8')) as any;
  const pending = JSON.parse(await fs.readFile(pendingPath, 'utf8')) as { newPublicKeyHex: string; newPrivateKeyHex: string };

  const approvalPaths = opts.approvals.split(',').map((p) => p.trim());
  const approvals: any[] = [];
  for (const p of approvalPaths) {
    if (!existsSync(p)) { console.error(pc.red(`Approval file not found: ${p}`)); continue; }
    approvals.push(JSON.parse(await fs.readFile(p, 'utf8')));
  }

  console.log('Verifying approvals...');
  const result = await recoveryMod3.validateRecovery(request, approvals);

  if (!result.valid) {
    console.error(pc.red(`Recovery failed: ${result.reason}`));
    process.exitCode = 1;
    return;
  }

  console.log(pc.green(`✓ ${result.validCount} of ${request.threshold} threshold met`));

  // Write new key with the OLD DID's identity info
  const { base58btc } = await import('multiformats/bases/base58');
  const newPub = Buffer.from(pending.newPublicKeyHex, 'hex');
  const mcBuf = new Uint8Array(2 + newPub.length);
  mcBuf[0] = 0xed; mcBuf[1] = 0x01; mcBuf.set(newPub, 2);
  const newDid = `did:key:${base58btc.encode(mcBuf)}`;

  const newKeyData = {
    version: 1,
    algorithm: 'Ed25519',
    did: newDid,
    keyId: `${newDid}#${newDid.split(':').pop()}`,
    publicKeyHex: pending.newPublicKeyHex,
    privateKeyHex: pending.newPrivateKeyHex,
    createdAt: new Date().toISOString(),
    recoveredFrom: request.oldDid,
    recoveredAt: new Date().toISOString(),
    recoveryApprovals: result.validCount,
  };

  const tmpPath = `${keyPath}.tmp.${process.pid}`;
  await fs.writeFile(tmpPath, JSON.stringify(newKeyData, null, 2), { mode: 0o600 });
  await fs.rename(tmpPath, keyPath);

  // Clean up
  await fs.unlink(requestPath).catch(() => {});
  await fs.unlink(pendingPath).catch(() => {});

  console.log();
  console.log(pc.green('✓ Recovery complete'));
  console.log(`  old DID: ${request.oldDid.slice(0, 40)}...`);
  console.log(`  new DID: ${newDid.slice(0, 40)}...`);
  console.log(`  key:     ${keyPath}`);
  console.log();
  console.log(pc.dim('Update your package.json "publisher" field with the new DID.'));
  console.log(pc.dim('Consumers should import the recovery event to accept the transition.'));
}

function toHex(buf: Uint8Array): string {
  return Buffer.from(buf).toString('hex');
}

function fromHex(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

/**
 * `npmvc wallet encrypt --passphrase "..."` — passphrase-encrypt the
 * in-use key file (the one signing operations read). Distinct from
 * `wallet export` which produces a portable encrypted blob.
 */
export async function walletEncryptCommand(opts: {
  passphrase: string;
  keyPath?: string;
}): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  if (!existsSync(keyPath)) throw new Error(`No key at ${keyPath}. Run 'npmvc init' first.`);
  if (opts.passphrase.length < 8) {
    console.error(pc.yellow('⚠ passphrase is very short — use 8+ characters'));
  }
  const store = new LocalKeyStore(keyPath, { passphrase: opts.passphrase });
  await store.encryptAtRest(opts.passphrase);
  console.log(pc.green('✓ key file encrypted at rest'));
  console.log(pc.dim('  Subsequent sign operations require NPMVC_KEY_PASSPHRASE.'));
}

/**
 * `npmvc wallet decrypt --passphrase "..."` — undo `wallet encrypt`.
 * Restores plaintext privateKeyHex (mode 0600). Convenient for
 * automation envs where a passphrase isn't reachable.
 */
export async function walletDecryptCommand(opts: {
  passphrase: string;
  keyPath?: string;
}): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  if (!existsSync(keyPath)) throw new Error(`No key at ${keyPath}.`);
  const store = new LocalKeyStore(keyPath, { passphrase: opts.passphrase });
  await store.decryptAtRest(opts.passphrase);
  console.log(pc.green('✓ key file decrypted at rest'));
}
