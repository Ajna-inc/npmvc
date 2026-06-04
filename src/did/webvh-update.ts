/**
 * did:webvh key rotation — append a new entry to the DID log with
 * a rotated key, signed by the OLD key.
 *
 * Pre-rotation: if the genesis entry committed to nextKeyHashes,
 * the new key's hash must match. An attacker with the old key
 * cannot rotate because they don't know a key whose hash matches.
 */

import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import * as ed from '@noble/ed25519';
import canonicalizeMod from 'canonicalize';
const canonicalizeJson = (canonicalizeMod as unknown as (input: unknown) => string | undefined);
import { sha512 } from '@noble/hashes/sha512';
import { base58btc } from 'multiformats/bases/base58';
import { computeNextKeyHash } from './webvh-create.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(ed as any).etc.sha512Sync = (...m: Uint8Array[]) => sha512(concat(m));

export interface RotateKeyResult {
  newDid: string; // same DID, new key
  newPublicKeyHex: string;
  newPrivateKeyHex: string;
  newLogEntry: string; // JSON line to append to did.jsonl
  didLogPath: string;
}

export interface RotateKeyOptions {
  /** Path to the existing did.jsonl file */
  didLogPath: string;
  /** Old private key (hex) for signing the rotation */
  oldPrivateKeyHex: string;
  /** New public key (hex) */
  newPublicKeyHex: string;
  /** New private key (hex) — NOT embedded in the log, only used to derive the multibase */
  newPrivateKeyHex: string;
  /** Optional: hash of the NEXT-next key (for continuing the pre-rotation chain) */
  nextNextKeyHash?: string;
}

export async function rotateWebVHKey(opts: RotateKeyOptions): Promise<RotateKeyResult> {
  // 1. Read existing DID log
  const logContent = await fs.readFile(opts.didLogPath, 'utf8');
  const lines = logContent.trim().split('\n').filter(Boolean);
  if (lines.length === 0) throw new Error('DID log is empty');

  const lastEntry = JSON.parse(lines[lines.length - 1]!) as {
    versionId: string;
    versionTime: string;
    parameters: {
      updateKeys: string[];
      nextKeyHashes: string[];
      deactivated: boolean;
      portable: boolean;
      [key: string]: unknown;
    };
    state: {
      id: string;
      verificationMethod: Array<{
        id: string;
        type: string;
        controller: string;
        publicKeyMultibase: string;
      }>;
      [key: string]: unknown;
    };
  };

  if (lastEntry.parameters.deactivated) {
    throw new Error('Cannot rotate a deactivated DID');
  }

  // 2. Check pre-rotation constraint
  const newPubBytes = fromHex(opts.newPublicKeyHex);
  const newMultibase = encodeMultibase(newPubBytes);

  if (lastEntry.parameters.nextKeyHashes.length > 0) {
    const newKeyHash = computeNextKeyHash(opts.newPublicKeyHex);
    const matches = lastEntry.parameters.nextKeyHashes.some((h) => h === newKeyHash);
    if (!matches) {
      throw new Error(
        'Pre-rotation violation: new key hash does not match any committed nextKeyHash. ' +
        'The new key must have been committed in advance via nextKeyHashes.',
      );
    }
  }

  // 3. Build new DID document with rotated key
  const did = lastEntry.state.id;
  const newState = {
    ...lastEntry.state,
    verificationMethod: [
      {
        id: `${did}#key-${lines.length + 1}`,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: newMultibase,
      },
    ],
    authentication: [`${did}#key-${lines.length + 1}`],
    assertionMethod: [`${did}#key-${lines.length + 1}`],
  };

  // 4. Build new log entry
  const versionNumber = lines.length + 1;
  const newEntry: Record<string, unknown> = {
    versionId: `${versionNumber}-PENDING`, // replaced after hash computation
    versionTime: new Date().toISOString(),
    parameters: {
      ...lastEntry.parameters,
      updateKeys: [newMultibase],
      nextKeyHashes: opts.nextNextKeyHash ? [opts.nextNextKeyHash] : [],
    },
    state: newState,
  };

  // 5. Compute entry hash (with versionId set to previous entry's versionId)
  const forHash: Record<string, unknown> = { ...newEntry, versionId: lastEntry.versionId };
  delete forHash.proof;
  const canonical = canonicalJson(forHash);
  const hash = createHash('sha256').update(canonical).digest();
  const multihash = new Uint8Array(2 + hash.length);
  multihash[0] = 0x12;
  multihash[1] = 0x20;
  multihash.set(hash, 2);
  const entryHash = base58btc.encode(multihash).slice(1);
  newEntry.versionId = `${versionNumber}-${entryHash}`;

  // 6. Sign with the OLD key (proves the old key authorized the rotation)
  const oldPrivBytes = fromHex(opts.oldPrivateKeyHex);
  const forSigning: Record<string, unknown> = { ...newEntry };
  delete forSigning.proof;
  const sigCanonical = canonicalJson(forSigning);
  const sig = await ed.signAsync(new TextEncoder().encode(sigCanonical), oldPrivBytes);
  const sigMultibase = 'z' + base58btc.encode(sig).slice(1);

  const oldMultibase = lastEntry.parameters.updateKeys[0] ?? `${did}#key-1`;
  newEntry.proof = [
    {
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      verificationMethod: `${did}#key-${lines.length}`,
      proofPurpose: 'assertionMethod',
      proofValue: sigMultibase,
      created: new Date().toISOString(),
    },
  ];

  // 7. Append to did.jsonl
  const newLogLine = JSON.stringify(newEntry);
  await fs.appendFile(opts.didLogPath, '\n' + newLogLine);

  return {
    newDid: did,
    newPublicKeyHex: opts.newPublicKeyHex,
    newPrivateKeyHex: opts.newPrivateKeyHex,
    newLogEntry: newLogLine,
    didLogPath: opts.didLogPath,
  };
}

/**
 * Deactivate a did:webvh DID — append a final entry with deactivated=true.
 */
export async function deactivateWebVHDid(
  didLogPath: string,
  privateKeyHex: string,
): Promise<void> {
  const logContent = await fs.readFile(didLogPath, 'utf8');
  const lines = logContent.trim().split('\n').filter(Boolean);
  if (lines.length === 0) throw new Error('DID log is empty');

  const lastEntry = JSON.parse(lines[lines.length - 1]!) as {
    versionId: string;
    parameters: Record<string, unknown>;
    state: Record<string, unknown>;
  };

  const versionNumber = lines.length + 1;
  const newEntry: Record<string, unknown> = {
    versionId: `${versionNumber}-PENDING`,
    versionTime: new Date().toISOString(),
    parameters: { ...lastEntry.parameters, deactivated: true },
    state: lastEntry.state,
  };

  const forHash: Record<string, unknown> = { ...newEntry, versionId: lastEntry.versionId };
  delete forHash.proof;
  const canonical = canonicalJson(forHash);
  const hash = createHash('sha256').update(canonical).digest();
  const multihash = new Uint8Array(2 + hash.length);
  multihash[0] = 0x12;
  multihash[1] = 0x20;
  multihash.set(hash, 2);
  const entryHash = base58btc.encode(multihash).slice(1);
  newEntry.versionId = `${versionNumber}-${entryHash}`;

  const privBytes = fromHex(privateKeyHex);
  const forSigning: Record<string, unknown> = { ...newEntry };
  delete forSigning.proof;
  const sigCanonical = canonicalJson(forSigning);
  const sig = await ed.signAsync(new TextEncoder().encode(sigCanonical), privBytes);
  const sigMultibase = 'z' + base58btc.encode(sig).slice(1);

  newEntry.proof = [
    {
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      verificationMethod: `${(lastEntry.state as { id?: string }).id}#key-${lines.length}`,
      proofPurpose: 'assertionMethod',
      proofValue: sigMultibase,
      created: new Date().toISOString(),
    },
  ];

  await fs.appendFile(didLogPath, '\n' + JSON.stringify(newEntry));
}

// --- helpers ---

function encodeMultibase(pubkey: Uint8Array): string {
  const buf = new Uint8Array(2 + pubkey.length);
  buf[0] = 0xed;
  buf[1] = 0x01;
  buf.set(pubkey, 2);
  return base58btc.encode(buf);
}

function canonicalJson(obj: unknown): string {
  const result = canonicalizeJson(obj);
  if (!result) throw new Error('Canonicalization failed');
  return result;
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
