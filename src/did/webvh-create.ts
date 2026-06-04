/**
 * did:webvh DID creation in pure TypeScript.
 *
 * Creates a genesis DID log entry with:
 * - SCID (Self-Certifying Identifier) derived from the genesis entry
 * - ed25519 verification method
 * - Data Integrity proof (eddsa-jcs-2022)
 * - Pre-rotation support via nextKeyHashes
 *
 * Output: a `did.jsonl` file (one JSON line) that can be uploaded to
 * any npmvc-compatible registry.
 */

import { createHash } from 'node:crypto';
import * as ed from '@noble/ed25519';
import canonicalizeMod from 'canonicalize';
const canonicalizeJson = (canonicalizeMod as unknown as (input: unknown) => string | undefined);
import { sha512 } from '@noble/hashes/sha512';
import { base58btc } from 'multiformats/bases/base58';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(ed as any).etc.sha512Sync = (...m: Uint8Array[]) => sha512(concat(m));

const SCID_PLACEHOLDER = '{SCID}';

export interface WebVHCreateResult {
  did: string;
  scid: string;
  didLogEntry: string; // single JSON line for did.jsonl
  publicKeyHex: string;
  privateKeyHex: string;
  publicKeyMultibase: string;
}

export interface WebVHCreateOptions {
  /** Domain where the DID log will be hosted */
  domain: string;
  /** Path under the domain (e.g. "issuers/alice") */
  path?: string;
  /** Enable pre-rotation: hash of the NEXT key to commit to */
  nextKeyHash?: string;
  /** Mark DID as portable (can move domains later) */
  portable?: boolean;
}

/**
 * Create a new did:webvh DID with a genesis log entry.
 */
export async function createWebVHDid(
  privateKeyHex: string,
  publicKeyHex: string,
  opts: WebVHCreateOptions,
): Promise<WebVHCreateResult> {
  const pubBytes = fromHex(publicKeyHex);
  const privBytes = fromHex(privateKeyHex);
  const publicKeyMultibase = encodeMultibase(pubBytes);

  // 1. Build the preliminary DID with {SCID} placeholder
  const pathSegment = opts.path ? `:${opts.path.replace(/\//g, ':')}` : '';
  const preliminaryDid = `did:webvh:${SCID_PLACEHOLDER}:${opts.domain}${pathSegment}`;

  // 2. Build the DID Document
  const didDocument = {
    '@context': [
      'https://www.w3.org/ns/did/v1',
      'https://w3id.org/security/multikey/v1',
    ],
    id: preliminaryDid,
    verificationMethod: [
      {
        id: `${preliminaryDid}#key-1`,
        type: 'Multikey',
        controller: preliminaryDid,
        publicKeyMultibase,
      },
    ],
    authentication: [`${preliminaryDid}#key-1`],
    assertionMethod: [`${preliminaryDid}#key-1`],
  };

  // 3. Build genesis log entry with placeholder
  const genesisEntry = {
    versionId: `1-${SCID_PLACEHOLDER}`,
    versionTime: new Date().toISOString(),
    parameters: {
      method: 'did:webvh:1.0',
      scid: SCID_PLACEHOLDER,
      updateKeys: [publicKeyMultibase],
      nextKeyHashes: opts.nextKeyHash ? [opts.nextKeyHash] : [],
      deactivated: false,
      portable: opts.portable ?? true,
      ttl: 3600,
    },
    state: didDocument,
  };

  // 4. Compute SCID = base58btc(multihash(sha256(canonical(genesisEntry))))
  const canonicalGenesis = canonicalize(genesisEntry);
  const genesisHash = createHash('sha256').update(canonicalGenesis).digest();
  const multihash = new Uint8Array(2 + genesisHash.length);
  multihash[0] = 0x12; // sha2-256
  multihash[1] = 0x20; // 32 bytes
  multihash.set(genesisHash, 2);
  const scid = base58btc.encode(multihash).slice(1); // remove the 'z' prefix for SCID

  // 5. Replace all {SCID} placeholders with actual SCID
  const resolvedJson = JSON.stringify(genesisEntry).replace(
    new RegExp(escapeRegex(SCID_PLACEHOLDER), 'g'),
    scid,
  );
  const resolvedEntry = JSON.parse(resolvedJson);

  // 6. Compute entry hash (for versionId)
  // Remove proof field for hashing, set versionId to just version number
  const forHash = { ...resolvedEntry, versionId: `1-${scid}` };
  const entryHash = computeEntryHash(forHash);
  resolvedEntry.versionId = `1-${entryHash}`;

  // 7. Sign the entry (proof over the entry WITHOUT the proof field)
  const resolvedDid = `did:webvh:${scid}:${opts.domain}${pathSegment}`;
  const proofVm = `${resolvedDid}#key-1`;
  const proof = await createDataIntegrityProof(resolvedEntry, privBytes, proofVm);
  resolvedEntry.proof = [proof];

  // 8. Serialize as a single JSON line
  const didLogEntry = JSON.stringify(resolvedEntry);

  return {
    did: resolvedDid,
    scid,
    didLogEntry,
    publicKeyHex,
    privateKeyHex,
    publicKeyMultibase,
  };
}

/**
 * Compute the hash of the NEXT public key for pre-rotation commitment.
 * Issuers call this when creating the genesis entry to commit to their
 * backup key. An attacker who steals the current key can't rotate
 * because they don't know a key whose hash matches.
 */
export function computeNextKeyHash(publicKeyHex: string): string {
  const pubBytes = fromHex(publicKeyHex);
  const multibase = encodeMultibase(pubBytes);
  const hash = createHash('sha256').update(multibase).digest();
  return base58btc.encode(hash);
}

/**
 * Transform a did:webvh DID to the HTTPS URL for did.jsonl.
 */
export function didToUrl(did: string): string {
  const tail = did.slice('did:webvh:'.length);
  const parts = tail.split(':');
  if (parts.length < 2) throw new Error(`Invalid did:webvh: ${did}`);
  const domain = parts[1];
  if (parts.length === 2) return `https://${domain}/.well-known/did.jsonl`;
  const path = parts.slice(2).join('/');
  return `https://${domain}/${path}/did.jsonl`;
}

// --- internal helpers ---

async function createDataIntegrityProof(
  entry: unknown,
  privateKey: Uint8Array,
  verificationMethod: string,
): Promise<object> {
  // Canonicalize entry without proof field
  const forSigning = { ...(entry as Record<string, unknown>) };
  delete forSigning.proof;
  const canonical = canonicalize(forSigning);

  // Sign
  const sig = await ed.signAsync(new TextEncoder().encode(canonical), privateKey);

  // Encode as multibase base58btc
  const sigMultibase = 'z' + base58btc.encode(sig).slice(1);

  return {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    verificationMethod,
    proofPurpose: 'assertionMethod',
    proofValue: sigMultibase,
    created: new Date().toISOString(),
  };
}

function computeEntryHash(entry: unknown): string {
  const forHash = { ...(entry as Record<string, unknown>) };
  delete forHash.proof;
  const canonical = canonicalize(forHash);
  const hash = createHash('sha256').update(canonical).digest();
  const multihash = new Uint8Array(2 + hash.length);
  multihash[0] = 0x12;
  multihash[1] = 0x20;
  multihash.set(hash, 2);
  return base58btc.encode(multihash).slice(1); // no 'z' prefix
}

function encodeMultibase(pubkey: Uint8Array): string {
  const buf = new Uint8Array(2 + pubkey.length);
  buf[0] = 0xed; // ed25519-pub multicodec
  buf[1] = 0x01;
  buf.set(pubkey, 2);
  return base58btc.encode(buf);
}

function canonicalize(obj: unknown): string {
  const result = canonicalizeJson(obj);
  if (!result) throw new Error('Canonicalization failed');
  return result;
}

function fromHex(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

function escapeRegex(s: string): string {
  return s.replace(/[{}]/g, '\\$&');
}

function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) { out.set(c, offset); offset += c.length; }
  return out;
}
