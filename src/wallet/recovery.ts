/**
 * Social recovery — 2-of-N guardian approval for key recovery.
 *
 * When a dev loses their key, their guardians (friends, org members)
 * can approve a recovery request. Once threshold approvals are collected,
 * a new key is activated with the same identity.
 */

import { createHash, randomUUID } from 'node:crypto';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import canonicalizeMod from 'canonicalize';
import { resolveDidKey } from '../did/resolver.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(ed as any).etc.sha512Sync = (...m: Uint8Array[]) => sha512(concat(m));
const canonicalize = (canonicalizeMod as unknown as (input: unknown) => string | undefined);

// --- Types ---

export interface Guardian {
  did: string;
  addedAt: string;
  verified: boolean;
}

export interface RecoveryConfig {
  threshold: number;
  guardians: Guardian[];
}

export interface RecoveryRequest {
  type: 'RecoveryRequest';
  version: 1;
  oldDid: string;
  newPublicKeyHex: string;
  threshold: number;
  guardians: string[];
  requestedAt: string;
  expiresAt: string;
  nonce: string;
}

export interface RecoveryApproval {
  type: 'RecoveryApproval';
  version: 1;
  requestNonce: string;
  oldDid: string;
  newPublicKeyHex: string;
  approverDid: string;
  approvedAt: string;
  signature: string; // base64
}

// --- Guardian verification ---

export async function verifyGuardian(
  did: string,
  registryUrl?: string,
): Promise<{ did: string; verified: boolean; reason: string }> {
  // 1. Try to resolve the DID cryptographically
  const resolved = await resolveDidKey(did);
  if (resolved) {
    return { did, verified: true, reason: 'DID resolved (public key extracted)' };
  }

  // 2. If registry is available, check if they're a registered issuer
  if (registryUrl) {
    try {
      const res = await fetch(`${registryUrl}/api/resolve/${encodeURIComponent(did)}`);
      if (res.ok) {
        return { did, verified: true, reason: 'registered on registry' };
      }
    } catch { /* ignore */ }
  }

  return { did, verified: false, reason: 'could not resolve DID — added locally only' };
}

// --- Recovery request ---

export function createRecoveryRequest(
  oldDid: string,
  newPublicKeyHex: string,
  config: RecoveryConfig,
): RecoveryRequest {
  const now = new Date();
  const expires = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000); // 7 days

  return {
    type: 'RecoveryRequest',
    version: 1,
    oldDid,
    newPublicKeyHex,
    threshold: config.threshold,
    guardians: config.guardians.map((g) => g.did),
    requestedAt: now.toISOString(),
    expiresAt: expires.toISOString(),
    nonce: randomUUID(),
  };
}

// --- Approval signing ---

export async function signRecoveryApproval(
  request: RecoveryRequest,
  approverDid: string,
  approverPrivateKeyHex: string,
): Promise<RecoveryApproval> {
  // Sign the canonical request (proves this guardian approved THIS specific request)
  const canonical = canonicalize(request);
  if (!canonical) throw new Error('Failed to canonicalize recovery request');

  const privBytes = fromHex(approverPrivateKeyHex);
  let sig: Uint8Array;
  try {
    sig = await ed.signAsync(new TextEncoder().encode(canonical), privBytes);
  } finally {
    privBytes.fill(0);
  }

  return {
    type: 'RecoveryApproval',
    version: 1,
    requestNonce: request.nonce,
    oldDid: request.oldDid,
    newPublicKeyHex: request.newPublicKeyHex,
    approverDid,
    approvedAt: new Date().toISOString(),
    signature: Buffer.from(sig).toString('base64'),
  };
}

// --- Approval verification ---

export async function verifyRecoveryApproval(
  approval: RecoveryApproval,
  request: RecoveryRequest,
): Promise<{ valid: boolean; reason: string }> {
  // 1. Check nonce matches
  if (approval.requestNonce !== request.nonce) {
    return { valid: false, reason: 'nonce mismatch' };
  }

  // 2. Check DIDs match
  if (approval.oldDid !== request.oldDid || approval.newPublicKeyHex !== request.newPublicKeyHex) {
    return { valid: false, reason: 'request fields mismatch' };
  }

  // 3. Check approver is a listed guardian
  if (!request.guardians.includes(approval.approverDid)) {
    return { valid: false, reason: `${approval.approverDid} is not a guardian` };
  }

  // 4. Resolve approver's public key
  const resolved = await resolveDidKey(approval.approverDid);
  if (!resolved) {
    return { valid: false, reason: `cannot resolve approver DID: ${approval.approverDid}` };
  }

  // 5. Verify signature over the canonical request
  const canonical = canonicalize(request);
  if (!canonical) return { valid: false, reason: 'canonicalization failed' };

  const sigBytes = Buffer.from(approval.signature, 'base64');
  const valid = await ed.verifyAsync(
    new Uint8Array(sigBytes),
    new TextEncoder().encode(canonical),
    resolved.publicKey,
  );

  if (!valid) {
    return { valid: false, reason: 'signature verification failed' };
  }

  return { valid: true, reason: 'valid' };
}

// --- Validate full recovery ---

export async function validateRecovery(
  request: RecoveryRequest,
  approvals: RecoveryApproval[],
  trustedConfig?: { threshold: number; guardians: string[] },
): Promise<{ valid: boolean; validCount: number; reason: string }> {
  const threshold = trustedConfig?.threshold ?? request.threshold;
  const trustedGuardians = trustedConfig?.guardians ?? request.guardians;

  // Check expiry
  const now = new Date();
  if (new Date(request.expiresAt) < now) {
    return { valid: false, validCount: 0, reason: 'recovery request expired' };
  }
  // Reject expiration too far in the future (max 30 days)
  const maxExpiry = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);
  if (new Date(request.expiresAt) > maxExpiry) {
    return { valid: false, validCount: 0, reason: 'recovery request expiration too far in the future (max 30 days)' };
  }

  // Verify each approval
  const seen = new Set<string>();
  let validCount = 0;

  for (const approval of approvals) {
    if (seen.has(approval.approverDid)) continue;
    // Only accept approvals from trusted guardians
    if (!trustedGuardians.includes(approval.approverDid)) continue;
    const result = await verifyRecoveryApproval(approval, request);
    if (result.valid) {
      validCount++;
      seen.add(approval.approverDid);
    }
  }

  if (validCount < threshold) {
    return {
      valid: false,
      validCount,
      reason: `only ${validCount} valid approvals, need ${threshold}`,
    };
  }

  return { valid: true, validCount, reason: 'threshold met' };
}

// --- Helpers ---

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
