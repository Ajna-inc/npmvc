/**
 * AnonCreds audit credentials — selective disclosure for supply-chain audits.
 * Lets a scanner prove "audited, zero critical findings" without revealing findings.
 */

import type { ResourceDescriptor } from './types.js';

/**
 * The attributes an AnonCreds schema for supply-chain audits exposes.
 * All values are non-negative integers so predicates (`<`, `>=`) work
 * cleanly — the AnonCreds spec requires predicate attributes to be
 * numeric.
 */
export interface ZkAuditAttributes {
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  /** Unix seconds — lets consumers require "audited within 90d". */
  scanned_at: number;
}

/**
 * The wire-format of a ZkAuditCredential. Unlike W3C VC, the payload
 * is opaque (encoded blind signature) — consumers verify the
 * presentation, never the raw credential.
 */
export interface ZkAuditCredential {
  schema: 'https://npmvc.com/schemas/zk-audit/v1';
  credDefId: string;
  target: string; // purl
  /** Opaque AnonCreds credential blob — Rust-side. */
  credential: string;
}

export interface ZkAuditPresentationRequest {
  schema: 'https://npmvc.com/schemas/zk-audit-request/v1';
  nonce: string;
  credDefId: string;
  /** Predicates the holder must satisfy. */
  predicates: Array<{ attr: keyof ZkAuditAttributes; op: '<' | '<=' | '>' | '>='; value: number }>;
  /** Attributes the holder must reveal verbatim. */
  revealed: Array<keyof ZkAuditAttributes>;
}

export interface ZkAuditPresentation {
  schema: 'https://npmvc.com/schemas/zk-audit-presentation/v1';
  requestNonce: string;
  /** Opaque AnonCreds presentation blob. */
  presentation: string;
  revealed: Partial<ZkAuditAttributes>;
}

/**
 * Verify a ZkAudit presentation. Returns null if AnonCreds is unavailable.
 */
export async function verifyZkAuditPresentation(
  _presentation: ZkAuditPresentation,
  _request: ZkAuditPresentationRequest,
): Promise<boolean | null> {
  return null;
}

/**
 * Build the canonical AnonCreds schema document for supply-chain
 * audits. Issuers register this once per credential definition; we
 * standardize it so every issuer and verifier sees the same attribute
 * list and the same semantics.
 */
export const ZK_AUDIT_SCHEMA = {
  name: 'npmvc-supplychain-audit',
  version: '1.0',
  attrNames: [
    'critical_findings',
    'high_findings',
    'medium_findings',
    'low_findings',
    'scanned_at',
  ] as const,
};

/**
 * Convenience — convert a plaintext AuditSubject's findings[] into the
 * numeric attribute map required by the AnonCreds schema. Used by
 * issuers that want to upgrade from plaintext AuditCredentials to ZK.
 */
export function countFindingsBySeverity(
  findings: Array<{ severity: 'info' | 'low' | 'medium' | 'high' | 'critical' }>,
  tarball: ResourceDescriptor,
): ZkAuditAttributes {
  const counts = { critical_findings: 0, high_findings: 0, medium_findings: 0, low_findings: 0 };
  for (const f of findings) {
    if (f.severity === 'critical') counts.critical_findings++;
    else if (f.severity === 'high') counts.high_findings++;
    else if (f.severity === 'medium') counts.medium_findings++;
    else if (f.severity === 'low') counts.low_findings++;
  }
  void tarball;
  return { ...counts, scanned_at: Math.floor(Date.now() / 1000) };
}
