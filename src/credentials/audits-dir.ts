import { promises as fs } from 'node:fs';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import type { DsseEnvelope } from './envelope.js';
import { verifyCredentialEnvelope, type VerificationOutcome } from './verify.js';
import type { AnyCredential, AuditCredential } from './types.js';

/**
 * Read every *.jsonld file in .npmvc/audits/, verify its signature,
 * and group by the PURL target ("pkg:npm/<name>@<version>") so the
 * policy engine can look up applicable audits per package in O(1).
 */

export interface LoadedAudit {
  target: string;
  credential: AuditCredential;
  issuer: string;
  valid: boolean;
  reason?: string;
}

export async function loadAuditsDir(projectDir: string): Promise<Map<string, LoadedAudit[]>> {
  const dir = join(projectDir, '.npmvc', 'audits');
  const byTarget = new Map<string, LoadedAudit[]>();
  if (!existsSync(dir)) return byTarget;

  const files = await fs.readdir(dir);
  for (const name of files) {
    if (!name.endsWith('.jsonld') && !name.endsWith('.json')) continue;
    const path = join(dir, name);
    let envelope: DsseEnvelope;
    try {
      const raw = await fs.readFile(path, 'utf8');
      envelope = JSON.parse(raw) as DsseEnvelope;
    } catch {
      continue;
    }
    const outcome = await verifyCredentialEnvelope(envelope);
    const audit = extractAuditCredential(outcome);
    if (!audit) continue;
    const target = audit.credential.credentialSubject.id;
    const bucket = byTarget.get(target) ?? [];
    bucket.push(audit);
    byTarget.set(target, bucket);
  }
  return byTarget;
}

function extractAuditCredential(outcome: VerificationOutcome): LoadedAudit | null {
  const c = outcome.credential as AnyCredential | undefined;
  if (!c) return null;
  if (c.type[1] !== 'AuditCredential') return null;
  return {
    target: c.credentialSubject.id,
    credential: c as AuditCredential,
    issuer: outcome.issuer ?? c.issuer,
    valid: outcome.valid,
    reason: outcome.reason,
  };
}

export function purlFor(name: string, version: string): string {
  return `pkg:npm/${name}@${version}`;
}
