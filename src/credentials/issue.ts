import { randomUUID } from 'node:crypto';
import type { KeyStore } from '../wallet/keystore.js';
import { signEnvelope, type DsseEnvelope } from './envelope.js';
import {
  VC_CONTEXTS,
  type AnyCredential,
  type AuditSubject,
  type LifecycleSubject,
  type ProvenanceSubject,
  type SbomSubject,
  type PublishTimestampSubject,
} from './types.js';

export interface IssueResult {
  credential: AnyCredential;
  envelope: DsseEnvelope;
}

async function issue<T extends AnyCredential>(
  keystore: KeyStore,
  build: (issuer: string) => T,
): Promise<IssueResult> {
  const key = await keystore.currentKey();
  const credential = build(key.did);
  const envelope = await signEnvelope(keystore, credential);
  return { credential, envelope };
}

export async function issueProvenance(
  keystore: KeyStore,
  subject: ProvenanceSubject,
): Promise<IssueResult> {
  return issue(keystore, (issuer) => ({
    '@context': VC_CONTEXTS,
    type: ['VerifiableCredential', 'ProvenanceCredential'],
    id: `urn:uuid:${randomUUID()}`,
    issuer,
    validFrom: new Date().toISOString(),
    credentialSubject: subject,
  }));
}

export async function issueSbom(keystore: KeyStore, subject: SbomSubject): Promise<IssueResult> {
  return issue(keystore, (issuer) => ({
    '@context': VC_CONTEXTS,
    type: ['VerifiableCredential', 'SbomCredential'],
    id: `urn:uuid:${randomUUID()}`,
    issuer,
    validFrom: new Date().toISOString(),
    credentialSubject: subject,
  }));
}

export async function issueAudit(keystore: KeyStore, subject: AuditSubject): Promise<IssueResult> {
  return issue(keystore, (issuer) => ({
    '@context': VC_CONTEXTS,
    type: ['VerifiableCredential', 'AuditCredential'],
    id: `urn:uuid:${randomUUID()}`,
    issuer,
    validFrom: new Date().toISOString(),
    credentialSubject: subject,
  }));
}

export async function issueLifecycle(
  keystore: KeyStore,
  subject: LifecycleSubject,
): Promise<IssueResult> {
  return issue(keystore, (issuer) => ({
    '@context': VC_CONTEXTS,
    type: ['VerifiableCredential', 'LifecyclePolicyCredential'],
    id: `urn:uuid:${randomUUID()}`,
    issuer,
    validFrom: new Date().toISOString(),
    credentialSubject: subject,
  }));
}

export async function issuePublishTimestamp(
  keystore: KeyStore,
  subject: PublishTimestampSubject,
): Promise<IssueResult> {
  return issue(keystore, (issuer) => ({
    '@context': VC_CONTEXTS,
    type: ['VerifiableCredential', 'PublishTimestampCredential'],
    id: `urn:uuid:${randomUUID()}`,
    issuer,
    validFrom: new Date().toISOString(),
    credentialSubject: subject,
  }));
}
