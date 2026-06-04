/**
 * W3C Verifiable Credential 2.0 + in-toto-v1 subject types for supply-chain.
 *
 * Credentials are wrapped in a DSSE envelope (see envelope.ts). The
 * `credentialSubject` uses an in-toto ResourceDescriptor for the npm
 * tarball so that existing tools (cosign, witness) can also consume it.
 */

export const CREDENTIAL_TYPES = {
  Provenance: 'ProvenanceCredential',
  Sbom: 'SbomCredential',
  Audit: 'AuditCredential',
  License: 'LicensePolicyCredential',
  Lifecycle: 'LifecyclePolicyCredential',
  MaintainerHandover: 'MaintainerHandoverCredential',
  PublishTimestamp: 'PublishTimestampCredential',
  PublisherIdentity: 'PublisherIdentityCredential',
} as const;

export type CredentialType = typeof CREDENTIAL_TYPES[keyof typeof CREDENTIAL_TYPES];

export interface ResourceDescriptor {
  /** npm package name (e.g. "lodash") */
  name: string;
  /** semver version */
  version: string;
  /**
   * Content digests. `sha256` / `sha512` are tarball-bytes hashes (when
   * the tarball is available at attest time). `sha256-tree-v1` is the
   * npmvc canonical content-tree digest computed deterministically over
   * the file set that ships in the tarball, excluding the attestation
   * file itself — see src/bundle/digest.ts.
   */
  digest: Partial<Record<'sha256' | 'sha512' | 'sha256-tree-v1', string>>;
  /** npm registry integrity string (e.g. "sha512-XXX...") */
  integrity?: string;
  /** Canonical tarball URL */
  uri?: string;
}

interface VcBase<TSubject> {
  '@context': string[];
  type: ['VerifiableCredential', CredentialType];
  id: string;
  issuer: string; // DID
  validFrom: string; // ISO-8601
  credentialSubject: TSubject & { id?: string };
}

export interface ProvenanceSubject {
  id: string; // subject uri
  tarball: ResourceDescriptor;
  sourceRepo: {
    type: 'git';
    url: string;
    commit: string;
    tag?: string;
  };
  builder: {
    id: string; // DID of the builder (may equal issuer for local builds)
    kind: 'local' | 'github-actions' | 'gitlab-ci' | 'circleci' | 'other';
    runId?: string;
  };
  buildCommand: string;
  toolchain: Record<string, string>; // { node: "20.x", npm: "10.x", ... }
  reproducible: boolean;
  slsaLevel: 1 | 2 | 3 | 4;
}

export interface SbomSubject {
  id: string;
  tarball: ResourceDescriptor;
  format: 'cyclonedx-1.6' | 'spdx-2.3';
  sbomDigest: { alg: 'sha256'; hex: string };
  /** Optional URL for the full SBOM document (if too big to embed) */
  sbomUrl?: string;
  /** Inline SBOM; omitted if sbomUrl is present */
  sbomInline?: unknown;
}

export interface AuditSubject {
  id: string;
  tarball: ResourceDescriptor;
  scanner: { name: string; version: string };
  verdict: 'pass' | 'warn' | 'fail';
  findings: Array<{
    id: string;
    severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
    cve?: string;
    path?: string;
    message: string;
  }>;
  scannedAt: string;
}

export interface LifecycleSubject {
  id: string;
  tarball: ResourceDescriptor;
  declaredScripts: string[];
  postInstallPolicy: 'forbidden' | 'whitelisted' | 'allowed';
  whitelistedScripts?: string[];
}

export interface LicenseSubject {
  id: string;
  tarball: ResourceDescriptor;
  primaryLicense: string; // SPDX id
  licenses: string[]; // SPDX ids observed in deps
  policyDecision: 'allowed' | 'denied' | 'review';
}

export interface MaintainerHandoverSubject {
  id: string;
  packageName: string;
  previousMaintainer: string; // DID
  newMaintainer: string; // DID
  effectiveAt: string;
  reason?: string;
}

export interface PublishTimestampSubject {
  id: string;
  tarball: ResourceDescriptor;
  publishedAt: string; // from npm registry `time` field
  source: 'npm-registry' | 'rfc3161' | 'npmvc-chain';
  observedBy: string; // URL of registry or TSA, or chain tx hash
}

export type ProvenanceCredential = VcBase<ProvenanceSubject> & {
  type: ['VerifiableCredential', 'ProvenanceCredential'];
};
export type SbomCredential = VcBase<SbomSubject> & {
  type: ['VerifiableCredential', 'SbomCredential'];
};
export type AuditCredential = VcBase<AuditSubject> & {
  type: ['VerifiableCredential', 'AuditCredential'];
};
export type LifecycleCredential = VcBase<LifecycleSubject> & {
  type: ['VerifiableCredential', 'LifecyclePolicyCredential'];
};
export type LicenseCredential = VcBase<LicenseSubject> & {
  type: ['VerifiableCredential', 'LicensePolicyCredential'];
};
export type MaintainerHandoverCredential = VcBase<MaintainerHandoverSubject> & {
  type: ['VerifiableCredential', 'MaintainerHandoverCredential'];
};
export type PublishTimestampCredential = VcBase<PublishTimestampSubject> & {
  type: ['VerifiableCredential', 'PublishTimestampCredential'];
};

export type AnyCredential =
  | ProvenanceCredential
  | SbomCredential
  | AuditCredential
  | LifecycleCredential
  | LicenseCredential
  | MaintainerHandoverCredential
  | PublishTimestampCredential;

export const VC_CONTEXTS = [
  'https://www.w3.org/ns/credentials/v2',
  'https://npmvc.com/schemas/supplychain/v1',
];
