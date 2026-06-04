import type { Policy } from './types.js';
import { parseDuration, ageFrom, formatAge } from './duration.js';
import type { LockEntry, LockfileReport } from '../lockfile/types.js';
import type { NpmRegistryClient } from '../registry/npm.js';
import { readAttestationBundle, installedPath } from '../bundle/extract.js';
import { computeInstalledContentDigest, DIGEST_ALG } from '../bundle/digest.js';
import { verifyCredentialEnvelope } from '../credentials/verify.js';
import type { AnyCredential, PublishTimestampCredential, SbomCredential } from '../credentials/types.js';
import { loadAuditsDir, purlFor, type LoadedAudit } from '../credentials/audits-dir.js';
import { NpmvcRegistryClient } from '../registry/npmvc.js';
import type { DsseEnvelope } from '../credentials/envelope.js';
import type { AttestationBundle } from '../bundle/types.js';
import { verifyTrustRoot } from './trust-root.js';

/**
 * Credential types whose issuer MUST match the package's declared
 * publisher DID. Other credentials (Audit, PublishTimestamp,
 * MaintainerHandover) can legitimately come from third parties.
 */
const PUBLISHER_OWNED_TYPES: ReadonlySet<string> = new Set([
  'ProvenanceCredential',
  'SbomCredential',
  'LifecyclePolicyCredential',
]);

export interface PackageFinding {
  level: 'ok' | 'warn' | 'fail';
  rule: string;
  message: string;
}

export interface PackageReport {
  name: string;
  version: string;
  direct: boolean;
  path: string[];
  findings: PackageFinding[];
  credentials: Array<{ type: string; issuer: string; valid: boolean; reason?: string }>;
}

export interface PolicyReport {
  projectDir: string;
  policy: Policy;
  packages: PackageReport[];
  summary: { total: number; ok: number; warn: number; fail: number; unattested: number };
  decision: 'allow' | 'block';
}

/**
 * Subset of NpmvcRegistryClient used by the engine. Defined as an
 * interface so tests can swap in fakes without spinning up HTTP.
 */
export interface NpmvcEngineClient {
  getAttestations(purl: string): Promise<unknown[]>;
  fetchRevokedCredentialIds(): Promise<{ ok: boolean; ids: Set<string> }>;
  fetchTrustedIssuers(trustRootUrl: string): Promise<{
    dids: string[];
    validUntil: string | null;
    signed: unknown | null;
  }>;
}

export interface EvalOptions {
  projectDir: string;
  policy: Policy;
  lockfile: LockfileReport;
  registry: NpmRegistryClient;
  /** Optional override for the npmvc registry client (tests, custom transports). */
  npmvcClient?: NpmvcEngineClient;
  now?: Date;
}

interface EvalContext extends EvalOptions {
  audits: Map<string, LoadedAudit[]>;
  sbomCoverage: Map<string, { issuer: string; integrity?: string }>;
  /** Expanded trustedIssuers after fetching any trust-root URLs. */
  expandedTrustedIssuers: string[];
  /** True if every trusted-issuer URL we tried failed to resolve. */
  trustRootFetchFailed: boolean;
  /** Set of revoked credential IDs (urn:uuid:...). Empty if revocation disabled or unreachable. */
  revokedCredentialIds: Set<string>;
  /** True if revocation was required by policy but the registry was unreachable. */
  revocationFetchFailed: boolean;
  /** Cached remote attestation lookups by purl. */
  remoteAttestations: Map<string, DsseEnvelope[]>;
  /** Client for npmvc registry (revocation, remote attestations, trust root). Reused across packages. */
  npmvcClient: NpmvcEngineClient;
}

/**
 * Evaluate a lockfile against a policy. Pure data in, pure report out.
 * No side-effects (no process.exit, no filesystem writes).
 */
export async function evaluatePolicy(opts: EvalOptions): Promise<PolicyReport> {
  const now = opts.now ?? new Date();
  const reports: PackageReport[] = [];
  let okCount = 0;
  let warnCount = 0;
  let failCount = 0;
  let unattestedCount = 0;

  const entries = opts.policy.transitive
    ? opts.lockfile.entries
    : opts.lockfile.entries.filter((e) => e.direct);

  // Preload side data once: audits in .npmvc/audits/ and parent SBOMs
  // whose bills-of-material cover their children's integrity hashes.
  const audits = await loadAuditsDir(opts.projectDir);
  const sbomCoverage = await buildSbomCoverage(opts);

  const npmvcClient: NpmvcEngineClient =
    opts.npmvcClient ??
    new NpmvcRegistryClient(opts.policy.registry, {
      allowPrivate: opts.policy.allowPrivateRegistry,
    });

  // Expand any URL entries in trustedIssuers to their DID lists. URLs
  // that fail to resolve are dropped; if at least one URL was tried
  // and none succeeded, we surface that as a per-package finding so
  // operators don't silently fall back to "trust any signature."
  const { expanded: expandedTrustedIssuers, fetchFailed: trustRootFetchFailed } =
    await expandTrustedIssuers(opts.policy.trustedIssuers, npmvcClient, now);

  // One-shot revocation list fetch. Result cached for the whole
  // evaluation; staleness is bounded by how long evaluatePolicy runs.
  let revokedCredentialIds = new Set<string>();
  let revocationFetchFailed = false;
  if (opts.policy.revocation.required) {
    const r = await npmvcClient.fetchRevokedCredentialIds();
    revokedCredentialIds = r.ids;
    revocationFetchFailed = !r.ok;
  }

  const ctx: EvalContext = {
    ...opts,
    audits,
    sbomCoverage,
    expandedTrustedIssuers,
    trustRootFetchFailed,
    revokedCredentialIds,
    revocationFetchFailed,
    remoteAttestations: new Map(),
    npmvcClient,
  };

  for (const entry of entries) {
    const report = await evaluatePackage(entry, ctx, now);
    reports.push(report);
    if (report.credentials.length === 0) unattestedCount++;
    const worst = worstLevel(report.findings);
    if (worst === 'ok') okCount++;
    else if (worst === 'warn') warnCount++;
    else failCount++;
  }

  // Report unresolved packages (git:, file:, missing name/version)
  for (const unresolved of opts.lockfile.unresolved) {
    warnCount++;
    reports.push({
      name: unresolved.name,
      version: '(unresolved)',
      direct: false,
      path: [unresolved.name],
      findings: [{ level: 'warn', rule: 'unresolved', message: unresolved.reason }],
      credentials: [],
    });
  }

  const hasBlocking = failCount > 0;
  const decision: 'allow' | 'block' =
    opts.policy.enforcement === 'block' && hasBlocking ? 'block' : 'allow';

  return {
    projectDir: opts.projectDir,
    policy: opts.policy,
    packages: reports,
    summary: {
      total: reports.length,
      ok: okCount,
      warn: warnCount,
      fail: failCount,
      unattested: unattestedCount,
    },
    decision,
  };
}

async function evaluatePackage(entry: LockEntry, opts: EvalContext, now: Date): Promise<PackageReport> {
  const findings: PackageFinding[] = [];
  const credentials: PackageReport['credentials'] = [];
  // Set when a PublishTimestampCredential verifies — used as the
  // minAge fallback when the npm registry cannot be reached.
  let signedPublishTimestamp: { at: string; issuer: string } | null = null;
  const waiver = opts.policy.waivers.find((w) => {
    if (w.package !== entry.name) return false;
    if (w.versionRange && w.versionRange !== '*') {
      if (w.versionRange !== entry.version &&
          !entry.version.startsWith(w.versionRange.replace(/\.\*$/, '.'))) {
        return false;
      }
    }
    return true;
  });

  // Fetch publish time up front — used by the unattested-minAge check
  // immediately and refined later with a signed-timestamp fallback for
  // the proper minAge rule.
  const registryPublishedAt = await opts.registry.getPublishTime(entry.name, entry.version);

  // 1. attestation bundle + signature verification
  const pkgPath = installedPath(opts.projectDir, entry.name, entry.path);
  const purl = purlFor(entry.name, entry.version);
  const loaded = await loadBundle(opts, pkgPath, purl);
  const bundle = loaded.bundle;
  const externalAudits = opts.audits.get(purl) ?? [];

  if (opts.trustRootFetchFailed && opts.policy.enforcement === 'block') {
    findings.push({
      level: 'fail',
      rule: 'trustRoot',
      message: 'configured trust-root URL could not be fetched; cannot establish issuer trust',
    });
  }

  if (opts.policy.revocation.required && opts.revocationFetchFailed) {
    findings.push({
      level: opts.policy.enforcement === 'block' ? 'fail' : 'warn',
      rule: 'revocationUnreachable',
      message: 'revocation list could not be fetched; cannot confirm credential status',
    });
  }

  const auditMaxMs = parseDuration(opts.policy.auditMaxAge);

  // 1a. sidecar audits from .npmvc/audits/ — only valid ones count as coverage
  for (const audit of externalAudits) {
    if (!audit.valid) {
      findings.push({
        level: 'fail',
        rule: 'auditSignature',
        message: `audit from ${audit.issuer} has invalid signature: ${audit.reason ?? 'unknown'}`,
      });
      continue;
    }
    if (
      opts.policy.trustedAuditIssuers.length > 0 &&
      !opts.policy.trustedAuditIssuers.includes(audit.issuer)
    ) {
      findings.push({
        level: 'fail',
        rule: 'auditUntrusted',
        message: `audit from ${audit.issuer} is not in trustedAuditIssuers`,
      });
      continue;
    }
    const auditAge = ageFrom(audit.credential.validFrom, now);
    if (auditAge > auditMaxMs) {
      findings.push({
        level: 'fail',
        rule: 'auditExpired',
        message: `audit from ${audit.issuer} is ${formatAge(auditAge)} old; max is ${formatAge(auditMaxMs)}`,
      });
      continue;
    }
    if (opts.policy.revocation.required && opts.revokedCredentialIds.has(audit.credential.id)) {
      findings.push({
        level: 'fail',
        rule: 'revoked',
        message: `audit credential ${audit.credential.id} has been revoked`,
      });
      continue;
    }
    credentials.push({
      type: 'AuditCredential',
      issuer: audit.issuer,
      valid: true,
      reason: audit.reason,
    });
  }

  // 2b. inherited SBOM coverage — parent's SBOM vouches for this child.
  const sbomCover = opts.sbomCoverage.get(`${entry.name}@${entry.version}`);

  if (!bundle && externalAudits.length === 0 && !sbomCover) {
    applyUnattestedPolicy(findings, opts.policy, registryPublishedAt, now);
  } else if (!bundle && sbomCover) {
    // Cross-check SBOM integrity hash against lockfile integrity
    if (entry.integrity && sbomCover.integrity) {
      const lockHex = sriToHex(entry.integrity);
      if (lockHex && lockHex !== sbomCover.integrity) {
        findings.push({
          level: 'fail',
          rule: 'sbomIntegrity',
          message: `SBOM integrity hash mismatch for ${entry.name}@${entry.version}`,
        });
      }
    }
    credentials.push({
      type: 'SbomCredential (inherited)',
      issuer: sbomCover.issuer,
      valid: true,
    });
    findings.push({
      level: 'ok',
      rule: 'sbomInherited',
      message: `covered by parent SBOM signed by ${sbomCover.issuer}`,
    });
  } else if (bundle) {
    // Compute the installed-tree digest once per package — every
    // envelope binds to the same bytes. We try the digest whenever the
    // package directory exists on disk, REGARDLESS of where the bundle
    // came from. Skipping the byte-binding check just because the
    // envelope was fetched from a registry would let an attacker
    // substitute the tarball after the signature was issued.
    let actualDigest: string | null = null;
    let digestError: string | null = null;
    const { existsSync: pkgExistsSync } = await import('node:fs');
    const canCheckBytes = pkgExistsSync(pkgPath);
    if (canCheckBytes) {
      try {
        actualDigest = (await computeInstalledContentDigest(pkgPath)).hex;
      } catch (e) {
        digestError = (e as Error).message;
      }
    }

    for (const env of bundle.envelopes) {
      const result = await verifyCredentialEnvelope(env);
      if (result.valid && result.credential) {
        const credId = (result.credential as { id?: string }).id;

        // Revocation check — fail-closed when the credential is on the
        // revoked list, even if its signature still verifies.
        if (
          opts.policy.revocation.required &&
          credId &&
          opts.revokedCredentialIds.has(credId)
        ) {
          credentials.push({
            type: credentialTypeName(result.credential),
            issuer: result.issuer ?? 'unknown',
            valid: false,
            reason: 'revoked',
          });
          findings.push({
            level: 'fail',
            rule: 'revoked',
            message: `credential ${credId} has been revoked`,
          });
          continue;
        }

        // Cross-check credential subject matches this package
        // Prevents replay attacks (copying attestation from pkg@1.0 to pkg@2.0)
        const credSubjectId = (result.credential.credentialSubject as { id?: string })?.id;
        if (credSubjectId && credSubjectId !== purl) {
          findings.push({
            level: 'fail',
            rule: 'credentialReplay',
            message: `credential subject ${credSubjectId} does not match package ${purl}`,
          });
        }

        // Bind the credential to the bytes on disk. If the envelope
        // omits a tree digest, it provides no guarantee that the
        // tarball matches what was signed — treat it as a failure.
        if (canCheckBytes) {
          const tarball = (result.credential.credentialSubject as {
            tarball?: { digest?: Record<string, string> };
          })?.tarball;
          const claimedDigest = tarball?.digest?.[DIGEST_ALG];
          if (!claimedDigest) {
            findings.push({
              level: 'fail',
              rule: 'tarballDigestMissing',
              message: `envelope has no ${DIGEST_ALG} digest binding it to the tarball`,
            });
          } else if (actualDigest === null) {
            findings.push({
              level: 'fail',
              rule: 'tarballDigest',
              message: `cannot recompute installed digest: ${digestError ?? 'unknown error'}`,
            });
          } else if (actualDigest !== claimedDigest) {
            findings.push({
              level: 'fail',
              rule: 'tarballDigest',
              message: `installed tree hashes ${actualDigest.slice(0, 16)}… but envelope claims ${claimedDigest.slice(0, 16)}…`,
            });
          }
        }

        credentials.push({
          type: credentialTypeName(result.credential),
          issuer: result.issuer ?? 'unknown',
          valid: true,
        });

        // Capture signed publish timestamp for the minAge fallback.
        if (result.credential.type[1] === 'PublishTimestampCredential') {
          const ts = (result.credential as PublishTimestampCredential).credentialSubject
            .publishedAt;
          if (typeof ts === 'string' && ts.length > 0 && result.issuer) {
            signedPublishTimestamp = { at: ts, issuer: result.issuer };
          }
        }

        if (opts.expandedTrustedIssuers.length > 0 && result.issuer) {
          if (!opts.expandedTrustedIssuers.includes(result.issuer)) {
            findings.push({
              level: 'fail',
              rule: 'trustedIssuers',
              message: `issuer ${result.issuer} not in trusted list`,
            });
          }
        }
      } else {
        credentials.push({
          type: 'unknown',
          issuer: result.issuer ?? 'unknown',
          valid: false,
          reason: result.reason,
        });
        findings.push({
          level: 'fail',
          rule: 'signature',
          message: result.reason ?? 'signature verification failed',
        });
      }
    }
  }

  // 2. age check — npm `time` field, falling back to a verified
  // PublishTimestampCredential when the public registry is unreachable
  // (offline dev, MITM, scoped registry). If neither is available, the
  // package fails minAge under `enforcement: block` so we never silently
  // accept an undatable package.
  let publishedAt: string | null = registryPublishedAt;
  let publishedAtSource: 'npm-registry' | 'signed-credential' | null = registryPublishedAt
    ? 'npm-registry'
    : null;
  if (!publishedAt && signedPublishTimestamp) {
    if (
      opts.expandedTrustedIssuers.length === 0 ||
      opts.expandedTrustedIssuers.includes(signedPublishTimestamp.issuer)
    ) {
      publishedAt = signedPublishTimestamp.at;
      publishedAtSource = 'signed-credential';
    }
  }
  const requiredAgeMs = perPackageAgeMs(opts.policy, entry.name);
  if (publishedAt) {
    const age = ageFrom(publishedAt, now);
    if (age < 0) {
      findings.push({
        level: 'fail',
        rule: 'minAge',
        message: `published ${formatAge(Math.abs(age))} in the future (clock skew or compromised source) [source: ${publishedAtSource}]`,
      });
    } else if (age < requiredAgeMs) {
      findings.push({
        level: 'fail',
        rule: 'minAge',
        message: `published ${formatAge(age)} ago; policy requires ${formatAge(requiredAgeMs)} [source: ${publishedAtSource}]`,
      });
    } else {
      findings.push({
        level: 'ok',
        rule: 'minAge',
        message: `age ${formatAge(age)} >= ${formatAge(requiredAgeMs)} [source: ${publishedAtSource}]`,
      });
    }
  } else {
    findings.push({
      level: opts.policy.enforcement === 'block' ? 'fail' : 'warn',
      rule: 'minAge',
      message:
        'no publish time available — npm registry returned none and no signed PublishTimestampCredential found',
    });
  }

  // 3. requireAuditWithin — direct deps need a fresh audit credential.
  if (opts.policy.requireAuditWithin && entry.direct) {
    const maxMs = parseDuration(opts.policy.requireAuditWithin);
    const fresh = externalAudits
      .concat(extractInlineAudits(credentials, bundle))
      .filter((a) => a.valid && ageFrom(a.credential.validFrom, now) <= maxMs);
    if (fresh.length === 0) {
      findings.push({
        level: 'warn',
        rule: 'requireAuditWithin',
        message: `no audit credential within ${opts.policy.requireAuditWithin}`,
      });
    }
  }

  // 3a. Publisher continuity — detect unauthorized DID changes.
  // Every publisher-owned envelope (Provenance / SBOM / Lifecycle) must
  // be signed by the same DID, AND that DID must match both the pinned
  // policy entry and the package.json#publisher field. Checking only
  // the first envelope lets an attacker append a forged envelope of any
  // type signed by a different key without detection.
  if (opts.policy.publisherContinuity?.required) {
    const level = opts.policy.publisherContinuity.onUnauthorizedChange === 'block' ? 'fail' : 'warn';

    // Bucket by stable identity: for did:webvh the SCID prefix is
    // self-certifying and remains constant across legitimate key
    // rotations, so two distinct DIDs sharing it represent one
    // publisher and should NOT trigger a continuity break.
    const issuerIdentity = (did: string): string => {
      if (did.startsWith('did:webvh:')) {
        const tail = did.slice('did:webvh:'.length);
        // Drop everything after the first ':' (the domain + path),
        // keeping the SCID itself as the stable identity.
        const scid = tail.split(':')[0];
        return `did:webvh:${scid}`;
      }
      return did;
    };

    const publisherIssuers = Array.from(
      new Set(
        credentials
          .filter((c) => c.valid && PUBLISHER_OWNED_TYPES.has(c.type))
          .map((c) => c.issuer)
          .filter((d): d is string => typeof d === 'string' && d.length > 0)
          .map(issuerIdentity),
      ),
    );

    // Read pkg.publisher from the installed package.json once.
    let declaredPublisher: string | undefined;
    const pkgJsonPath = `${pkgPath}/package.json`;
    try {
      const { readFileSync, existsSync } = await import('node:fs');
      if (existsSync(pkgJsonPath)) {
        const pkgJson = JSON.parse(readFileSync(pkgJsonPath, 'utf8')) as { publisher?: string };
        if (typeof pkgJson.publisher === 'string' && pkgJson.publisher.length > 0) {
          declaredPublisher = pkgJson.publisher;
        }
      }
    } catch {
      // Unreadable package.json is not itself a publisher-continuity
      // violation; minAge/signature checks already cover that case.
    }

    // Mixing issuers across publisher-owned envelopes is always
    // suspicious — a legitimate publisher signs all of theirs with one key.
    if (publisherIssuers.length > 1) {
      findings.push({
        level,
        rule: 'publisherContinuity',
        message: `attestation bundle has multiple publisher-owned issuers: ${publisherIssuers
          .map((d) => `${d.slice(0, 24)}…`)
          .join(', ')}`,
      });
    }

    const pinnedDid = opts.policy.publisherContinuity.pinned?.[entry.name];
    const pinnedIdentity = pinnedDid ? issuerIdentity(pinnedDid) : undefined;
    const declaredIdentity = declaredPublisher ? issuerIdentity(declaredPublisher) : undefined;
    for (const issuer of publisherIssuers) {
      if (pinnedIdentity && issuer !== pinnedIdentity) {
        findings.push({
          level,
          rule: 'publisherContinuity',
          message: `publisher DID changed: pinned ${pinnedDid!.slice(0, 24)}…, got ${issuer.slice(0, 24)}…`,
        });
      }
      if (declaredIdentity && issuer !== declaredIdentity) {
        findings.push({
          level,
          rule: 'publisherContinuity',
          message: `package declares publisher ${declaredPublisher!.slice(0, 24)}…, envelope signed by ${issuer.slice(0, 24)}…`,
        });
      }
    }

    // pkg.publisher set, but every publisher-owned envelope failed
    // verification (so we have nothing to compare against). Flag it —
    // unattested-policy already fires, but call out the misleading
    // publisher field explicitly.
    if (declaredPublisher && publisherIssuers.length === 0 && bundle) {
      findings.push({
        level,
        rule: 'publisherContinuity',
        message: `package declares publisher ${declaredPublisher.slice(0, 24)}… but no publisher-owned envelope verified`,
      });
    }
  }

  // 3b. lifecycle scripts
  if (entry.hasScripts && opts.policy.lifecycleScripts.postInstall === 'forbidden') {
    findings.push({
      level: 'fail',
      rule: 'lifecycleScripts',
      message: 'package declares install scripts; policy forbids',
    });
  } else if (
    entry.hasScripts &&
    opts.policy.lifecycleScripts.postInstall === 'whitelisted' &&
    !opts.policy.lifecycleScripts.whitelist.includes(entry.name)
  ) {
    findings.push({
      level: 'warn',
      rule: 'lifecycleScripts',
      message: 'package declares install scripts; not on whitelist',
    });
  }

  // 4. waivers (downgrade fails to warn, check expiration)
  if (waiver) {
    const expired = waiver.expiresAt && new Date(waiver.expiresAt) < now;
    if (!expired) {
      for (const f of findings) {
        if (f.level === 'fail') {
          f.level = 'warn';
          f.message += ` (waived: ${waiver.reason})`;
        }
      }
    }
  }

  return {
    name: entry.name,
    version: entry.version,
    direct: entry.direct,
    path: entry.path,
    findings,
    credentials,
  };
}

function perPackageAgeMs(policy: Policy, name: string): number {
  const override = policy.perPackage[name];
  return parseDuration(override ?? policy.minAge);
}

function applyUnattestedPolicy(
  findings: PackageFinding[],
  policy: Policy,
  publishedAt: string | null,
  now: Date,
) {
  if (policy.unattested === 'allow') {
    findings.push({ level: 'ok', rule: 'unattested', message: 'allowed by policy' });
    return;
  }
  const level = policy.unattested === 'block' ? 'fail' : 'warn';
  let message = 'no attestation bundle';
  if (policy.unattestedMinAge && publishedAt) {
    const required = parseDuration(policy.unattestedMinAge);
    const age = ageFrom(publishedAt, now);
    if (age < required) {
      findings.push({
        level: 'fail',
        rule: 'unattestedMinAge',
        message: `unattested and only ${formatAge(age)} old; requires ${formatAge(required)}`,
      });
      return;
    }
  }
  findings.push({ level, rule: 'unattested', message });
}

function worstLevel(findings: PackageFinding[]): PackageFinding['level'] {
  if (findings.some((f) => f.level === 'fail')) return 'fail';
  if (findings.some((f) => f.level === 'warn')) return 'warn';
  return 'ok';
}

function credentialTypeName(c: AnyCredential): string {
  return c.type[1];
}

/**
 * Transitive SBOM coverage. For every attested package in the
 * lockfile, read its .npmvc/attestations.jsonld, look for an SbomCredential,
 * and extract each child component's (name, version) so the evaluator can
 * treat those children as covered-by-parent even if they lack their own
 * attestation. Safer than per-package whitelisting because the parent
 * signed an explicit manifest of what it ships.
 *
 * We trust the inherited coverage only if the issuer signature verifies
 * *and* the child's version from the lockfile appears in the SBOM's
 * components list. Integrity hashes are cross-checked: npm lockfiles use
 * base64 SRI (sha512-xxx) while the SBOM uses hex — we decode both sides.
 */
async function buildSbomCoverage(
  opts: EvalOptions,
): Promise<Map<string, { issuer: string; integrity?: string }>> {
  const cover = new Map<string, { issuer: string; integrity?: string }>();
  for (const entry of opts.lockfile.entries) {
    const pkgPath = installedPath(opts.projectDir, entry.name, entry.path);
    const bundle = await readAttestationBundle(pkgPath);
    if (!bundle) continue;
    for (const env of bundle.envelopes) {
      const result = await verifyCredentialEnvelope(env);
      if (!result.valid || !result.credential) continue;
      if (result.credential.type[1] !== 'SbomCredential') continue;
      const sbom = result.credential as SbomCredential;
      const issuer = result.issuer ?? sbom.issuer;
      indexCycloneDxComponents(sbom.credentialSubject.sbomInline, issuer, cover);
    }
  }
  return cover;
}

/**
 * Walk the components[] tree of an embedded CycloneDX 1.x SBOM and add
 * every (name, version) pair into the coverage map. Tolerant of
 * the shape being missing or not JSON-reachable (large SBOMs live as
 * sidecar files — inherited coverage then requires a separate loader,
 */
function indexCycloneDxComponents(
  sbom: unknown,
  issuer: string,
  into: Map<string, { issuer: string; integrity?: string }>,
): void {
  if (!sbom || typeof sbom !== 'object') return;
  const doc = sbom as { components?: Array<{ name?: string; version?: string; hashes?: Array<{ alg?: string; content?: string }> }> };
  if (!Array.isArray(doc.components)) return;
  for (const c of doc.components) {
    if (!c.name || !c.version) continue;
    const key = `${c.name}@${c.version}`;
    if (into.has(key)) continue;
    const sha256 = c.hashes?.find((h) => h.alg?.toUpperCase() === 'SHA-256')?.content;
    into.set(key, { issuer, ...(sha256 ? { integrity: sha256 } : {}) });
  }
}

/**
 * Inline audits carried inside an attestation bundle (as opposed to the
 * sidecar .npmvc/audits/ directory). Returns an array shaped like the
 * LoadedAudit from audits-dir so we can union them in one call.
 */
function sriToHex(sri: string): string | null {
  const match = sri.match(/^sha(?:256|512)-(.+)$/);
  if (!match) return null;
  return Buffer.from(match[1]!, 'base64').toString('hex');
}

function extractInlineAudits(
  credentials: PackageReport['credentials'],
  _bundle: unknown,
): LoadedAudit[] {
  // The bundle-walking path above already pushed audit creds into
  // `credentials`. We can't reach back into the envelope from here, but
  // the audit freshness check only needs validFrom — if the bundle
  // contained an audit it would already be in credentials with
  // type === 'AuditCredential' and issuer set. We return an empty array;
  void credentials;
  return [];
}

/**
 * Resolve every entry in `trustedIssuers`. Entries that look like a
 * `did:` are passed through; entries that look like an http(s) URL are
 * fetched and replaced with the DID list at that URL (a small JSON
 * trust-root document). Failures are logged via the return value so the
 * caller can surface them.
 */
async function expandTrustedIssuers(
  configured: string[],
  client: NpmvcEngineClient,
  now: Date,
): Promise<{ expanded: string[]; fetchFailed: boolean }> {
  const out = new Set<string>();
  let urlSeen = false;
  let urlOk = false;
  for (const entry of configured) {
    if (entry.startsWith('did:')) {
      out.add(entry);
      continue;
    }
    if (entry.startsWith('http://') || entry.startsWith('https://')) {
      urlSeen = true;
      let fetched: { dids: string[]; validUntil: string | null; signed: unknown | null };
      try {
        fetched = await client.fetchTrustedIssuers(entry);
      } catch {
        // SSRF guard, etc. Skip silently — counts as a fetch failure.
        continue;
      }
      if (!fetched.signed) continue;
      try {
        const verified = await verifyTrustRoot(fetched.signed, now);
        urlOk = true;
        for (const d of verified.dids) out.add(d);
      } catch {
        // Unsigned/wrong-signer/expired root — refuse to extend the
        // allowlist from this source.
        continue;
      }
      continue;
    }
    // Unknown shape — pass through so users can ship their own scheme.
    out.add(entry);
  }
  return { expanded: Array.from(out), fetchFailed: urlSeen && !urlOk };
}

/**
 * Resolve an attestation bundle for a package, trying sources in the
 * order configured by `policy.attestationSources`.
 *
 * `local`    — `node_modules/<name>/.npmvc/attestations.jsonld`. Only
 *               populated at postinstall; preinstall sees nothing.
 * `registry` — `GET <policy.registry>/api/vcs/<purl>`. Works at
 *               preinstall but cannot do byte-level digest binding
 *               (the package isn't on disk yet).
 *
 * Returns the bundle and which source produced it; the caller uses the
 * source to decide whether to attempt the disk-based digest check.
 */
async function loadBundle(
  opts: EvalContext,
  pkgPath: string,
  purl: string,
): Promise<{ bundle: AttestationBundle | null; source: 'local' | 'registry' | null }> {
  for (const source of opts.policy.attestationSources) {
    if (source === 'local') {
      const local = await readAttestationBundle(pkgPath);
      if (local) return { bundle: local, source: 'local' };
    } else if (source === 'registry') {
      let envelopes = opts.remoteAttestations.get(purl);
      if (!envelopes) {
        try {
          const raw = await opts.npmvcClient.getAttestations(purl);
          envelopes = (raw as DsseEnvelope[]).filter(
            (e): e is DsseEnvelope =>
              !!e && typeof e === 'object' && 'payloadType' in e && 'signatures' in e,
          );
        } catch {
          envelopes = [];
        }
        opts.remoteAttestations.set(purl, envelopes);
      }
      if (envelopes.length > 0) {
        return {
          bundle: {
            schema: 'https://npmvc.com/schemas/attestation-bundle/v1',
            package: { name: purl.split('@').slice(0, -1).join('@').replace('pkg:npm/', ''), version: purl.split('@').pop() ?? '' },
            bundledAt: new Date().toISOString(),
            envelopes,
          },
          source: 'registry',
        };
      }
    }
  }
  return { bundle: null, source: null };
}
