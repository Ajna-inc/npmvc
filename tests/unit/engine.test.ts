import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import canonicalizeMod from 'canonicalize';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { createTempDir, cleanupTempDir } from '../setup.js';
import { LocalKeyStore } from '../../src/wallet/local.js';
import {
  issueProvenance,
  issueLifecycle,
  issueSbom,
  issuePublishTimestamp,
} from '../../src/credentials/issue.js';

const canonicalize = canonicalizeMod as unknown as (input: unknown) => string | undefined;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
(ed as any).etc.sha512Sync = (...m: Uint8Array[]) => {
  const total = m.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of m) { out.set(c, off); off += c.length; }
  return sha512(out);
};

async function signTrustRoot(doc: Record<string, unknown>, primaryKeyPath: string) {
  const raw = JSON.parse(await fs.readFile(primaryKeyPath, 'utf8')) as {
    did: string; privateKeyHex: string;
  };
  const canonical = canonicalize(doc);
  if (!canonical) throw new Error('canonicalize failed');
  const sig = await ed.signAsync(
    new TextEncoder().encode(canonical),
    new Uint8Array(Buffer.from(raw.privateKeyHex, 'hex')),
  );
  return {
    ...doc,
    signature: {
      alg: 'Ed25519' as const,
      keyid: `${raw.did}#${raw.did.split(':').pop()}`,
      sig: Buffer.from(sig).toString('base64'),
    },
  };
}
import {
  computeInstalledContentDigest,
  computePackageContentDigest,
} from '../../src/bundle/digest.js';
import { writeAttestationBundle } from '../../src/bundle/pack.js';
import { evaluatePolicy, type NpmvcEngineClient } from '../../src/policy/engine.js';
import type { NpmRegistryClient } from '../../src/registry/npm.js';
import type { LockEntry, LockfileReport } from '../../src/lockfile/types.js';
import type { Policy } from '../../src/policy/types.js';
import { DEFAULT_POLICY } from '../../src/policy/defaults.js';
import type { DsseEnvelope } from '../../src/credentials/envelope.js';

class FakeNpmRegistry implements NpmRegistryClient {
  constructor(private times: Record<string, string | null>) {}
  async getPublishTime(name: string, version: string): Promise<string | null> {
    return this.times[`${name}@${version}`] ?? null;
  }
}

class FakeNpmvcClient implements NpmvcEngineClient {
  attestations = new Map<string, unknown[]>();
  revoked = new Set<string>();
  revokedOk = true;
  trustRoots = new Map<string, { signed: unknown | null; dids: string[]; validUntil: string | null }>();
  trustRootCalls = 0;

  async getAttestations(purl: string): Promise<unknown[]> {
    return this.attestations.get(purl) ?? [];
  }
  async fetchRevokedCredentialIds(): Promise<{ ok: boolean; ids: Set<string> }> {
    return { ok: this.revokedOk, ids: new Set(this.revoked) };
  }
  async fetchTrustedIssuers(url: string): Promise<{
    dids: string[];
    validUntil: string | null;
    signed: unknown | null;
  }> {
    this.trustRootCalls++;
    return this.trustRoots.get(url) ?? { dids: [], validUntil: null, signed: null };
  }
}

interface Fixture {
  dir: string;
  pkgDir: string;
  publisherDid: string;
  publisherKeyPath: string;
  altDid: string;
  envelopes: DsseEnvelope[];
  publishCredId: string;
  provenanceCredId: string;
}

async function buildFixture(): Promise<Fixture> {
  const dir = createTempDir();
  // Two keystores — primary publisher and a third-party (audit / forger).
  const primary = new LocalKeyStore(join(dir, 'wallet-primary.json'));
  const alt = new LocalKeyStore(join(dir, 'wallet-alt.json'));
  const primaryKey = await primary.createKey({ method: 'key' });
  const altKey = await alt.createKey({ method: 'key' });

  // Fake installed package at node_modules/<name>
  const pkgDir = join(dir, 'project', 'node_modules', 'fixture-pkg');
  await fs.mkdir(join(pkgDir, 'lib'), { recursive: true });
  await fs.writeFile(
    join(pkgDir, 'package.json'),
    JSON.stringify({
      name: 'fixture-pkg',
      version: '1.0.0',
      files: ['lib'],
      publisher: primaryKey.did,
    }),
  );
  await fs.writeFile(join(pkgDir, 'lib', 'index.js'), 'export const v = 1;\n');

  // Compute the content digest of what's in pkgDir RIGHT NOW (before
  // we drop attestations.jsonld). Walk-mode digest matches the npm-pack
  // mode digest for this case (verified by digest.test.ts).
  const contentDigest = await computeInstalledContentDigest(pkgDir);

  const subjectId = 'pkg:npm/fixture-pkg@1.0.0';
  const tarball = {
    name: 'fixture-pkg',
    version: '1.0.0',
    digest: { [contentDigest.alg]: contentDigest.hex },
  };

  const prov = await issueProvenance(primary, {
    id: subjectId,
    tarball,
    sourceRepo: { type: 'git', url: 'https://example.com/repo', commit: 'deadbeef' },
    builder: { id: primaryKey.did, kind: 'local' },
    buildCommand: 'tsc',
    toolchain: { node: '20.0.0' },
    reproducible: false,
    slsaLevel: 2,
  });
  const lifecycle = await issueLifecycle(primary, {
    id: subjectId,
    tarball,
    declaredScripts: [],
    postInstallPolicy: 'forbidden',
    whitelistedScripts: [],
  });
  const sbom = await issueSbom(primary, {
    id: subjectId,
    tarball,
    format: 'cyclonedx-1.6',
    sbomDigest: { alg: 'sha256', hex: 'a'.repeat(64) },
    sbomInline: { components: [] },
  });
  const ts = await issuePublishTimestamp(primary, {
    id: subjectId,
    tarball,
    publishedAt: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString(),
    source: 'npmvc-chain',
    observedBy: 'tx:fixture',
  });

  await writeAttestationBundle({
    packageDir: pkgDir,
    name: 'fixture-pkg',
    version: '1.0.0',
    envelopes: [prov.envelope, lifecycle.envelope, sbom.envelope, ts.envelope],
  });

  return {
    dir,
    pkgDir,
    publisherDid: primaryKey.did,
    publisherKeyPath: join(dir, 'wallet-primary.json'),
    altDid: altKey.did,
    envelopes: [prov.envelope, lifecycle.envelope, sbom.envelope, ts.envelope],
    publishCredId: ts.credential.id,
    provenanceCredId: prov.credential.id,
  };
}

function lockfileFor(name: string, version: string): LockfileReport {
  const entry: LockEntry = {
    name,
    version,
    integrity: undefined,
    resolved: undefined,
    direct: true,
    path: [name],
    hasScripts: false,
  };
  return { manager: 'npm', lockfilePath: '<inline>', entries: [entry], unresolved: [] };
}

function withPolicy(p: Partial<Policy>): Policy {
  return { ...DEFAULT_POLICY, ...p } as Policy;
}

describe('policy engine — install-time behavior', () => {
  let fx: Fixture;
  let prevTrustedRoot: string | undefined;
  before(async () => {
    fx = await buildFixture();
    // Override the pinned trust-root DID so tests can sign their own
    // trust-root documents with the fixture's primary key.
    prevTrustedRoot = process.env.NPMVC_TRUSTED_ROOT_DID;
    process.env.NPMVC_TRUSTED_ROOT_DID = fx.publisherDid;
  });
  after(() => {
    if (prevTrustedRoot === undefined) delete process.env.NPMVC_TRUSTED_ROOT_DID;
    else process.env.NPMVC_TRUSTED_ROOT_DID = prevTrustedRoot;
    cleanupTempDir(fx.dir);
  });

  it('accepts a fully-signed, byte-bound, fresh package', async () => {
    const npm = new FakeNpmRegistry({
      'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
    });
    const client = new FakeNpmvcClient();
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({ enforcement: 'block', minAge: '7d', trustedIssuers: [], attestationSources: ['local'] }),
      lockfile: lockfileFor('fixture-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    assert.equal(report.decision, 'allow');
    const pkg = report.packages[0];
    assert.ok(pkg.findings.some((f) => f.level === 'ok' && f.rule === 'minAge'));
    assert.ok(!pkg.findings.some((f) => f.level === 'fail'), `unexpected fails: ${JSON.stringify(pkg.findings)}`);
  });

  it('detects tampering — modified bytes fail tarballDigest', async () => {
    await fs.writeFile(join(fx.pkgDir, 'lib', 'index.js'), 'export const v = 2;\n');
    try {
      const npm = new FakeNpmRegistry({
        'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
      });
      const client = new FakeNpmvcClient();
      const report = await evaluatePolicy({
        projectDir: join(fx.dir, 'project'),
        policy: withPolicy({ enforcement: 'block', attestationSources: ['local'] }),
        lockfile: lockfileFor('fixture-pkg', '1.0.0'),
        registry: npm,
        npmvcClient: client,
      });
      assert.equal(report.decision, 'block');
      assert.ok(report.packages[0].findings.some((f) => f.rule === 'tarballDigest' && f.level === 'fail'));
    } finally {
      // Restore — other tests depend on the original tree.
      await fs.writeFile(join(fx.pkgDir, 'lib', 'index.js'), 'export const v = 1;\n');
    }
  });

  it('revocation: blocks when a credential is on the revoked list', async () => {
    const npm = new FakeNpmRegistry({
      'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
    });
    const client = new FakeNpmvcClient();
    client.revoked.add(fx.provenanceCredId);
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({
        enforcement: 'block',
        attestationSources: ['local'],
        revocation: { required: true, checkVia: 'webvh', registryUrl: 'https://test', maxCacheAge: '10m' },
      }),
      lockfile: lockfileFor('fixture-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    assert.equal(report.decision, 'block');
    assert.ok(report.packages[0].findings.some((f) => f.rule === 'revoked' && f.level === 'fail'));
  });

  it('revocation: passes when no creds are revoked even if required', async () => {
    const npm = new FakeNpmRegistry({
      'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
    });
    const client = new FakeNpmvcClient();
    client.revoked.add('urn:uuid:some-other-credential');
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({
        enforcement: 'block',
        attestationSources: ['local'],
        revocation: { required: true, checkVia: 'webvh', registryUrl: 'https://test', maxCacheAge: '10m' },
      }),
      lockfile: lockfileFor('fixture-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    assert.ok(!report.packages[0].findings.some((f) => f.rule === 'revoked'));
  });

  it('trustedIssuers URL is expanded — DIDs from a properly-signed trust root pass', async () => {
    const signed = await signTrustRoot(
      {
        version: 1,
        updatedAt: new Date().toISOString(),
        rootDid: fx.publisherDid,
        issuers: [{ did: fx.publisherDid, name: 'pub', roles: ['root'] }],
      },
      fx.publisherKeyPath,
    );
    const npm = new FakeNpmRegistry({
      'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
    });
    const client = new FakeNpmvcClient();
    client.trustRoots.set('https://npmvc.com/trust-root.json', {
      signed,
      dids: [fx.publisherDid],
      validUntil: null,
    });
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({
        enforcement: 'block',
        attestationSources: ['local'],
        trustedIssuers: ['https://npmvc.com/trust-root.json'],
      }),
      lockfile: lockfileFor('fixture-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    assert.equal(report.decision, 'allow', `findings: ${JSON.stringify(report.packages[0].findings)}`);
    assert.equal(client.trustRootCalls, 1);
    assert.ok(!report.packages[0].findings.some((f) => f.rule === 'trustedIssuers' && f.level === 'fail'));
  });

  it('trustedIssuers URL — issuer not in signed list is rejected', async () => {
    const signed = await signTrustRoot(
      {
        version: 1,
        updatedAt: new Date().toISOString(),
        rootDid: fx.publisherDid,
        issuers: [{ did: fx.altDid, name: 'other', roles: ['contrib'] }],
      },
      fx.publisherKeyPath,
    );
    const npm = new FakeNpmRegistry({
      'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
    });
    const client = new FakeNpmvcClient();
    client.trustRoots.set('https://npmvc.com/trust-root.json', {
      signed,
      dids: [fx.altDid],
      validUntil: null,
    });
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({
        enforcement: 'block',
        attestationSources: ['local'],
        trustedIssuers: ['https://npmvc.com/trust-root.json'],
      }),
      lockfile: lockfileFor('fixture-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    assert.equal(report.decision, 'block');
    assert.ok(report.packages[0].findings.some((f) => f.rule === 'trustedIssuers' && f.level === 'fail'));
  });

  it('trustedIssuers URL — unsigned trust-root is rejected (returns empty allowlist)', async () => {
    const unsigned = {
      version: 1,
      updatedAt: new Date().toISOString(),
      rootDid: fx.publisherDid,
      issuers: [{ did: fx.publisherDid, name: 'pub', roles: ['root'] }],
    };
    const npm = new FakeNpmRegistry({
      'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
    });
    const client = new FakeNpmvcClient();
    client.trustRoots.set('https://npmvc.com/trust-root.json', {
      signed: unsigned,
      dids: [fx.publisherDid],
      validUntil: null,
    });
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({
        enforcement: 'block',
        attestationSources: ['local'],
        trustedIssuers: ['https://npmvc.com/trust-root.json'],
      }),
      lockfile: lockfileFor('fixture-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    assert.ok(
      report.packages[0].findings.some((f) => f.rule === 'trustRoot' && f.level === 'fail'),
      `expected trustRoot finding, got: ${JSON.stringify(report.packages[0].findings)}`,
    );
  });

  it('revocation: ok flag distinguishes empty list from fetch failure', async () => {
    const npm = new FakeNpmRegistry({
      'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
    });
    const client = new FakeNpmvcClient();
    client.revokedOk = true; // genuinely empty
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({
        enforcement: 'block',
        attestationSources: ['local'],
        trustedIssuers: [], // skip the default trust-root URL for this test
        revocation: { required: true, checkVia: 'webvh', registryUrl: 'https://test', maxCacheAge: '10m' },
      }),
      lockfile: lockfileFor('fixture-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    // Empty + ok = no findings about reachability; package still passes.
    assert.ok(!report.packages[0].findings.some((f) => f.rule === 'revocationUnreachable'));
    assert.equal(report.decision, 'allow', `findings: ${JSON.stringify(report.packages[0].findings)}`);
  });

  it('revocation: fetch-failed flag fires revocationUnreachable under block', async () => {
    const npm = new FakeNpmRegistry({
      'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
    });
    const client = new FakeNpmvcClient();
    client.revokedOk = false;
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({
        enforcement: 'block',
        attestationSources: ['local'],
        trustedIssuers: [],
        revocation: { required: true, checkVia: 'webvh', registryUrl: 'https://test', maxCacheAge: '10m' },
      }),
      lockfile: lockfileFor('fixture-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    assert.ok(
      report.packages[0].findings.some((f) => f.rule === 'revocationUnreachable' && f.level === 'fail'),
    );
  });

  it('publisher continuity: identical DIDs across envelopes pass', async () => {
    // All four fixture envelopes are signed by the same key — the
    // continuity bucketing should see one identity, not four.
    const npm = new FakeNpmRegistry({
      'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
    });
    const client = new FakeNpmvcClient();
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({
        enforcement: 'block',
        attestationSources: ['local'],
        trustedIssuers: [],
        publisherContinuity: { required: true, onUnauthorizedChange: 'block', pinned: {} },
      }),
      lockfile: lockfileFor('fixture-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    assert.ok(
      !report.packages[0].findings.some((f) => f.rule === 'publisherContinuity'),
      `did not expect continuity findings; got: ${JSON.stringify(report.packages[0].findings)}`,
    );
  });

  it('minAge falls back to verified PublishTimestampCredential when npm registry returns null', async () => {
    // 30d ago in PublishTimestampCredential — well past the 7d threshold.
    const npm = new FakeNpmRegistry({});
    const client = new FakeNpmvcClient();
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({ enforcement: 'block', minAge: '7d', attestationSources: ['local'] }),
      lockfile: lockfileFor('fixture-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    const minAge = report.packages[0].findings.find((f) => f.rule === 'minAge');
    assert.ok(minAge);
    assert.equal(minAge.level, 'ok');
    assert.match(minAge.message, /signed-credential/);
  });

  it('minAge fails when both registry and signed cred are missing under block', async () => {
    // Build a bundle WITHOUT a PublishTimestampCredential.
    const npm = new FakeNpmRegistry({});
    const client = new FakeNpmvcClient();
    // Use a different package name so the existing bundle isn't matched.
    // Easier: keep the same package but tell the engine not to read the bundle (registry only).
    client.attestations.set('pkg:npm/no-such-pkg@1.0.0', []);
    const report = await evaluatePolicy({
      projectDir: join(fx.dir, 'project'),
      policy: withPolicy({
        enforcement: 'block',
        unattested: 'allow',
        attestationSources: ['registry'],
      }),
      lockfile: lockfileFor('no-such-pkg', '1.0.0'),
      registry: npm,
      npmvcClient: client,
    });
    const minAge = report.packages[0].findings.find((f) => f.rule === 'minAge');
    assert.ok(minAge);
    assert.equal(minAge.level, 'fail');
  });

  it('remote attestation fetch: registry source serves envelopes when local is absent', async () => {
    const npm = new FakeNpmRegistry({
      'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
    });
    const client = new FakeNpmvcClient();
    client.attestations.set('pkg:npm/fixture-pkg@1.0.0', fx.envelopes);
    // Point projectDir somewhere with no node_modules to force a registry fetch.
    const emptyProject = createTempDir();
    try {
      const report = await evaluatePolicy({
        projectDir: emptyProject,
        policy: withPolicy({ enforcement: 'block', attestationSources: ['local', 'registry'] }),
        lockfile: lockfileFor('fixture-pkg', '1.0.0'),
        registry: npm,
        npmvcClient: client,
      });
      const pkg = report.packages[0];
      // Signatures verify, but the disk-based tarballDigest check is
      // skipped because the bundle came from registry. Result: no
      // `tarballDigest`/`tarballDigestMissing` finding.
      assert.equal(pkg.credentials.filter((c) => c.valid).length, 4);
      assert.ok(!pkg.findings.some((f) => f.rule === 'tarballDigest' || f.rule === 'tarballDigestMissing'));
    } finally {
      cleanupTempDir(emptyProject);
    }
  });

  it('publisher-continuity: mixed issuers across publisher-owned envelopes are flagged', async () => {
    // Append a Provenance envelope from the alt DID to the local bundle.
    const altKs = new LocalKeyStore(join(fx.dir, 'wallet-alt.json'));
    const contentDigest = await computeInstalledContentDigest(fx.pkgDir);
    const forged = await issueProvenance(altKs, {
      id: 'pkg:npm/fixture-pkg@1.0.0',
      tarball: {
        name: 'fixture-pkg',
        version: '1.0.0',
        digest: { [contentDigest.alg]: contentDigest.hex },
      },
      sourceRepo: { type: 'git', url: 'forged', commit: 'x' },
      builder: { id: fx.altDid, kind: 'local' },
      buildCommand: 'forged',
      toolchain: { node: '0.0.0' },
      reproducible: false,
      slsaLevel: 1,
    });
    await writeAttestationBundle({
      packageDir: fx.pkgDir,
      name: 'fixture-pkg',
      version: '1.0.0',
      envelopes: [...fx.envelopes, forged.envelope],
    });
    try {
      const npm = new FakeNpmRegistry({
        'fixture-pkg@1.0.0': new Date(Date.now() - 30 * 86400_000).toISOString(),
      });
      const client = new FakeNpmvcClient();
      const report = await evaluatePolicy({
        projectDir: join(fx.dir, 'project'),
        policy: withPolicy({
          enforcement: 'block',
          attestationSources: ['local'],
          publisherContinuity: { required: true, onUnauthorizedChange: 'block', pinned: {} },
        }),
        lockfile: lockfileFor('fixture-pkg', '1.0.0'),
        registry: npm,
        npmvcClient: client,
      });
      assert.equal(report.decision, 'block');
      assert.ok(
        report.packages[0].findings.some(
          (f) => f.rule === 'publisherContinuity' && f.message.includes('multiple publisher-owned issuers'),
        ),
      );
    } finally {
      // Restore the legitimate bundle for subsequent tests.
      await writeAttestationBundle({
        packageDir: fx.pkgDir,
        name: 'fixture-pkg',
        version: '1.0.0',
        envelopes: fx.envelopes,
      });
    }
  });
});

describe('digest helper: attest-time and walk paths agree', () => {
  it('npm-pack-view matches walk-view for the fixture package', async () => {
    const fx = await buildFixture();
    try {
      const attestView = await computePackageContentDigest(fx.pkgDir);
      const installView = await computeInstalledContentDigest(fx.pkgDir);
      assert.equal(attestView.hex, installView.hex);
    } finally {
      cleanupTempDir(fx.dir);
    }
  });
});
