import pc from 'picocolors';
import { execSync } from 'node:child_process';
import { existsSync, promises as fs, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { defaultKeyPath, resolveWallet } from '../wallet/factory.js';
import { NpmvcRegistryClient, loadRegistryToken, refreshRegistryToken } from '../registry/npmvc.js';
import { readPackageJson } from '../util/pkg.js';
import { detectBuilder, toolchainSnapshot } from '../util/env.js';
import { issueProvenance, issueSbom, issueLifecycle } from '../credentials/issue.js';
import { writeAttestationBundle } from '../bundle/pack.js';
import type { DsseEnvelope } from '../credentials/envelope.js';
import { generateSbom, sbomFitsInline } from '../sbom/index.js';
import { computePackageContentDigest } from '../bundle/digest.js';

export interface AttestOptions {
  cwd: string;
  keyPath?: string;
  sourceRepo?: string;
  commit?: string;
  buildCommand?: string;
  skipSbom?: boolean;
  slsaLevel?: 1 | 2 | 3 | 4;
  registry?: string;
}

export async function attestCommand(opts: AttestOptions): Promise<void> {
  const keystore = resolveWallet({ localPath: opts.keyPath ?? defaultKeyPath() });
  const pkg = await readPackageJson(opts.cwd);
  const key = await keystore.currentKey();

  // Refuse to sign if the package declares a publisher that doesn't
  // match the signing key. Bundling envelopes from a different DID
  // makes the publisher field meaningless and gives any holder of any
  // valid npmvc key the ability to attest as anyone.
  if (typeof pkg.publisher === 'string' && pkg.publisher.length > 0 && pkg.publisher !== key.did) {
    throw new Error(
      `package.json#publisher (${pkg.publisher}) does not match the signing key DID (${key.did}). ` +
        `Update package.json#publisher or sign with the matching key (use --key-path).`,
    );
  }

  // If `files` is set but doesn't include `.npmvc`, the attestation
  // bundle we're about to write will be excluded from the published
  // tarball. Warn loudly — silent attest-without-shipping is a common
  // foot-gun.
  if (Array.isArray((pkg as { files?: unknown }).files)) {
    const files = (pkg as unknown as { files: string[] }).files;
    if (!files.some((f) => f === '.npmvc' || f === '.npmvc/' || f === '.npmvc/*')) {
      console.log(
        pc.yellow(
          '⚠ package.json#files does not include ".npmvc" — the attestation will be built but NOT included in the npm tarball.',
        ),
      );
      console.log(
        pc.dim(
          '  fix: npm pkg set files=\'[' +
            files.map((f) => `"${f}"`).concat('".npmvc"').join(', ') +
            ']\' --json',
        ),
      );
    }
  }

  const sourceRepo = resolveSourceRepo({
    explicit: opts.sourceRepo,
    fromPkg: pkg.repository,
    cwd: opts.cwd,
  });
  const commit = opts.commit ?? safeGitCommit(opts.cwd) ?? 'unknown';
  const builder = detectBuilder();
  const toolchain = toolchainSnapshot();
  const subjectId = `pkg:npm/${pkg.name}@${pkg.version}`;

  // Stage the SBOM sidecar (if any) BEFORE computing the content
  // digest so the digest covers the SBOM bytes. The attestation file
  // itself is excluded by computePackageContentDigest.
  let sbomCredentialSubject: {
    format: 'cyclonedx-1.6';
    sbomDigest: { alg: 'sha256'; hex: string };
    sbomUrl?: string;
    sbomInline?: unknown;
  } | null = null;
  if (!opts.skipSbom) {
    try {
      const sbom = await generateSbom({
        projectDir: opts.cwd,
        ignoreNpmErrors: true,
        packageLockOnly: true,
      });
      let sbomUrl: string | undefined;
      let sbomInline: unknown | undefined;
      if (sbomFitsInline(sbom.size) && sbom.document !== null) {
        sbomInline = sbom.document;
      } else {
        const sidecarDir = join(opts.cwd, '.npmvc');
        await fs.mkdir(sidecarDir, { recursive: true });
        const sidecarPath = join(sidecarDir, 'sbom.cdx.json');
        await fs.copyFile(sbom.path, sidecarPath);
        sbomUrl = './.npmvc/sbom.cdx.json';
      }
      sbomCredentialSubject = {
        format: 'cyclonedx-1.6',
        sbomDigest: { alg: 'sha256', hex: sbom.sha256 },
        ...(sbomUrl ? { sbomUrl } : {}),
        ...(sbomInline !== undefined ? { sbomInline } : {}),
      };
    } catch (err) {
      console.log(
        pc.yellow(
          `⚠ SBOM generation skipped: ${(err as Error).message}. Re-run with --skip-sbom to silence, or install a lockfile + node_modules.`,
        ),
      );
    }
  }

  // Bind the credential to the package contents. Without this every
  // envelope is a free-floating signature over a name/version pair —
  // an MITM can substitute any tarball and the signatures still verify.
  const contentDigest = await computePackageContentDigest(opts.cwd);
  const tarball = {
    name: pkg.name,
    version: pkg.version,
    digest: { [contentDigest.alg]: contentDigest.hex },
  };

  const envelopes: DsseEnvelope[] = [];

  const provenance = await issueProvenance(keystore, {
    id: subjectId,
    tarball,
    sourceRepo: { type: 'git', url: sourceRepo, commit },
    builder: { id: key.did, kind: builder.kind, runId: builder.runId },
    buildCommand: opts.buildCommand ?? pkg.scripts?.build ?? '',
    toolchain,
    reproducible: false,
    slsaLevel: opts.slsaLevel ?? 2,
  });
  envelopes.push(provenance.envelope);

  const lifecycle = await issueLifecycle(keystore, {
    id: subjectId,
    tarball,
    declaredScripts: Object.keys(pkg.scripts ?? {}),
    postInstallPolicy: pkg.scripts?.postinstall ? 'whitelisted' : 'forbidden',
    whitelistedScripts: pkg.scripts?.postinstall ? ['postinstall'] : [],
  });
  envelopes.push(lifecycle.envelope);

  if (sbomCredentialSubject) {
    const sbomCred = await issueSbom(keystore, {
      id: subjectId,
      tarball,
      ...sbomCredentialSubject,
    });
    envelopes.push(sbomCred.envelope);
  }

  const out = await writeAttestationBundle({
    packageDir: opts.cwd,
    name: pkg.name,
    version: pkg.version,
    envelopes,
  });

  console.log(pc.green(`✓ attested ${pkg.name}@${pkg.version}`));
  console.log(`  issuer: ${key.did}`);
  console.log(`  wrote:  ${out}`);
  console.log(`  creds:  ${envelopes.length} (Provenance, Lifecycle${opts.skipSbom ? '' : ', SBOM'})`);
  console.log(pc.dim('npm pack / npm publish will include .npmvc/attestations.jsonld automatically.'));

  // Sync to registry if requested
  if (opts.registry) {
    let token = await loadRegistryToken(opts.registry);
    if (token) {
      const client = new NpmvcRegistryClient(opts.registry);
      try {
        for (const env of envelopes) {
          await client.uploadAttestation(subjectId, env, token);
        }
        console.log(pc.green(`  synced to ${opts.registry}`));
      } catch (err) {
        // Auto-refresh token on 403 and retry
        if (String(err).includes('403')) {
          const refreshed = await refreshRegistryToken(opts.registry);
          if (refreshed) {
            token = refreshed;
            try {
              for (const env of envelopes) {
                await client.uploadAttestation(subjectId, env, token);
              }
              console.log(pc.green(`  synced to ${opts.registry} (token refreshed)`));
            } catch (retryErr) {
              console.log(pc.yellow(`  ⚠ registry sync failed after token refresh: ${(retryErr as Error).message}`));
            }
          } else {
            console.log(pc.yellow(`  ⚠ token expired — run 'npmvc register' to get a new one`));
          }
        } else {
          console.log(pc.yellow(`  ⚠ registry sync failed: ${(err as Error).message}`));
        }
      }
    } else {
      console.log(pc.dim(`  no token for ${opts.registry}; run 'npmvc register' first to sync`));
    }
  }
}

/**
 * Source-repo URL discovery, in order of preference:
 *   1. Explicit --source-repo flag
 *   2. Current package.json#repository
 *   3. A parent package.json#repository (workspace root)
 *   4. `git config --get remote.origin.url`, run from the workspace root
 *      where `.git/` lives
 *   5. 'unknown' (still attestable, but provenance can't be checked)
 */
function resolveSourceRepo(input: {
  explicit?: string;
  fromPkg: unknown;
  cwd: string;
}): string {
  if (input.explicit) return input.explicit;
  const fromOwn = pkgRepoUrl(input.fromPkg);
  if (fromOwn) return fromOwn;
  const fromParent = findParentRepoUrl(input.cwd);
  if (fromParent) return fromParent;
  const fromGit = safeGitOriginUrl(input.cwd);
  if (fromGit) return fromGit;
  return 'unknown';
}

function pkgRepoUrl(repo: unknown): string | null {
  if (typeof repo === 'string' && repo.length > 0) return repo;
  if (repo && typeof repo === 'object' && 'url' in repo) {
    const url = (repo as { url?: string }).url;
    return typeof url === 'string' && url.length > 0 ? url : null;
  }
  return null;
}

function findParentRepoUrl(start: string): string | null {
  let dir = resolve(start);
  while (true) {
    const parent = dirname(dir);
    if (parent === dir) return null;
    dir = parent;
    const pkgPath = join(dir, 'package.json');
    if (existsSync(pkgPath)) {
      try {
        const parentPkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as { repository?: unknown };
        const url = pkgRepoUrl(parentPkg.repository);
        if (url) return url;
      } catch {
        // ignore unreadable parent package.json
      }
    }
    if (existsSync(join(dir, '.git'))) {
      // Stop at the repo root even if it has no repository field —
      // safeGitOriginUrl will catch this.
      return null;
    }
  }
}

function safeGitCommit(cwd: string): string | null {
  try {
    return execSync('git rev-parse HEAD', { cwd, stdio: ['ignore', 'pipe', 'ignore'] })
      .toString()
      .trim();
  } catch {
    return null;
  }
}

function safeGitOriginUrl(cwd: string): string | null {
  try {
    const url = execSync('git config --get remote.origin.url', {
      cwd,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
      .toString()
      .trim();
    return url.length > 0 ? url : null;
  } catch {
    return null;
  }
}
