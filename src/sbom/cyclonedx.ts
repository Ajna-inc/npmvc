import { promises as fs, readFileSync } from 'node:fs';
import { existsSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';

/**
 * Wrapper around @cyclonedx/cyclonedx-npm CLI.
 *
 * We shell out rather than using its programmatic API because the CLI
 * is what gets security review in the cyclonedx community, and its
 * behavior is stable across versions. The cost is one extra Node
 * subprocess at attest time — fine for CI use.
 *
 * Approach:
 *   1. Resolve the CLI binary via `require.resolve` from our own
 *      node_modules so users don't have to globally install anything.
 *   2. Run it with --package-lock-only when a lockfile exists for speed.
 *   3. Parse, canonicalize, hash.
 */

export interface SbomResult {
  /** Absolute path to the generated SBOM file. */
  path: string;
  /** CycloneDX format version (fixed at 1.6 for now). */
  format: 'cyclonedx-1.6';
  /** sha256 over the UTF-8 bytes of the generated SBOM file. */
  sha256: string;
  /** Size in bytes. */
  size: number;
  /** Parsed JSON (null if too large to inline). */
  document: unknown;
}

export interface GenerateSbomOptions {
  /** Directory containing package.json. */
  projectDir: string;
  /** Output destination. Defaults to a temp file. */
  outPath?: string;
  /** Ignore npm errors (--legacy-peer-deps, --force). */
  ignoreNpmErrors?: boolean;
  /** Pass --package-lock-only (faster, doesn't require node_modules populated). */
  packageLockOnly?: boolean;
}

const INLINE_LIMIT_BYTES = 64 * 1024;

export async function generateSbom(opts: GenerateSbomOptions): Promise<SbomResult> {
  const outPath =
    opts.outPath ??
    join(tmpdir(), `npmvc-sbom-${process.pid}-${Date.now()}.cdx.json`);

  // Detect package manager and choose strategy
  const hasPnpmLock = existsSync(join(opts.projectDir, 'pnpm-lock.yaml'));
  const hasNpmLock = existsSync(join(opts.projectDir, 'package-lock.json')) ||
                     existsSync(join(opts.projectDir, 'npm-shrinkwrap.json'));

  // Walk up to find monorepo root lockfile
  const rootLockPath = !hasPnpmLock && !hasNpmLock ? findLockfileUp(opts.projectDir) : null;

  if (hasPnpmLock || rootLockPath?.endsWith('pnpm-lock.yaml')) {
    return generateSbomFromPnpm(rootLockPath ?? join(opts.projectDir, 'pnpm-lock.yaml'), opts.projectDir, outPath);
  }

  // npm path — use cyclonedx-npm CLI
  const cliPath = resolveCycloneDxCli();
  const args = [
    '--output-file',
    outPath,
    '--output-format',
    'JSON',
    '--spec-version',
    '1.6',
  ];
  if (opts.ignoreNpmErrors) args.push('--ignore-npm-errors');
  if (opts.packageLockOnly) args.push('--package-lock-only');

  await runCli(cliPath, args, opts.projectDir);

  if (!existsSync(outPath)) {
    throw new Error(`cyclonedx-npm did not produce ${outPath}`);
  }

  return finalizeSbom(outPath);
}

function findLockfileUp(dir: string): string | null {
  let current = dir;
  for (let i = 0; i < 10; i++) {
    for (const name of ['pnpm-lock.yaml', 'package-lock.json']) {
      const candidate = join(current, name);
      if (existsSync(candidate)) return candidate;
    }
    const parent = join(current, '..');
    if (parent === current) break;
    current = parent;
  }
  return null;
}

async function generateSbomFromPnpm(lockPath: string, projectDir: string, outPath: string): Promise<SbomResult> {
  const { parsePnpmLockfile } = await import('../lockfile/pnpm.js');
  const report = await parsePnpmLockfile(lockPath);
  const pkgJsonPath = join(projectDir, 'package.json');
  const pkgJson = JSON.parse(readFileSync(pkgJsonPath, 'utf8')) as { name?: string; version?: string };

  const components = report.entries.map(entry => ({
    type: 'library',
    name: entry.name,
    version: entry.version,
    purl: `pkg:npm/${entry.name.replace('@', '%40')}@${entry.version}`,
    ...(entry.integrity ? {
      hashes: [{
        alg: entry.integrity.startsWith('sha512-') ? 'SHA-512' : 'SHA-256',
        content: Buffer.from(entry.integrity.replace(/^sha\d+-/, ''), 'base64').toString('hex'),
      }],
    } : {}),
  }));

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: pkgJson.name ?? 'unknown',
        version: pkgJson.version ?? '0.0.0',
        purl: `pkg:npm/${(pkgJson.name ?? 'unknown').replace('@', '%40')}@${pkgJson.version ?? '0.0.0'}`,
      },
      tools: [{ name: 'npmvc', version: '0.3.1' }],
    },
    components,
  };

  const json = JSON.stringify(sbom, null, 2);
  await fs.writeFile(outPath, json, 'utf8');
  return finalizeSbom(outPath);
}

async function finalizeSbom(outPath: string): Promise<SbomResult> {
  const raw = await fs.readFile(outPath);
  const sha256 = createHash('sha256').update(raw).digest('hex');
  let document: unknown = null;
  if (raw.length <= INLINE_LIMIT_BYTES) {
    try {
      document = JSON.parse(raw.toString('utf8'));
    } catch {
      document = null;
    }
  }
  return { path: outPath, format: 'cyclonedx-1.6', sha256, size: raw.length, document };
}

export function sbomFitsInline(size: number): boolean {
  return size <= INLINE_LIMIT_BYTES;
}

function resolveCycloneDxCli(): string {
  const req = createRequire(import.meta.url);
  // Resolve the package's main entry first — this works regardless of
  // whether the package exposes package.json via its "exports" field.
  // Then walk up directories until we find the package.json.
  let resolved: string;
  try {
    resolved = req.resolve('@cyclonedx/cyclonedx-npm');
  } catch (err) {
    throw new Error(
      'Failed to resolve @cyclonedx/cyclonedx-npm. Run `npm install` in the supplychain package or install it manually: ' +
        (err as Error).message,
    );
  }
  // Walk up from the main entry to find package.json.
  let dir = join(resolved, '..');
  for (let i = 0; i < 8; i++) {
    const candidate = join(dir, 'package.json');
    try {
      const pkg = JSON.parse(readFileSync(candidate, 'utf8')) as {
        name?: string;
        bin?: Record<string, string> | string;
      };
      if (pkg.name === '@cyclonedx/cyclonedx-npm') {
        const binRel = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin?.['cyclonedx-npm'];
        if (!binRel) throw new Error('bin field missing');
        return join(dir, binRel);
      }
    } catch {
      // not the package.json we want; keep walking
    }
    const parent = join(dir, '..');
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error('Could not locate @cyclonedx/cyclonedx-npm package.json');
}

function runCli(cliPath: string, args: string[], cwd: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, ...args], {
      cwd,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, NODE_OPTIONS: '' },
    });
    let stderr = '';
    child.stderr.on('data', (chunk) => (stderr += chunk.toString()));
    child.on('error', reject);
    child.on('exit', (code) => {
      if (code === 0) resolve();
      else reject(new Error(`cyclonedx-npm exited with code ${code}:\n${stderr}`));
    });
  });
}
