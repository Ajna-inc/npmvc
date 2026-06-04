import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';

const execFileAsync = promisify(execFile);

export const DIGEST_ALG = 'sha256-tree-v1';

/**
 * Files that are intentionally excluded from the content digest. Skipping
 * `.npmvc/attestations.jsonld` is what makes the scheme tractable — the
 * file would otherwise have to contain a digest of itself.
 */
const SKIP_FROM_DIGEST = new Set<string>(['.npmvc/attestations.jsonld']);

interface NpmPackEntry {
  path: string;
}
interface NpmPackOutput {
  files?: NpmPackEntry[];
}

/**
 * Deterministic content digest over the files that will ship inside the
 * npm tarball, excluding `.npmvc/attestations.jsonld` itself. Used at
 * `npmvc attest` time to bind the credential to the package bytes the
 * consumer will see.
 *
 * The file selection is sourced from `npm pack --dry-run --json
 * --ignore-scripts` so it matches exactly what npm packs (respects
 * `files`, `.npmignore`, default ignores). `--ignore-scripts` avoids
 * recursing into the same `prepack` hook that called us.
 *
 * Canonical form:
 *   sha256(JSON.stringify({
 *     alg: "sha256-tree-v1",
 *     files: [{ path, sha256 }, ...sorted by path],
 *   }))
 */
export async function computePackageContentDigest(
  packageDir: string,
): Promise<{ alg: typeof DIGEST_ALG; hex: string }> {
  const files = await listPackedFiles(packageDir);
  const hex = await hashFileSet(packageDir, files);
  return { alg: DIGEST_ALG, hex };
}

/**
 * Recompute the same digest from an already-installed package directory
 * (i.e. `node_modules/<name>/`). Walks the filesystem rather than
 * shelling out to `npm pack`, because the install-time tree IS what was
 * inside the tarball — minus any nested `node_modules/` that the
 * package manager hoisted in.
 */
export async function computeInstalledContentDigest(
  installedDir: string,
): Promise<{ alg: typeof DIGEST_ALG; hex: string }> {
  const files = await walkInstalled(installedDir);
  const hex = await hashFileSet(installedDir, files);
  return { alg: DIGEST_ALG, hex };
}

async function listPackedFiles(packageDir: string): Promise<string[]> {
  // Pass a minimal env so NODE_OPTIONS / npm_config_* in the caller's
  // shell can't change what `npm pack` selects. Determinism matters:
  // the same package source must produce the same content digest.
  const cleanEnv: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    HOME: process.env.HOME ?? '',
  };
  const { stdout } = await execFileAsync(
    'npm',
    ['pack', '--dry-run', '--json', '--ignore-scripts'],
    { cwd: packageDir, env: cleanEnv, maxBuffer: 32 * 1024 * 1024 },
  );
  const trimmed = stdout.trim();
  if (!trimmed) throw new Error('npm pack --dry-run produced no output');
  const parsed = JSON.parse(trimmed) as NpmPackOutput[] | NpmPackOutput;
  const obj = Array.isArray(parsed) ? parsed[0] : parsed;
  if (!obj?.files) throw new Error('npm pack --dry-run did not list files');
  return obj.files.map((f) => f.path);
}

async function walkInstalled(root: string): Promise<string[]> {
  const out: string[] = [];
  await walk(root, '', out);
  return out;
}

async function walk(root: string, rel: string, out: string[]): Promise<void> {
  const dir = rel ? join(root, rel) : root;
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const e of entries) {
    // Nested node_modules belong to a different package; the tarball
    // never contained them (bundleDependencies is rare enough to ignore
    // for now — flag it if needed by adding to SKIP_FROM_DIGEST).
    if (e.name === 'node_modules') continue;
    const childRel = rel ? `${rel}/${e.name}` : e.name;
    // Refuse symlinks. Following them would hash content from outside
    // the package tree (defeating byte-binding). Skipping them
    // silently would let an attacker ship a symlink at sign time and
    // a different target at verify time. Fail-closed is the only
    // safe call.
    if (e.isSymbolicLink()) {
      throw new Error(
        `unsupported: symlink in package tree at ${childRel}. ` +
          'Packages must not contain symlinks for npmvc digest binding.',
      );
    }
    if (e.isDirectory()) {
      await walk(root, childRel, out);
    } else if (e.isFile()) {
      out.push(childRel);
    }
  }
}

async function hashFileSet(root: string, files: string[]): Promise<string> {
  const entries: { path: string; sha256: string }[] = [];
  for (const path of files) {
    if (SKIP_FROM_DIGEST.has(path)) continue;
    const abs = join(root, path);
    // lstat so symlinks are detected as symlinks (vs. followed).
    const st = await fs.lstat(abs);
    if (st.isSymbolicLink()) {
      throw new Error(
        `unsupported: symlink in package tree at ${path}. ` +
          'Packages must not contain symlinks for npmvc digest binding.',
      );
    }
    const data = await fs.readFile(abs);
    entries.push({ path, sha256: createHash('sha256').update(data).digest('hex') });
  }
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const canonical = JSON.stringify({ alg: DIGEST_ALG, files: entries });
  return createHash('sha256').update(canonical).digest('hex');
}
