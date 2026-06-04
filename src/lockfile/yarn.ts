import { promises as fs } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import type { LockEntry, LockfileReport } from './types.js';

/**
 * yarn.lock parser — yarn v4/berry (YAML) only. Yarn v1 (custom format)
 * is not supported because it's effectively deprecated and pnpm/npm are
 * the growth path.
 *
 * Yarn v4 layout:
 *   __metadata:
 *     version: 8
 *   "express@npm:^4.21.1":
 *     version: 4.21.1
 *     resolution: "express@npm:4.21.1"
 *     dependencies:
 *       body-parser: "npm:1.20.3"
 *     checksum: 10/XXX
 *     languageName: node
 *     linkType: hard
 */

interface YarnEntry {
  version?: string;
  resolution?: string;
  dependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  checksum?: string;
  languageName?: string;
  linkType?: string;
}

export async function parseYarnLockfile(path: string, rootDirect: Set<string>): Promise<LockfileReport> {
  const raw = await fs.readFile(path, 'utf8');
  const trimmed = raw.replace(/^# .*$/gm, '').trim();

  // Reject yarn v1 (missing YAML __metadata header)
  if (!trimmed.startsWith('__metadata')) {
    return {
      manager: 'yarn',
      lockfilePath: path,
      entries: [],
      unresolved: [
        {
          name: '*',
          reason:
            "yarn.lock looks like yarn v1 format (not supported). Upgrade to yarn v4 ('yarn set version stable') or run 'npm i --package-lock-only' to generate package-lock.json.",
        },
      ],
    };
  }

  const doc = parseYaml(trimmed) as Record<string, YarnEntry | unknown>;
  const entries: LockEntry[] = [];
  const unresolved: Array<{ name: string; reason: string }> = [];

  for (const [key, value] of Object.entries(doc)) {
    if (key === '__metadata') continue;
    const entry = value as YarnEntry;
    if (!entry || typeof entry !== 'object') continue;
    if (entry.linkType && entry.linkType !== 'hard') {
      // 'soft' link = workspace; skip — walker handles workspace deps separately.
      continue;
    }
    const parsed = parseYarnResolutionKey(key);
    if (!parsed) {
      unresolved.push({ name: key, reason: 'cannot parse yarn resolution key' });
      continue;
    }
    if (!entry.version) {
      unresolved.push({ name: parsed.name, reason: 'no version in lockfile entry' });
      continue;
    }
    entries.push({
      name: parsed.name,
      version: entry.version,
      integrity: entry.checksum ? normaliseYarnChecksum(entry.checksum) : undefined,
      resolved: entry.resolution,
      direct: rootDirect.has(parsed.name),
      path: [parsed.name],
      hasScripts: false, // yarn v4 doesn't expose this; infer at verify-time if needed.
    });
  }

  return { manager: 'yarn', lockfilePath: path, entries, unresolved };
}

/**
 * A yarn v4 resolution key can list multiple descriptors separated by ", ":
 *   "express@npm:^4.21.0, express@npm:^4.21.1"
 * All share the same (name, version). We return the first valid one.
 */
export function parseYarnResolutionKey(key: string): { name: string; specifier: string } | null {
  const first = key.split(',')[0]?.trim();
  if (!first) return null;
  // "name@npm:spec" or "@scope/name@npm:spec"
  if (first.startsWith('@')) {
    const slash = first.indexOf('/');
    if (slash < 0) return null;
    const at = first.indexOf('@', slash);
    if (at < 0) return null;
    return { name: first.slice(0, at), specifier: first.slice(at + 1) };
  }
  const at = first.lastIndexOf('@');
  if (at <= 0) return null;
  return { name: first.slice(0, at), specifier: first.slice(at + 1) };
}

/**
 * Yarn v4 checksums look like "10/5f9f2...d82" — the "10/" prefix is the
 * cacheKey. We keep the raw hex for comparison only; we don't convert to
 * SRI because npm integrity format is base64, not hex, and cross-checking
 * is done via repack-and-rehash in the verifier anyway.
 */
function normaliseYarnChecksum(chk: string): string {
  const slash = chk.indexOf('/');
  return slash >= 0 ? chk.slice(slash + 1) : chk;
}

/**
 * Read a project's `package.json` to determine which packages are direct
 * (root-workspace) deps. Yarn v4 doesn't mark this in lockfile entries.
 */
export async function readDirectDepsFromPackageJson(pkgPath: string): Promise<Set<string>> {
  const raw = await fs.readFile(pkgPath, 'utf8');
  const pkg = JSON.parse(raw) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
  };
  const set = new Set<string>();
  for (const bucket of [pkg.dependencies, pkg.devDependencies, pkg.optionalDependencies]) {
    if (!bucket) continue;
    for (const name of Object.keys(bucket)) set.add(name);
  }
  return set;
}
