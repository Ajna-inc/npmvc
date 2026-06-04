import { promises as fs } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import type { LockEntry, LockfileReport } from './types.js';

/**
 * pnpm-lock.yaml parser. Supports lockfileVersion 6.x (pnpm 8) and
 * 9.x (pnpm 9/10).
 *
 * v6 layout:
 *   packages:
 *     /express@4.21.1:
 *       resolution: { integrity: sha512-... }
 *       dependencies: { body-parser: 1.20.3 }
 *       dev: false
 *       hasBin: false
 *       requiresBuild: true
 *
 * v9 layout:
 *   packages:
 *     express@4.21.1:
 *       resolution: { integrity: sha512-... }
 *       engines: { node: ">=0.10" }
 *   snapshots:
 *     express@4.21.1:
 *       dependencies:
 *         body-parser: 1.20.3
 *
 * Both define direct deps under importers.<path>.dependencies.
 */

interface PnpmLockfileV6 {
  lockfileVersion: string;
  importers: Record<string, PnpmImporter>;
  packages?: Record<string, PnpmPackageV6>;
}

interface PnpmLockfileV9 {
  lockfileVersion: string;
  importers: Record<string, PnpmImporter>;
  packages?: Record<string, PnpmPackageV9>;
  snapshots?: Record<string, PnpmSnapshotV9>;
}

interface PnpmImporter {
  dependencies?: Record<string, PnpmSpecifier>;
  devDependencies?: Record<string, PnpmSpecifier>;
  optionalDependencies?: Record<string, PnpmSpecifier>;
}

interface PnpmSpecifier {
  specifier: string;
  version: string;
}

interface PnpmPackageV6 {
  resolution?: { integrity?: string; tarball?: string };
  dev?: boolean;
  optional?: boolean;
  hasBin?: boolean;
  requiresBuild?: boolean;
  dependencies?: Record<string, string>;
}

interface PnpmPackageV9 {
  resolution?: { integrity?: string; tarball?: string };
  engines?: Record<string, string>;
  hasBin?: boolean;
  requiresBuild?: boolean;
}

interface PnpmSnapshotV9 {
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

export async function parsePnpmLockfile(path: string): Promise<LockfileReport> {
  const raw = await fs.readFile(path, 'utf8');
  const doc = parseYaml(raw) as PnpmLockfileV6 | PnpmLockfileV9;
  const version = parseFloat(String(doc.lockfileVersion ?? '0'));

  if (version < 6) {
    return {
      manager: 'pnpm',
      lockfilePath: path,
      entries: [],
      unresolved: [
        {
          name: '*',
          reason: `lockfileVersion ${doc.lockfileVersion} not supported (expect 6.x / 9.x); run 'pnpm install' with pnpm >= 8`,
        },
      ],
    };
  }

  const directDeps = collectDirectDeps(doc.importers ?? {});
  const entries: LockEntry[] = [];
  const unresolved: Array<{ name: string; reason: string }> = [];

  if (version >= 9) {
    const v9 = doc as PnpmLockfileV9;
    for (const [pkgKey, pkg] of Object.entries(v9.packages ?? {})) {
      const parsed = parsePnpmPackageKey(pkgKey);
      if (!parsed) {
        unresolved.push({ name: pkgKey, reason: 'cannot parse package key' });
        continue;
      }
      entries.push({
        name: parsed.name,
        version: parsed.version,
        integrity: pkg.resolution?.integrity,
        resolved: pkg.resolution?.tarball,
        direct: directDeps.has(parsed.name),
        path: [parsed.name],
        hasScripts: pkg.requiresBuild === true,
      });
    }
  } else {
    // v6 / v7 / v8
    const v6 = doc as PnpmLockfileV6;
    for (const [pkgKey, pkg] of Object.entries(v6.packages ?? {})) {
      const parsed = parsePnpmPackageKey(pkgKey);
      if (!parsed) {
        unresolved.push({ name: pkgKey, reason: 'cannot parse package key' });
        continue;
      }
      entries.push({
        name: parsed.name,
        version: parsed.version,
        integrity: pkg.resolution?.integrity,
        resolved: pkg.resolution?.tarball,
        direct: directDeps.has(parsed.name),
        path: [parsed.name],
        hasScripts: pkg.requiresBuild === true,
      });
    }
  }

  return { manager: 'pnpm', lockfilePath: path, entries, unresolved };
}

/**
 * Extract direct dependency names across all importers (handles monorepos).
 * We intentionally ignore the specifier; we only need the *name* since the
 * `packages:` section gives us concrete versions.
 */
function collectDirectDeps(importers: Record<string, PnpmImporter>): Set<string> {
  const direct = new Set<string>();
  for (const imp of Object.values(importers)) {
    for (const deps of [imp.dependencies, imp.devDependencies, imp.optionalDependencies]) {
      if (!deps) continue;
      for (const name of Object.keys(deps)) direct.add(name);
    }
  }
  return direct;
}

/**
 * Parse a pnpm package key.
 *
 * v6 form:  "/express@4.21.1(peer@1.0.0)" | "/@scope/name@1.2.3"
 * v9 form:  "express@4.21.1(peer@1.0.0)" | "@scope/name@1.2.3"
 *
 * We strip leading slash, drop peer-dep suffixes in parentheses, then split
 * on the LAST '@' preceded by a non-slash character.
 */
export function parsePnpmPackageKey(key: string): { name: string; version: string } | null {
  let k = key.startsWith('/') ? key.slice(1) : key;
  const paren = k.indexOf('(');
  if (paren >= 0) k = k.slice(0, paren);

  // Scoped: "@scope/name@1.2.3" — split on the '@' after the slash
  if (k.startsWith('@')) {
    const slash = k.indexOf('/');
    if (slash < 0) return null;
    const at = k.indexOf('@', slash);
    if (at < 0) return null;
    return { name: k.slice(0, at), version: k.slice(at + 1) };
  }
  const at = k.lastIndexOf('@');
  if (at <= 0) return null;
  return { name: k.slice(0, at), version: k.slice(at + 1) };
}
