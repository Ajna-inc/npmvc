import { promises as fs } from 'node:fs';
import type { LockEntry, LockfileReport } from './types.js';

/**
 * Parser for package-lock.json (npm v7+ "lockfileVersion": 2 or 3).
 * Older v1 lockfiles are converted lazily by ignoring "dependencies"
 * and reading only "packages".
 */
interface NpmLockfile {
  name?: string;
  lockfileVersion: number;
  packages: Record<string, NpmLockPackage>;
}

interface NpmLockPackage {
  name?: string;
  version?: string;
  resolved?: string;
  integrity?: string;
  dev?: boolean;
  optional?: boolean;
  hasInstallScript?: boolean;
  dependencies?: Record<string, string>;
}

export async function parseNpmLockfile(path: string): Promise<LockfileReport> {
  const raw = await fs.readFile(path, 'utf8');
  const doc = JSON.parse(raw) as NpmLockfile;
  if (doc.lockfileVersion < 2) {
    return {
      manager: 'npm',
      lockfilePath: path,
      entries: [],
      unresolved: [{ name: '*', reason: `lockfileVersion ${doc.lockfileVersion} not supported; run 'npm i --package-lock-only' with npm >= 7` }],
    };
  }

  const entries: LockEntry[] = [];
  const unresolved: Array<{ name: string; reason: string }> = [];
  const rootDeps = doc.packages['']?.dependencies ?? {};

  for (const [modulePath, pkg] of Object.entries(doc.packages)) {
    if (modulePath === '') continue;
    const name = pkg.name ?? inferNameFromPath(modulePath);
    if (!name) {
      unresolved.push({ name: modulePath, reason: 'no name found' });
      continue;
    }
    if (!pkg.version) {
      unresolved.push({ name, reason: 'no version (likely file: or git: spec)' });
      continue;
    }
    entries.push({
      name,
      version: pkg.version,
      integrity: pkg.integrity,
      resolved: pkg.resolved,
      direct: name in rootDeps,
      path: pathFromModulePath(modulePath),
      hasScripts: pkg.hasInstallScript === true,
    });
  }

  return { manager: 'npm', lockfilePath: path, entries, unresolved };
}

/** "node_modules/foo/node_modules/bar" → ["foo", "bar"]. Last element = package. */
function pathFromModulePath(p: string): string[] {
  return p
    .split('node_modules/')
    .filter(Boolean)
    .map((s) => s.replace(/\/$/, ''));
}

function inferNameFromPath(p: string): string | undefined {
  const parts = pathFromModulePath(p);
  return parts[parts.length - 1];
}
