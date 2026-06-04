import { existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { parseNpmLockfile } from './npm.js';
import { parsePnpmLockfile } from './pnpm.js';
import { parseYarnLockfile, readDirectDepsFromPackageJson } from './yarn.js';
import type { LockfileReport } from './types.js';

export async function detectLockfile(cwd: string): Promise<LockfileReport> {
  const npm = join(cwd, 'package-lock.json');
  if (existsSync(npm)) return parseNpmLockfile(npm);
  const pnpm = join(cwd, 'pnpm-lock.yaml');
  if (existsSync(pnpm)) return parsePnpmLockfile(pnpm);
  const yarn = join(cwd, 'yarn.lock');
  if (existsSync(yarn)) {
    const pkgJson = join(dirname(yarn), 'package.json');
    const direct = existsSync(pkgJson) ? await readDirectDepsFromPackageJson(pkgJson) : new Set<string>();
    return parseYarnLockfile(yarn, direct);
  }
  throw new Error(
    `No lockfile found in ${cwd}. Run 'npm install' (or 'pnpm install' / 'yarn install') first so we can verify the resolved tree.`,
  );
}
