/**
 * Normalized lockfile representation.
 * All three supported lockfiles (npm/pnpm/yarn) collapse to this shape.
 */
export interface LockEntry {
  name: string;
  version: string;
  /** The package manager's integrity string, e.g. "sha512-XXX...". */
  integrity?: string;
  /** Tarball URL if known (may be absent for git/file deps). */
  resolved?: string;
  /** Is this a direct dep of the root project (vs. transitive)? */
  direct: boolean;
  /** Parent chain (useful for reporting: "root > express > body-parser"). */
  path: string[];
  /** If true, the lockfile knows this package declares lifecycle scripts. */
  hasScripts?: boolean;
}

export interface LockfileReport {
  manager: 'npm' | 'pnpm' | 'yarn';
  lockfilePath: string;
  entries: LockEntry[];
  /** Any entries we couldn't fully resolve (git, file, unknown). */
  unresolved: Array<{ name: string; reason: string }>;
}
