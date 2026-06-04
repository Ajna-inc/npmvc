import { promises as fs } from 'node:fs';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import type { AttestationBundle } from './types.js';

/**
 * Read `.npmvc/attestations.jsonld` from an installed package directory.
 * Returns null if no bundle is present (which is normal for most npm
 * packages today — the policy engine decides how to handle that).
 */
export async function readAttestationBundle(pkgDir: string): Promise<AttestationBundle | null> {
  const path = join(pkgDir, '.npmvc', 'attestations.jsonld');
  if (!existsSync(path)) return null;
  try {
    const raw = await fs.readFile(path, 'utf8');
    const parsed = JSON.parse(raw) as AttestationBundle;
    if (parsed.schema !== 'https://npmvc.com/schemas/attestation-bundle/v1') return null;
    if (!Array.isArray(parsed.envelopes)) return null;
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Resolve the installed location of a package inside a project.
 * npm hoists, so we prefer the shallowest node_modules that contains it.
 */
export function installedPath(projectDir: string, name: string, pathChain: string[]): string {
  // pathChain example: ["express", "body-parser"] → projectDir/node_modules/express/node_modules/body-parser
  const chain = pathChain.length > 0 ? pathChain : [name];
  let p = projectDir;
  for (const segment of chain) {
    p = join(p, 'node_modules', segment);
  }
  return p;
}
