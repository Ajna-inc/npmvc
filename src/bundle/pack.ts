import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import type { DsseEnvelope } from '../credentials/envelope.js';
import type { AttestationBundle } from './types.js';

export interface PackParams {
  /** Package directory (where package.json lives). */
  packageDir: string;
  name: string;
  version: string;
  integrity?: string;
  envelopes: DsseEnvelope[];
}

/**
 * Writes `.npmvc/attestations.jsonld` inside `packageDir`. npm pack will
 * then include it automatically because `.npmvc/` is not in the default
 * ignore list (we document `files` in package.json in the README).
 */
export async function writeAttestationBundle(params: PackParams): Promise<string> {
  const bundle: AttestationBundle = {
    schema: 'https://npmvc.com/schemas/attestation-bundle/v1',
    package: { name: params.name, version: params.version, integrity: params.integrity },
    bundledAt: new Date().toISOString(),
    envelopes: params.envelopes,
  };

  const dir = join(params.packageDir, '.npmvc');
  await fs.mkdir(dir, { recursive: true });
  const out = join(dir, 'attestations.jsonld');
  await fs.writeFile(out, JSON.stringify(bundle, null, 2));
  return out;
}
