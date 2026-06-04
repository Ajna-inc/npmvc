import pc from 'picocolors';
import { promises as fs } from 'node:fs';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { defaultKeyPath } from '../wallet/factory.js';
import { LocalKeyStore } from '../wallet/local.js';
import { buildMerkleRoot } from '../anchor/merkle.js';
import type { AnchorRecord } from '../anchor/types.js';

/**
 * Build a Merkle root over issued VCs and record locally.
 */

export interface AnchorPublishOptions {
  vcDir: string;
  network?: 'local-only' | 'npmvc-devnet' | 'npmvc-testnet' | 'npmvc-mainnet';
  outPath?: string;
  keyPath?: string;
}

export async function anchorPublishCommand(opts: AnchorPublishOptions): Promise<void> {
  const network = opts.network ?? 'local-only';
  const keystore = new LocalKeyStore(opts.keyPath ?? defaultKeyPath());
  const key = await keystore.currentKey();

  const entries = await collectEntries(opts.vcDir);
  if (entries.length === 0) {
    console.log(pc.yellow('no envelopes found; nothing to anchor'));
    return;
  }

  const { root, leafCount } = buildMerkleRoot(entries.map((e) => e.digest));
  const record: AnchorRecord = {
    schema: 'https://npmvc.com/schemas/anchor/v1',
    issuer: key.did,
    network,
    lastAnchor: new Date().toISOString(),
    merkleRoot: root,
    txHash: null,
    entries,
  };

  const outPath =
    opts.outPath ??
    join(homedir(), '.npmvc', 'anchors', sanitizeDid(key.did) + '.json');
  await fs.mkdir(join(outPath, '..'), { recursive: true });
  await fs.writeFile(outPath, JSON.stringify(record, null, 2));

  console.log(pc.green('✓ anchor recorded'));
  console.log(`  leaves:      ${leafCount}`);
  console.log(`  merkleRoot:  ${root}`);
  console.log(`  network:     ${network}`);
  console.log(`  stored:      ${outPath}`);
}

async function collectEntries(
  dir: string,
): Promise<Array<{ credentialId: string; digest: string }>> {
  if (!existsSync(dir)) return [];
  const out: Array<{ credentialId: string; digest: string }> = [];
  const files = await walkJsonld(dir);
  for (const file of files) {
    try {
      const raw = await fs.readFile(file, 'utf8');
      const parsed = JSON.parse(raw) as { envelopes?: unknown[] } | { payload?: string };
      if ('envelopes' in parsed && Array.isArray(parsed.envelopes)) {
        for (const env of parsed.envelopes) out.push(digestEnvelope(env));
      } else {
        out.push(digestEnvelope(parsed));
      }
    } catch { /* skip */ }
  }
  return out;
}

async function walkJsonld(dir: string): Promise<string[]> {
  const found: string[] = [];
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const e of entries) {
    const full = join(dir, e.name);
    if (e.isDirectory()) found.push(...(await walkJsonld(full)));
    else if (e.isFile() && (e.name.endsWith('.jsonld') || e.name.endsWith('.json'))) {
      found.push(full);
    }
  }
  return found;
}

function digestEnvelope(env: unknown): { credentialId: string; digest: string } {
  const payload = (env as { payload?: string } | null)?.payload ?? '';
  const payloadBytes = Buffer.from(payload, 'base64');
  let credentialId = 'unknown';
  try {
    const parsed = JSON.parse(payloadBytes.toString('utf8')) as { id?: string };
    if (parsed.id) credentialId = parsed.id;
  } catch { /* ignore */ }
  const digest = createHash('sha256').update(payloadBytes).digest('hex');
  return { credentialId, digest };
}

function sanitizeDid(did: string): string {
  return did.replace(/[^a-zA-Z0-9]/g, '_');
}
