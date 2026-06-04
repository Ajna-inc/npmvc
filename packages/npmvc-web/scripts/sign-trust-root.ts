#!/usr/bin/env npx tsx
/**
 * Sign the community trust root and upload it to Vercel Blob storage
 * so the CLI's `npmvc verify` (>= 0.4.1) can fetch and verify it.
 *
 * Usage:
 *   # Pull the production blob token into .env.production.local first:
 *   vercel env pull .env.production.local
 *
 *   # Sign with default wallet key, upload (the script reads
 *   # ~/.npmvc/wallet/key.json):
 *   npx tsx scripts/sign-trust-root.ts
 *
 *   # Or specify the root key inline:
 *   NPMVC_ROOT_KEY="$(cat ~/.npmvc/wallet/key.json)" \
 *     npx tsx scripts/sign-trust-root.ts \
 *     --issuers did:key:z6MkOther1,did:key:z6MkOther2
 *
 * The signing DID MUST equal the TRUSTED_ROOT_DID baked into the CLI
 * (`src/policy/trust-root.ts`). Otherwise consumers refuse the document.
 */

import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { put } from '@vercel/blob';
import * as ed from '@noble/ed25519';

/**
 * RFC 8785–style JSON canonicalization (the subset we need). Sorts
 * object keys lexicographically, no whitespace. Sufficient for the
 * data shapes we sign here. Pulled inline so the script has no
 * external dep that would have to live in package.json.
 */
function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalize).join(',') + ']';
  }
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return (
    '{' +
    keys
      .map(
        (k) =>
          JSON.stringify(k) +
          ':' +
          canonicalize((value as Record<string, unknown>)[k]),
      )
      .join(',') +
    '}'
  );
}

// Configure @noble/ed25519 v2 sha512 once. Uses Node's built-in
// crypto to avoid bringing in @noble/hashes as a separate dep here.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
(ed as any).etc.sha512Sync = (...m: Uint8Array[]) => {
  const h = createHash('sha512');
  for (const c of m) h.update(c);
  return new Uint8Array(h.digest());
};

interface RootKey {
  did: string;
  publicKeyHex: string;
  privateKeyHex: string;
}

function loadRootKey(): RootKey {
  const inline = process.env.NPMVC_ROOT_KEY;
  if (inline) {
    return JSON.parse(inline) as RootKey;
  }
  const path = join(homedir(), '.npmvc', 'wallet', 'key.json');
  return JSON.parse(readFileSync(path, 'utf8')) as RootKey;
}

function parseArgs(): { issuers: string[]; validForDays: number } {
  const issuersIdx = process.argv.indexOf('--issuers');
  const issuers =
    issuersIdx >= 0
      ? (process.argv[issuersIdx + 1] ?? '').split(',').map((s) => s.trim()).filter(Boolean)
      : [];
  const daysIdx = process.argv.indexOf('--valid-for-days');
  const validForDays = daysIdx >= 0 ? parseInt(process.argv[daysIdx + 1] ?? '180', 10) : 180;
  return { issuers, validForDays };
}

async function main(): Promise<void> {
  const rootKey = loadRootKey();
  const { issuers, validForDays } = parseArgs();

  // Always include the signing DID as an issuer — a trust root that
  // doesn't trust its own signer would be meaningless.
  const issuerDocs = [
    { did: rootKey.did, name: 'npmvc-community', roles: ['community', 'root'] },
    ...issuers.map((did) => ({ did, name: did.slice(0, 24), roles: ['contributor'] as string[] })),
  ];

  const now = new Date();
  const validUntil = new Date(now.getTime() + validForDays * 86_400_000);

  const unsigned = {
    version: 1,
    updatedAt: now.toISOString(),
    rootDid: rootKey.did,
    issuers: issuerDocs,
    validUntil: validUntil.toISOString(),
  };

  const canonical = canonicalize(unsigned);
  const payload = new TextEncoder().encode(canonical);
  const sig = await ed.signAsync(payload, hex(rootKey.privateKeyHex));

  const signed = {
    ...unsigned,
    signature: {
      alg: 'Ed25519' as const,
      keyid: `${rootKey.did}#${rootKey.did.split(':').pop()}`,
      sig: Buffer.from(sig).toString('base64'),
    },
  };

  const body = JSON.stringify(signed, null, 2);

  // Vercel Blob upload — uses BLOB_READ_WRITE_TOKEN from env.
  await put('npmvc/trust-root.json', body, {
    access: 'public',
    addRandomSuffix: false,
    allowOverwrite: true,
    contentType: 'application/json',
  });
  // Stash a last-known-good copy so a future bad write doesn't break
  // the consumer endpoint (see trust-root.json/route.ts).
  await put('npmvc/trust-root.lkg.json', body, {
    access: 'public',
    addRandomSuffix: false,
    allowOverwrite: true,
    contentType: 'application/json',
  });

  console.log('✓ trust root signed and uploaded');
  console.log(`  rootDid:    ${rootKey.did}`);
  console.log(`  issuers:    ${issuerDocs.length}`);
  console.log(`  validUntil: ${validUntil.toISOString()}`);
  console.log(`  url:        https://npmvc.com/trust-root.json`);
}

function hex(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, 'hex'));
}

void main().catch((err) => {
  console.error((err as Error).message);
  process.exit(1);
});
