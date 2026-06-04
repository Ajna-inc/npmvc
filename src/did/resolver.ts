import { base58btc } from 'multiformats/bases/base58';

/**
 * Minimal DID resolver for did:key + did:web (ed25519 only).
 *
 * did:key is self-describing — the public key is encoded in the DID.
 * did:web requires an HTTP GET to a well-known location. We resolve
 * only what the supply chain needs: the primary verification method.
 */

const BLOCKED_DOMAIN = /^(localhost|127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|0\.|::1|\[::1\]|metadata\.google|metadata\.internal)/i;

function validateDomain(domain: string): void {
  if (BLOCKED_DOMAIN.test(domain)) {
    throw new Error(`DID resolution blocked: private/internal domain ${domain}`);
  }
}

export interface ResolvedKey {
  did: string;
  publicKey: Uint8Array;
  algorithm: 'Ed25519';
}

export async function resolveDidKey(did: string): Promise<ResolvedKey | null> {
  if (did.startsWith('did:key:')) return resolveKeyMethod(did);
  if (did.startsWith('did:web:')) return resolveWebMethod(did);
  if (did.startsWith('did:webvh:')) return resolveWebVHMethod(did);
  return null;
}

function resolveKeyMethod(did: string): ResolvedKey | null {
  const tail = did.slice('did:key:'.length);
  let decoded: Uint8Array;
  try {
    decoded = base58btc.decode(tail);
  } catch {
    return null;
  }
  // Expect multicodec prefix 0xed 0x01 for ed25519-pub, then 32 bytes.
  if (decoded.length !== 34 || decoded[0] !== 0xed || decoded[1] !== 0x01) return null;
  return { did, publicKey: decoded.slice(2), algorithm: 'Ed25519' };
}

/**
 * Resolve did:webvh:{SCID}:domain[:path] by fetching did.jsonl,
 * parsing the last entry, and extracting the primary ed25519 public key.
 */
async function resolveWebVHMethod(did: string): Promise<ResolvedKey | null> {
  const tail = did.slice('did:webvh:'.length);
  const parts = tail.split(':');
  if (parts.length < 2) return null;
  // parts[0] = SCID, parts[1] = domain, parts[2..] = path
  const domain = parts[1];
  if (!domain) return null;
  validateDomain(domain);
  const pathParts = parts.slice(2);
  if (pathParts.some(p => p === '..' || p.includes('/'))) return null;
  const url =
    pathParts.length === 0
      ? `https://${domain}/.well-known/did.jsonl`
      : `https://${domain}/${pathParts.join('/')}/did.jsonl`;

  // Try remote first, fall back to local only for own DID
  try {
    const res = await fetch(url);
    if (!res.ok) return null;
    const text = await res.text();
    const lines = text.trim().split('\n').filter(Boolean);
    if (lines.length === 0) return null;
    const lastEntry = JSON.parse(lines[lines.length - 1]!) as {
      state?: {
        verificationMethod?: Array<{
          publicKeyMultibase?: string;
          publicKeyBase58?: string;
        }>;
      };
      parameters?: { deactivated?: boolean };
    };
    if (lastEntry.parameters?.deactivated) return null;
    const vm = lastEntry.state?.verificationMethod?.[0];
    if (!vm) return null;
    // Try publicKeyMultibase first (did:webvh standard)
    if (vm.publicKeyMultibase) {
      const mb = vm.publicKeyMultibase;
      if (mb.startsWith('z')) {
        const decoded = base58btc.decode(mb);
        if (decoded.length === 34 && decoded[0] === 0xed && decoded[1] === 0x01) {
          return { did, publicKey: decoded.slice(2), algorithm: 'Ed25519' };
        }
      }
    }
    // Fall back to publicKeyBase58 (legacy)
    if (vm.publicKeyBase58) {
      try {
        const decoded = base58btc.decode('z' + vm.publicKeyBase58);
        if (decoded.length === 32) {
          return { did, publicKey: decoded, algorithm: 'Ed25519' };
        }
      } catch {
        // ignore decode error
      }
    }
    return null;
  } catch {
    // Remote fetch failed — fall back to local for own DID
    const localResult = await tryLocalWebVHLog(did);
    if (localResult) return localResult;
    return null;
  }
}

/**
 * Try resolving a did:webvh from the local ~/.npmvc/wallet/did.jsonl.
 * SECURITY: Only resolves the user's OWN DID (cross-checked against key.json).
 * This prevents an attacker from writing a fake did.jsonl to hijack
 * resolution of someone else's DID.
 */
async function tryLocalWebVHLog(did: string): Promise<ResolvedKey | null> {
  try {
    const { existsSync, readFileSync } = await import('node:fs');
    const { join } = await import('node:path');
    const { homedir } = await import('node:os');

    const walletDir = join(homedir(), '.npmvc', 'wallet');
    const didLogPath = join(walletDir, 'did.jsonl');
    const keyPath = join(walletDir, 'key.json');

    if (!existsSync(didLogPath) || !existsSync(keyPath)) return null;

    // Only resolve DIDs that belong to the current user
    const keyData = JSON.parse(readFileSync(keyPath, 'utf8')) as { did?: string };
    if (!keyData.did || keyData.did !== did) return null;

    const text = readFileSync(didLogPath, 'utf8');
    const lines = text.trim().split('\n').filter(Boolean);
    if (lines.length === 0) return null;

    const lastEntry = JSON.parse(lines[lines.length - 1]!) as {
      state?: {
        id?: string;
        verificationMethod?: Array<{ publicKeyMultibase?: string }>;
      };
      parameters?: { deactivated?: boolean };
    };

    if (lastEntry.state?.id !== did) return null;
    if (lastEntry.parameters?.deactivated) return null;

    const vm = lastEntry.state?.verificationMethod?.[0];
    if (!vm?.publicKeyMultibase) return null;

    const mb = vm.publicKeyMultibase;
    if (mb.startsWith('z')) {
      const decoded = base58btc.decode(mb);
      if (decoded.length === 34 && decoded[0] === 0xed && decoded[1] === 0x01) {
        return { did, publicKey: decoded.slice(2), algorithm: 'Ed25519' };
      }
    }
    return null;
  } catch {
    return null;
  }
}

async function resolveWebMethod(did: string): Promise<ResolvedKey | null> {
  // did:web:example.com:path → https://example.com/path/did.json
  const body = did.slice('did:web:'.length);
  const parts = body.split(':').map(decodeURIComponent);
  const [host, ...path] = parts;
  if (!host) return null;
  validateDomain(host);
  const url = path.length === 0
    ? `https://${host}/.well-known/did.json`
    : `https://${host}/${path.join('/')}/did.json`;
  try {
    const res = await fetch(url);
    if (!res.ok) return null;
    const doc = (await res.json()) as {
      verificationMethod?: Array<{ type: string; publicKeyMultibase?: string; publicKeyJwk?: { x?: string } }>;
    };
    const vm = doc.verificationMethod?.[0];
    if (!vm) return null;
    if (vm.publicKeyMultibase) {
      const decoded = base58btc.decode(vm.publicKeyMultibase);
      if (decoded.length === 34 && decoded[0] === 0xed && decoded[1] === 0x01) {
        return { did, publicKey: decoded.slice(2), algorithm: 'Ed25519' };
      }
    }
    return null;
  } catch {
    return null;
  }
}
