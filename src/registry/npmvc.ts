/**
 * HTTP client for the npmvc.com registry.
 *
 * Handles both publisher (authenticated) and consumer (public) operations.
 * Publisher auth uses a bearer token issued during issuer registration.
 */

import { promises as fs } from 'node:fs';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { assertPublicUrl, UnsafeUrlError } from '../util/url.js';

export interface NpmvcRegistryClientOptions {
  /**
   * Skip the SSRF guard for this client's baseUrl-derived calls. Use
   * when `policy.allowPrivateRegistry === true` so users can point at
   * `http://internal-mirror/` or RFC1918 hosts. trustedIssuers URLs
   * (which can come from an untrusted policy file) still go through
   * the guard.
   */
  allowPrivate?: boolean;
}

const DEFAULT_TIMEOUT_MS = 10_000;

/**
 * Hard cap that `fetchJsonCapped` will enforce while streaming. Larger
 * caps for known-bulky endpoints; the smaller default catches anything
 * else trying to OOM us.
 */
const SIZE_CAP_DEFAULT = 256 * 1024;     // 256KB
const SIZE_CAP_TRUST_ROOT = 1024 * 1024; // 1MB
const SIZE_CAP_REVOKED = 5 * 1024 * 1024; // 5MB
const SIZE_CAP_ATTESTATIONS = 2 * 1024 * 1024; // 2MB per package

/**
 * Streamed fetch with a hard byte cap and a timeout. Aborts the body
 * stream as soon as the cap is exceeded, so a hostile registry cannot
 * OOM the verifier by claiming a small content-length and then
 * streaming gigabytes. Returns parsed JSON or throws.
 */
async function fetchJsonCapped<T = unknown>(
  rawUrl: string,
  opts: { maxBytes?: number; timeoutMs?: number; allowPrivate?: boolean } = {},
): Promise<T> {
  let url: URL;
  if (opts.allowPrivate) {
    try {
      url = new URL(rawUrl);
    } catch {
      throw new Error(`malformed URL: ${rawUrl}`);
    }
  } else {
    url = assertPublicUrl(rawUrl);
  }
  const maxBytes = opts.maxBytes ?? SIZE_CAP_DEFAULT;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const declared = res.headers.get('content-length');
    if (declared && parseInt(declared, 10) > maxBytes) {
      ctrl.abort();
      throw new Error(`response too large (Content-Length=${declared})`);
    }
    const reader = res.body?.getReader();
    if (!reader) {
      throw new Error('no response body');
    }
    const chunks: Uint8Array[] = [];
    let received = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        received += value.byteLength;
        if (received > maxBytes) {
          ctrl.abort();
          throw new Error(`response exceeded ${maxBytes} byte cap`);
        }
        chunks.push(value);
      }
    }
    const buf = Buffer.concat(chunks.map((c) => Buffer.from(c)));
    return JSON.parse(buf.toString('utf8')) as T;
  } finally {
    clearTimeout(timer);
  }
}

export class NpmvcRegistryClient {
  private readonly allowPrivate: boolean;
  constructor(
    private baseUrl: string = 'https://npmvc.com',
    opts: NpmvcRegistryClientOptions = {},
  ) {
    this.allowPrivate = opts.allowPrivate ?? false;
  }

  // --- Publisher operations (authenticated) ---

  async registerIssuer(
    name: string,
    publicKeyMultibase: string,
    didLogJsonl: string,
  ): Promise<{ did: string; token: string }> {
    const res = await fetch(`${this.baseUrl}/api/register-issuer`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name, publicKey: publicKeyMultibase, didLog: didLogJsonl }),
    });
    if (!res.ok) throw new Error(`register failed: ${res.status} ${await res.text()}`);
    return res.json() as Promise<{ did: string; token: string }>;
  }

  async uploadResource(
    issuerName: string,
    resource: unknown,
    token: string,
  ): Promise<void> {
    const r = resource as { metadata?: { resource_id?: string; resourceId?: string } };
    const id = r.metadata?.resource_id ?? r.metadata?.resourceId ?? 'unknown';
    const res = await fetch(
      `${this.baseUrl}/api/issuers/${issuerName}/resources/${id}`,
      {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(resource),
      },
    );
    if (!res.ok) throw new Error(`upload resource failed: ${res.status} ${await res.text()}`);
  }

  async uploadAttestation(
    purl: string,
    envelope: unknown,
    token: string,
  ): Promise<void> {
    const encoded = encodeURIComponent(purl);
    const res = await fetch(`${this.baseUrl}/api/vcs/${encoded}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(envelope),
    });
    if (!res.ok) throw new Error(`upload attestation failed: ${res.status} ${await res.text()}`);
  }

  // --- Consumer operations (no auth) ---

  async resolveIssuerDid(issuerName: string): Promise<unknown> {
    const res = await fetch(`${this.baseUrl}/issuers/${issuerName}/did.jsonl`);
    if (!res.ok) return null;
    const text = await res.text();
    const lines = text.trim().split('\n').filter(Boolean);
    if (lines.length === 0) return null;
    return JSON.parse(lines[lines.length - 1]!);
  }

  async getResource(issuerName: string, resourceId: string): Promise<unknown> {
    const res = await fetch(
      `${this.baseUrl}/issuers/${issuerName}/resources/${resourceId}`,
    );
    if (!res.ok) throw new Error(`resource not found: ${res.status}`);
    return res.json();
  }

  async getAttestations(purl: string): Promise<unknown[]> {
    const encoded = encodeURIComponent(purl);
    try {
      const body = await fetchJsonCapped<unknown>(`${this.baseUrl}/api/vcs/${encoded}`, {
        maxBytes: SIZE_CAP_ATTESTATIONS,
        allowPrivate: this.allowPrivate,
      });
      return Array.isArray(body) ? body : [];
    } catch {
      return [];
    }
  }

  /**
   * Fetch the registry's flat list of revoked credential IDs. Used at
   * verify time when `policy.revocation.required` is true.
   *
   * The `ok` flag distinguishes "registry reachable, list is genuinely
   * empty" (ok: true, ids: ∅) from "registry unreachable" (ok: false).
   * Without it, every clean registry under `enforcement: 'block'` would
   * self-DoS — every package marked "revocation list could not be
   * fetched" → every install denied.
   */
  async fetchRevokedCredentialIds(): Promise<{ ok: boolean; ids: Set<string> }> {
    try {
      const body = await fetchJsonCapped<{ revoked?: unknown[] } | unknown[]>(
        `${this.baseUrl}/api/revoked-credentials`,
        { maxBytes: SIZE_CAP_REVOKED, allowPrivate: this.allowPrivate },
      );
      const list = Array.isArray(body)
        ? body
        : body && typeof body === 'object' && Array.isArray((body as { revoked?: unknown[] }).revoked)
        ? (body as { revoked: unknown[] }).revoked
        : [];
      const ids = new Set<string>(list.filter((x): x is string => typeof x === 'string'));
      return { ok: true, ids };
    } catch {
      return { ok: false, ids: new Set() };
    }
  }

  /**
   * Expand a trust-root URL to a list of DIDs. Two on-the-wire shapes
   * are accepted:
   *
   *   { "issuers": ["did:key:z6Mk...", ...] }                      // flat
   *   { "issuers": [{ "did": "did:key:z6Mk...", ... }, ...] }      // rich
   *
   * For the rich shape, additional per-issuer metadata is ignored at
   * this layer (the policy engine only needs the DID set).
   *
   * Result: { dids, validUntil, signed } where `signed` is the raw
   * fetched document so the caller can verify its signature before
   * trusting the DIDs. `signed === null` when the fetch failed.
   */
  async fetchTrustedIssuers(trustRootUrl: string): Promise<{
    dids: string[];
    validUntil: string | null;
    signed: unknown | null;
  }> {
    try {
      const body = await fetchJsonCapped<{
        issuers?: Array<string | { did?: string }>;
        validUntil?: string;
      }>(trustRootUrl, { maxBytes: SIZE_CAP_TRUST_ROOT });
      const dids = Array.isArray(body.issuers)
        ? body.issuers
            .map((entry) =>
              typeof entry === 'string'
                ? entry
                : entry && typeof entry === 'object' && typeof entry.did === 'string'
                ? entry.did
                : null,
            )
            .filter((d): d is string => d !== null)
        : [];
      const validUntil = typeof body.validUntil === 'string' ? body.validUntil : null;
      return { dids, validUntil, signed: body };
    } catch (e) {
      if (e instanceof UnsafeUrlError) {
        // Don't swallow — operator misconfigured policy. Surface clearly.
        throw e;
      }
      return { dids: [], validUntil: null, signed: null };
    }
  }

  async isRevoked(
    issuerName: string,
    revRegDefId: string,
    credentialIndex: number,
  ): Promise<boolean> {
    try {
      const revRegDef = (await this.getResource(issuerName, revRegDefId)) as {
        links?: Array<{ resourceId?: string; resource_id?: string }>;
      };
      const links = revRegDef.links ?? [];
      if (links.length === 0) return false;
      const latestLink = links[links.length - 1]!;
      const slId = latestLink.resourceId ?? latestLink.resource_id;
      if (!slId) return false;
      const statusList = (await this.getResource(issuerName, slId)) as {
        content?: { bits?: string; size?: number };
      };
      if (!statusList.content?.bits) return false;
      const bits = Buffer.from(statusList.content.bits, 'hex');
      const byteIdx = Math.floor(credentialIndex / 8);
      const bitIdx = credentialIndex % 8;
      if (byteIdx >= bits.length) return false;
      return ((bits[byteIdx]! >> bitIdx) & 1) === 1;
    } catch {
      // Fail closed: if revocation check fails, treat as revoked
      return true;
    }
  }

  async getTrustRoot(): Promise<unknown> {
    try {
      return await fetchJsonCapped<unknown>(`${this.baseUrl}/trust-root.json`, {
        maxBytes: SIZE_CAP_TRUST_ROOT,
        allowPrivate: this.allowPrivate,
      });
    } catch {
      return null;
    }
  }
}

// --- Token persistence ---

const TOKEN_DIR = join(homedir(), '.npmvc', 'registry-tokens');
let loggedUpgradeFailure = false;

import {
  encryptWithMachineKey,
  decryptWithMachineKey,
  isEncryptedBlob,
  type EncryptedBlob,
} from '../util/aes.js';

interface StoredTokenV2 {
  v: 2;
  url: string;
  /** AES-256-GCM blob, machine-key derived. Replaces plaintext `token` field. */
  enc: EncryptedBlob;
}

export async function saveRegistryToken(registryUrl: string, token: string): Promise<void> {
  await fs.mkdir(TOKEN_DIR, { recursive: true, mode: 0o700 });
  // Use hash-based filename to avoid collision between similar URLs
  const { createHash } = await import('node:crypto');
  const hash = createHash('sha256').update(registryUrl).digest('hex').slice(0, 16);
  const filename = `token_${hash}.json`;
  const enc = await encryptWithMachineKey(token);
  const payload: StoredTokenV2 = { v: 2, url: registryUrl, enc };
  await fs.writeFile(join(TOKEN_DIR, filename), JSON.stringify(payload), { mode: 0o600 });
}

export async function refreshRegistryToken(registryUrl: string): Promise<string | null> {
  const oldToken = await loadRegistryToken(registryUrl);
  if (!oldToken) return null;
  try {
    const res = await fetch(`${registryUrl}/api/refresh-token`, {
      method: 'POST',
      headers: { authorization: `Bearer ${oldToken}` },
    });
    if (!res.ok) return null;
    const { token } = (await res.json()) as { token: string };
    await saveRegistryToken(registryUrl, token);
    return token;
  } catch {
    return null;
  }
}

export async function loadRegistryToken(registryUrl: string): Promise<string | null> {
  const { createHash } = await import('node:crypto');
  const hash = createHash('sha256').update(registryUrl).digest('hex').slice(0, 16);
  const filename = `token_${hash}.json`;
  const path = join(TOKEN_DIR, filename);
  let raw: string | null = null;
  if (existsSync(path)) {
    raw = await fs.readFile(path, 'utf8');
  } else {
    // Backward compat: old filename format (slugified URL).
    const oldFilename = registryUrl.replace(/[^a-zA-Z0-9]/g, '_') + '.json';
    const oldPath = join(TOKEN_DIR, oldFilename);
    if (existsSync(oldPath)) raw = await fs.readFile(oldPath, 'utf8');
  }
  if (!raw) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (parsed && typeof parsed === 'object') {
    const p = parsed as Record<string, unknown>;
    if (p.v === 2 && isEncryptedBlob(p.enc)) {
      try {
        const tok = await decryptWithMachineKey(p.enc);
        return tok;
      } catch {
        return null;
      }
    }
    // Legacy plaintext token. Re-save as encrypted opportunistically.
    if (typeof p.token === 'string') {
      const tok = p.token;
      try {
        await saveRegistryToken(registryUrl, tok);
      } catch (err) {
        // Best-effort upgrade. Log once per process so the user knows
        // their token is still plaintext on disk and can take action.
        if (!loggedUpgradeFailure) {
          loggedUpgradeFailure = true;
          // eslint-disable-next-line no-console
          console.warn(
            `[npmvc] registry token is still plaintext on disk (upgrade-encrypt failed: ${
              (err as Error).message
            }). Run \`npmvc register --registry ${registryUrl}\` to re-encrypt.`,
          );
        }
      }
      return tok;
    }
  }
  return null;
}

