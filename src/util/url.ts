/**
 * Outbound-URL safety guards shared across the registry client and the
 * DID resolver. Prevents SSRF to cloud-metadata endpoints, link-local,
 * RFC1918, loopback, and other host-internal targets that a malicious
 * `npmvc-policy.json` could otherwise turn into a credential exfil
 * primitive on CI runners.
 */

const PRIVATE_HOST = new RegExp(
  [
    '^localhost$',
    '^127\\.',
    '^10\\.',
    '^172\\.(1[6-9]|2\\d|3[01])\\.',
    '^192\\.168\\.',
    '^169\\.254\\.', // link-local — includes 169.254.169.254 (AWS/GCP metadata)
    '^0\\.',
    '^::1$',
    '^\\[::1\\]$',
    '^fc00:', '^fd[0-9a-f]{2}:',
    '^fe80:',
    'metadata\\.google',
    'metadata\\.internal',
    '169\\.254\\.169\\.254',
  ].join('|'),
  'i',
);

export class UnsafeUrlError extends Error {
  constructor(url: string, reason: string) {
    super(`refusing to fetch ${url}: ${reason}`);
    this.name = 'UnsafeUrlError';
  }
}

/**
 * Refuse to fetch URLs that aren't plausibly public:
 *   - http:// is rejected (require TLS)
 *   - private RFC1918 / loopback / link-local IPs
 *   - cloud metadata endpoints (169.254.169.254, metadata.google, etc.)
 *   - non-numeric hosts that look like internal aliases
 */
export function assertPublicUrl(rawUrl: string): URL {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new UnsafeUrlError(rawUrl, 'malformed URL');
  }
  if (url.protocol !== 'https:') {
    throw new UnsafeUrlError(rawUrl, `disallowed protocol ${url.protocol} (only https: allowed)`);
  }
  if (PRIVATE_HOST.test(url.hostname)) {
    throw new UnsafeUrlError(rawUrl, `private/internal host: ${url.hostname}`);
  }
  return url;
}

/**
 * Soft variant: returns null instead of throwing. Useful inside loops
 * over user-supplied URL lists where a single bad entry shouldn't
 * abort the whole operation.
 */
export function tryPublicUrl(rawUrl: string): URL | null {
  try {
    return assertPublicUrl(rawUrl);
  } catch {
    return null;
  }
}
