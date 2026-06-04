import type { CredentialTransport } from './types.js';

/**
 * HTTP transport — fetches credentials from a sidecar mirror.
 * Default mirror endpoint.
 * alongside npmvc.com
 *
 *   GET https://<mirror>/vcs/pkg:npm/<name>@<version>
 *     → [ DsseEnvelope, ... ]
 */
export class HttpTransport implements CredentialTransport {
  readonly name = 'http' as const;

  constructor(private readonly mirrorBaseUrl: string = 'https://npmvc.com/vcs') {}

  async fetchCredentials(target: string): Promise<unknown[]> {
    const url = `${this.mirrorBaseUrl}/${encodeURIComponent(target)}`;
    try {
      const res = await fetch(url);
      if (!res.ok) return [];
      const body = await res.json();
      return Array.isArray(body) ? body : [];
    } catch {
      return [];
    }
  }
}
