/**
 * npm registry client — specifically for the `time` field we use as
 * the timestamp authority for the minAge policy.
 *
 * https://registry.npmjs.org/<package> returns a document that includes
 *   { "time": { "created": "…", "1.0.0": "<ISO>", … } }
 *
 * We cache responses in memory keyed by package name. A multi-hour
 * on-disk cache is in registry/cache.ts.
 */

export interface NpmRegistryClient {
  getPublishTime(name: string, version: string): Promise<string | null>;
}

export class NpmRegistryHttp implements NpmRegistryClient {
  private cache = new Map<string, Promise<Record<string, string> | null>>();

  constructor(
    private readonly baseUrl: string = 'https://registry.npmjs.org',
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  async getPublishTime(name: string, version: string): Promise<string | null> {
    const times = await this.loadTimes(name);
    return times?.[version] ?? null;
  }

  private loadTimes(name: string): Promise<Record<string, string> | null> {
    const existing = this.cache.get(name);
    if (existing) return existing;
    const p = this.fetchTimes(name).catch(() => null);
    this.cache.set(name, p);
    return p;
  }

  private async fetchTimes(name: string): Promise<Record<string, string> | null> {
    const url = `${this.baseUrl}/${encodeName(name)}`;
    const res = await this.fetchImpl(url, {
      headers: { accept: 'application/vnd.npm.install-v1+json' },
    });
    if (!res.ok) return null;
    // The install-v1 abbreviated view omits `time`; fall back to the full doc.
    if (res.headers.get('content-type')?.includes('install-v1')) {
      const res2 = await this.fetchImpl(url, { headers: { accept: 'application/json' } });
      if (!res2.ok) return null;
      const full = (await res2.json()) as { time?: Record<string, string> };
      return full.time ?? null;
    }
    const full = (await res.json()) as { time?: Record<string, string> };
    return full.time ?? null;
  }
}

function encodeName(name: string): string {
  // Scoped names need the slash URL-encoded: @foo/bar → @foo%2Fbar
  return name.startsWith('@') ? name.replace('/', '%2F') : name;
}
