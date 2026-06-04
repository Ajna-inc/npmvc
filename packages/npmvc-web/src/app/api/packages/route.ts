import { getStorage } from '@/lib/storage';

export async function GET() {
  const storage = getStorage();
  const entries = await storage.list('vcs');

  const pkgMap = new Map<string, { versions: string[]; attestationCount: number; latestAttestedAt: string }>();

  for (const entry of entries) {
    const key = entry.replace(/^vcs\//, '');
    // key format: pkg:npm/name@version or pkg:npm/@scope/name@version
    const atIdx = key.lastIndexOf('@');
    if (atIdx <= 0) continue;
    const name = key.slice(0, atIdx);
    const version = key.slice(atIdx + 1);

    const data = await storage.get(entry);
    let count = 0;
    if (data) {
      try {
        const arr = JSON.parse(data);
        count = Array.isArray(arr) ? arr.length : 1;
      } catch { count = 1; }
    }

    const existing = pkgMap.get(name);
    if (existing) {
      existing.versions.push(version);
      existing.attestationCount += count;
    } else {
      pkgMap.set(name, { versions: [version], attestationCount: count, latestAttestedAt: '' });
    }
  }

  const packages = Array.from(pkgMap.entries()).map(([name, info]) => ({
    name,
    versions: info.versions,
    attestationCount: info.attestationCount,
  }));

  return Response.json(packages, {
    headers: { 'cache-control': 'public, max-age=60' },
  });
}
