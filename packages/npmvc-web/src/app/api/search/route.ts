import { NextRequest } from 'next/server';
import { getStorage } from '@/lib/storage';

export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams.get('q')?.toLowerCase() ?? '';
  if (!q) return Response.json([]);

  const storage = getStorage();
  const entries = await storage.list('vcs');

  const matches = new Map<string, { versions: string[]; attestationCount: number }>();

  for (const entry of entries) {
    const key = entry.replace(/^vcs\//, '');
    const atIdx = key.lastIndexOf('@');
    if (atIdx <= 0) continue;
    const name = key.slice(0, atIdx);
    const version = key.slice(atIdx + 1);

    if (!name.toLowerCase().includes(q)) continue;

    const data = await storage.get(entry);
    let count = 0;
    if (data) {
      try {
        const arr = JSON.parse(data);
        count = Array.isArray(arr) ? arr.length : 1;
      } catch { count = 1; }
    }

    const existing = matches.get(name);
    if (existing) {
      existing.versions.push(version);
      existing.attestationCount += count;
    } else {
      matches.set(name, { versions: [version], attestationCount: count });
    }
  }

  const results = Array.from(matches.entries())
    .map(([name, info]) => ({ name, ...info }))
    .slice(0, 50);

  return Response.json(results);
}
