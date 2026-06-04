import { getStorage } from '@/lib/storage';

export async function GET() {
  const storage = getStorage();
  const issuers = await storage.list('issuers');
  const vcs = await storage.list('vcs');

  let attestations = 0;
  const pkgNames = new Set<string>();
  for (const v of vcs) {
    const data = await storage.get(v);
    if (data) {
      try {
        const arr = JSON.parse(data);
        attestations += Array.isArray(arr) ? arr.length : 1;
      } catch { attestations++; }
    }
    // Extract package name from path: vcs/pkg:npm/name@version
    const parts = v.split('/');
    const last = parts[parts.length - 1] ?? '';
    const atIdx = last.lastIndexOf('@');
    if (atIdx > 0) pkgNames.add(last.slice(0, atIdx));
    else pkgNames.add(last);
  }

  return Response.json({
    issuers: issuers.filter((i) => !i.endsWith('.DS_Store')).length,
    packages: pkgNames.size,
    attestations,
  }, { headers: { 'cache-control': 'public, max-age=60' } });
}
