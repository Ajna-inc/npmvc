import { getStorage } from '@/lib/storage';

export async function GET() {
  const storage = getStorage();
  const files = await storage.list('issuers');

  // Extract unique issuer names from blob paths like "issuers/ajna-inc/did.jsonl"
  const issuerNames = new Set<string>();
  for (const f of files) {
    const parts = f.replace(/^issuers\//, '').split('/');
    if (parts[0] && parts[0] !== '.DS_Store') {
      issuerNames.add(parts[0]);
    }
  }

  const issuers: Array<{
    name: string;
    did: string;
    registeredAt: string;
    resourceCount: number;
  }> = [];

  for (const name of issuerNames) {
    let did = '';
    let registeredAt = '';
    const logData = await storage.get(`issuers/${name}/did.jsonl`);
    if (logData) {
      const firstLine = logData.trim().split('\n')[0];
      if (firstLine) {
        try {
          const entry = JSON.parse(firstLine);
          did = entry.state?.id ?? '';
          registeredAt = entry.versionTime ?? '';
        } catch { /* skip */ }
      }
    }

    const resources = await storage.list(`issuers/${name}/resources`);

    issuers.push({ name, did, registeredAt, resourceCount: resources.length });
  }

  return Response.json(issuers, {
    headers: { 'cache-control': 'public, max-age=60' },
  });
}
