export const dynamic = 'force-dynamic';

import { ExploreClient } from './client';

async function getData() {
  const { getStorage } = await import('@/lib/storage');
  const storage = getStorage();

  // Get unique issuer names
  const issuerFiles = await storage.list('issuers');
  const issuerNames = new Set<string>();
  for (const f of issuerFiles) {
    const parts = f.replace(/^issuers\//, '').split('/');
    if (parts[0] && parts[0] !== '.DS_Store') issuerNames.add(parts[0]);
  }

  // Build issuers
  const issuers: Array<{
    name: string; did: string; method: string;
    resourceCount: number; packageCount: number; registeredAt: string;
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
    const method = did.startsWith('did:webvh') ? 'webvh' : did.startsWith('did:key') ? 'key' : 'web';
    issuers.push({ name, did, method, resourceCount: resources.length, packageCount: 0, registeredAt });
  }

  // Build packages
  const vcEntries = await storage.list('vcs');
  const pkgMap = new Map<string, { versions: string[]; purl: string }>();
  for (const entry of vcEntries) {
    const key = entry.replace(/^vcs\//, '');
    const atIdx = key.lastIndexOf('@');
    if (atIdx <= 0) continue;
    const name = key.slice(0, atIdx);
    const version = key.slice(atIdx + 1);
    const existing = pkgMap.get(name);
    if (existing) existing.versions.push(version);
    else pkgMap.set(name, { versions: [version], purl: `pkg:npm/${name}` });
  }

  const packages = Array.from(pkgMap.entries()).map(([name, info]) => {
    const cleanName = name.replace(/^pkg:npm\//, '').replace(/^%40/, '@');
    // Try to find issuer for this package
    const issuerName = issuers.length > 0 ? issuers[0].name : 'unknown';
    return {
      name: cleanName,
      purl: info.purl,
      versions: info.versions,
      latestVersion: info.versions[info.versions.length - 1] || '',
      issuer: issuerName,
      credentials: ['Provenance', 'Lifecycle'],
      status: 'pass' as const,
    };
  });

  // Update issuer package counts
  for (const iss of issuers) {
    iss.packageCount = packages.filter(p => p.issuer === iss.name).length;
  }

  // Credentials count
  const credentialCount = packages.length * 2; // Provenance + Lifecycle per package

  // Build activity from recent attestations
  const activity = packages.slice(0, 10).map(p => ({
    time: 'recent',
    actor: p.issuer,
    action: 'attested',
    target: `${p.name}@${p.latestVersion}`,
    kind: 'pass' as const,
  }));

  return {
    packages,
    issuers,
    activity,
    stats: { issuers: issuers.length, packages: packages.length, credentials: credentialCount },
  };
}

export default async function ExplorePage() {
  const data = await getData();
  return <ExploreClient {...data} />;
}
