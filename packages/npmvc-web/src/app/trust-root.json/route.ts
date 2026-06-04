import { NextResponse } from 'next/server';
import { getStorage } from '@/lib/storage';

/**
 * Public trust-root document. The default `policy.trustedIssuers` in
 * the npmvc CLI ships with this exact URL, so the path is part of the
 * client contract — moving it requires a CLI release.
 *
 * Response shape:
 *   { version, updatedAt, issuers: [did, ...] }
 */
export async function GET() {
  const storage = getStorage();
  const data = await storage.get('trust-root.json');

  if (!data) {
    return NextResponse.json({
      version: 1,
      updatedAt: new Date().toISOString(),
      issuers: [],
      note: 'No trust root configured. Set NPMVC_ROOT_KEY to sign a production trust root.',
    });
  }

  try {
    return NextResponse.json(JSON.parse(data), {
      headers: { 'cache-control': 'public, max-age=3600, stale-while-revalidate=86400' },
    });
  } catch {
    // The primary blob is corrupt. Try a "last known good" copy so
    // one bad write doesn't cascade into a global trust-root outage
    // (which under strict policy would block every consumer install).
    const lkg = await storage.get('trust-root.lkg.json');
    if (lkg) {
      try {
        return NextResponse.json(JSON.parse(lkg), {
          headers: {
            'cache-control': 'public, max-age=3600, stale-while-revalidate=86400',
            'x-npmvc-source': 'last-known-good',
          },
        });
      } catch {
        // both bad — fall through
      }
    }
    return NextResponse.json({ error: 'malformed trust root' }, { status: 500 });
  }
}
