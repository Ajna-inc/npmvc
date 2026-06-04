import { NextResponse } from 'next/server';
import { getStorage } from '@/lib/storage';

/**
 * Flat list of revoked credential IDs. Reads the aggregated
 * `revoked.json` blob which is maintained by the revoke writer.
 * Pre-aggregating means GET is one blob-read regardless of how many
 * issuers/resources exist — no fan-out scan per request.
 *
 * Response shape:
 *   { "revoked": ["urn:uuid:...", ...], "updatedAt": "<iso>" }
 */
export async function GET() {
  const storage = getStorage();
  const data = await storage.get('revoked.json');
  if (!data) {
    return NextResponse.json(
      { revoked: [], updatedAt: new Date(0).toISOString() },
      {
        headers: { 'cache-control': 'public, max-age=300, stale-while-revalidate=600' },
      },
    );
  }
  try {
    const parsed = JSON.parse(data) as { revoked?: unknown; updatedAt?: string };
    const revoked = Array.isArray(parsed.revoked)
      ? parsed.revoked.filter((x): x is string => typeof x === 'string')
      : [];
    return NextResponse.json(
      { revoked, updatedAt: parsed.updatedAt ?? new Date().toISOString() },
      {
        headers: { 'cache-control': 'public, max-age=300, stale-while-revalidate=600' },
      },
    );
  } catch {
    return NextResponse.json({ revoked: [], updatedAt: new Date().toISOString() });
  }
}
