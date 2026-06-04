import { NextResponse } from 'next/server';
import { getStorage } from '@/lib/storage';

export async function GET() {
  const storage = getStorage();
  const data = await storage.get('trust-root.json');

  if (!data) {
    // Return a default trust root in development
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
    return NextResponse.json({ error: 'malformed trust root' }, { status: 500 });
  }
}
