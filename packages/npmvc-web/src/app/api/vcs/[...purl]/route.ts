import { NextRequest, NextResponse } from 'next/server';
import { getStorage, readBodyLimited } from '@/lib/storage';
import { verifyToken, extractBearerToken } from '@/lib/auth';

function validatePurl(purlStr: string): boolean {
  return purlStr.startsWith('pkg:') && !purlStr.includes('..');
}

export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ purl: string[] }> },
) {
  const { purl } = await params;
  const purlStr = decodeURIComponent(purl.join('/'));
  if (!validatePurl(purlStr)) {
    return NextResponse.json({ error: 'invalid purl' }, { status: 400 });
  }
  const storage = getStorage();
  const data = await storage.get(`vcs/${purlStr}`);
  if (!data) {
    return NextResponse.json([], {
      headers: { 'cache-control': 'public, max-age=300' },
    });
  }

  try {
    const parsed = JSON.parse(data);
    const arr = Array.isArray(parsed) ? parsed : [parsed];
    return NextResponse.json(arr, {
      headers: { 'cache-control': 'public, max-age=300, stale-while-revalidate=600' },
    });
  } catch {
    return NextResponse.json([]);
  }
}

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ purl: string[] }> },
) {
  const token = extractBearerToken(request.headers.get('authorization'));
  if (!token) {
    return NextResponse.json({ error: 'unauthorized' }, { status: 401 });
  }
  const auth = await verifyToken(token);
  if (!auth) {
    return NextResponse.json({ error: 'forbidden' }, { status: 403 });
  }

  const { purl } = await params;
  const purlStr = decodeURIComponent(purl.join('/'));
  if (!validatePurl(purlStr)) {
    return NextResponse.json({ error: 'invalid purl' }, { status: 400 });
  }

  let body: string;
  try {
    body = await readBodyLimited(request);
  } catch {
    return NextResponse.json({ error: 'request body too large' }, { status: 413 });
  }

  const storage = getStorage();

  const existing = await storage.get(`vcs/${purlStr}`);
  let arr: unknown[] = [];
  if (existing) {
    try {
      const parsed = JSON.parse(existing);
      arr = Array.isArray(parsed) ? parsed : [parsed];
    } catch {
      arr = [];
    }
  }

  if (arr.length >= 100) {
    return NextResponse.json({ error: 'max attestations per version reached' }, { status: 409 });
  }

  try {
    arr.push(JSON.parse(body));
  } catch {
    return NextResponse.json({ error: 'invalid JSON' }, { status: 400 });
  }

  try {
    await storage.put(`vcs/${purlStr}`, JSON.stringify(arr, null, 2));
  } catch (err) {
    console.error('vcs put error:', err);
    return NextResponse.json({ error: 'storage error' }, { status: 500 });
  }

  return NextResponse.json({ ok: true, count: arr.length }, { status: 201 });
}
