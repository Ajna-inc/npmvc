import { NextRequest, NextResponse } from 'next/server';
import { getStorage } from '@/lib/storage';
import { verifyToken, extractBearerToken } from '@/lib/auth';

function isValidName(name: string): boolean {
  return /^[a-z0-9][a-z0-9-]{0,62}$/.test(name) && !name.includes('..');
}

export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ name: string }> },
) {
  const { name } = await params;
  if (!isValidName(name)) {
    return NextResponse.json({ error: 'invalid name' }, { status: 400 });
  }
  const storage = getStorage();
  const data = await storage.get(`issuers/${name}/did.jsonl`);
  if (!data) {
    return NextResponse.json({ error: 'issuer not found' }, { status: 404 });
  }
  return new NextResponse(data, {
    headers: {
      'content-type': 'application/jsonl',
      'cache-control': 'public, max-age=60, stale-while-revalidate=300',
    },
  });
}

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ name: string }> },
) {
  const { name } = await params;
  const token = extractBearerToken(request.headers.get('authorization'));
  if (!token) {
    return NextResponse.json({ error: 'unauthorized' }, { status: 401 });
  }
  const auth = await verifyToken(token);
  if (!auth || auth.issuerName !== name) {
    return NextResponse.json({ error: 'forbidden' }, { status: 403 });
  }

  if (!isValidName(name)) {
    return NextResponse.json({ error: 'invalid name' }, { status: 400 });
  }

  const body = await request.text();
  const trimmed = body.trim();

  // Prevent newline injection — must be a single valid JSON line
  if (trimmed.includes('\n')) {
    return NextResponse.json({ error: 'body must be a single JSON line' }, { status: 400 });
  }
  try {
    JSON.parse(trimmed);
  } catch {
    return NextResponse.json({ error: 'body must be valid JSON' }, { status: 400 });
  }

  const storage = getStorage();
  await storage.append(`issuers/${name}/did.jsonl`, trimmed);

  return NextResponse.json({ ok: true });
}
