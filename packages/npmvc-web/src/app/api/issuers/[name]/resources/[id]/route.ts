import { NextRequest, NextResponse } from 'next/server';
import { getStorage, readBodyLimited } from '@/lib/storage';
import { verifyToken, extractBearerToken } from '@/lib/auth';

function isSafe(s: string): boolean {
  return !s.includes('..') && !s.includes('/') && !s.includes('\\');
}

export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ name: string; id: string }> },
) {
  const { name, id } = await params;
  if (!isSafe(name) || !isSafe(id)) {
    return NextResponse.json({ error: 'invalid parameters' }, { status: 400 });
  }
  const storage = getStorage();
  const data = await storage.get(`issuers/${name}/resources/${id}`);
  if (!data) {
    return NextResponse.json({ error: 'resource not found' }, { status: 404 });
  }
  return new NextResponse(data, {
    headers: {
      'content-type': 'application/json',
      'cache-control': 'public, max-age=3600, immutable',
    },
  });
}

export async function PUT(
  request: NextRequest,
  { params }: { params: Promise<{ name: string; id: string }> },
) {
  const { name, id } = await params;
  if (!isSafe(name) || !isSafe(id)) {
    return NextResponse.json({ error: 'invalid parameters' }, { status: 400 });
  }
  const token = extractBearerToken(request.headers.get('authorization'));
  if (!token) {
    return NextResponse.json({ error: 'unauthorized' }, { status: 401 });
  }
  const auth = await verifyToken(token);
  if (!auth || auth.issuerName !== name) {
    return NextResponse.json({ error: 'forbidden' }, { status: 403 });
  }

  let body: string;
  try {
    body = await readBodyLimited(request);
  } catch {
    return NextResponse.json({ error: 'request body too large' }, { status: 413 });
  }

  // Validate JSON
  try {
    JSON.parse(body);
  } catch {
    return NextResponse.json({ error: 'invalid JSON body' }, { status: 400 });
  }

  const storage = getStorage();
  await storage.put(`issuers/${name}/resources/${id}`, body);

  // If this resource is a revocation record, update the aggregated
  // `revoked.json` blob so the public revocation endpoint stays O(1).
  if (id.startsWith('revocation-')) {
    try {
      const parsed = JSON.parse(body) as { content?: { credentialId?: string } };
      const credId = parsed.content?.credentialId;
      if (typeof credId === 'string' && credId.length > 0) {
        const existing = await storage.get('revoked.json');
        const current = existing
          ? (JSON.parse(existing) as { revoked?: string[] }).revoked ?? []
          : [];
        if (!current.includes(credId)) {
          current.push(credId);
        }
        await storage.put(
          'revoked.json',
          JSON.stringify({ revoked: current, updatedAt: new Date().toISOString() }, null, 2),
        );
      }
    } catch {
      // Aggregation is best-effort; the per-issuer record is still
      // authoritative if this fails.
    }
  }

  return NextResponse.json({ ok: true, id }, { status: 201 });
}
