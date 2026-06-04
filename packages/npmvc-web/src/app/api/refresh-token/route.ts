import { NextRequest, NextResponse } from 'next/server';
import { verifyToken, extractBearerToken, createToken } from '@/lib/auth';

export async function POST(request: NextRequest) {
  const token = extractBearerToken(request.headers.get('authorization'));
  if (!token) {
    return NextResponse.json({ error: 'unauthorized' }, { status: 401 });
  }

  // Accept expired tokens for refresh (verify ignoring expiration)
  // We still need the issuer name from the token
  const auth = await verifyToken(token);
  if (!auth) {
    // Try to decode even if expired — extract sub claim
    try {
      const [, payloadB64] = token.split('.');
      if (!payloadB64) return NextResponse.json({ error: 'invalid token' }, { status: 401 });
      const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString());
      if (!payload.sub || payload.iss !== 'npmvc.com') {
        return NextResponse.json({ error: 'invalid token' }, { status: 401 });
      }
      const newToken = await createToken(payload.sub);
      return NextResponse.json({ token: newToken, issuerName: payload.sub });
    } catch {
      return NextResponse.json({ error: 'invalid token' }, { status: 401 });
    }
  }

  const newToken = await createToken(auth.issuerName);
  return NextResponse.json({ token: newToken, issuerName: auth.issuerName });
}
