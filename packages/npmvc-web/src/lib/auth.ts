/**
 * JWT-based auth for publisher operations.
 *
 * Tokens are issued during issuer registration and scoped to the
 * issuer name. PUT/POST routes verify the token before allowing writes.
 */

import * as jose from 'jose';

const JWT_ISSUER = 'npmvc.com';
const JWT_EXPIRY = '365d';
let _jwtSecret: Uint8Array | null = null;

function getJwtSecret(): Uint8Array {
  if (_jwtSecret) return _jwtSecret;
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    console.warn('⚠ JWT_SECRET not set — using default. Set JWT_SECRET env var for production.');
  }
  _jwtSecret = new TextEncoder().encode(secret ?? 'npmvc-dev-secret-change-in-production');
  return _jwtSecret;
}

export async function createToken(issuerName: string): Promise<string> {
  return new jose.SignJWT({ iss: JWT_ISSUER, sub: issuerName })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime(JWT_EXPIRY)
    .sign(getJwtSecret());
}

export async function verifyToken(
  token: string,
): Promise<{ issuerName: string } | null> {
  try {
    const { payload } = await jose.jwtVerify(token, getJwtSecret(), {
      issuer: JWT_ISSUER,
    });
    if (!payload.sub) return null;
    return { issuerName: payload.sub };
  } catch {
    return null;
  }
}

export function extractBearerToken(authHeader: string | null): string | null {
  if (!authHeader) return null;
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match?.[1] ?? null;
}
