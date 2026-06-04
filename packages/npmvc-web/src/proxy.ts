import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

/**
 * Next.js 16 proxy — runs at the edge before every API request.
 * Handles: CORS, rate limiting, abuse protection.
 *
 * Rate limits use in-memory counters per IP. On Vercel Edge,
 * each region has its own counter — approximate but sufficient
 * to block obvious abuse.
 */

// --- Rate limit store (per-region, in-memory) ---
interface RateEntry {
  count: number;
  resetAt: number;
}
const store = new Map<string, RateEntry>();

const LIMITS: Record<string, number> = {
  'POST:/api/register-issuer': 3,
  'POST:/api/vcs': 30,
  'POST:/api/issuers': 20,
  'PUT:/api/issuers': 20,
  'GET:/api': 120,
};
const WINDOW_MS = 60_000;

function getLimit(method: string, pathname: string): number {
  for (const [pattern, limit] of Object.entries(LIMITS)) {
    if (`${method}:${pathname}`.startsWith(pattern)) return limit;
  }
  return 200;
}

function checkRateLimit(ip: string, method: string, pathname: string): { allowed: boolean; remaining: number; limit: number } {
  const limit = getLimit(method, pathname);
  const bucket = `${ip}:${method}:${pathname.split('/').slice(0, 4).join('/')}`;
  const now = Date.now();

  let entry = store.get(bucket);
  if (!entry || entry.resetAt < now) {
    entry = { count: 0, resetAt: now + WINDOW_MS };
    store.set(bucket, entry);
  }
  entry.count++;

  if (store.size > 10000) {
    for (const [k, v] of store) {
      if (v.resetAt < now) store.delete(k);
    }
  }

  return { allowed: entry.count <= limit, remaining: Math.max(0, limit - entry.count), limit };
}

function getClientIp(request: NextRequest): string {
  return request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ??
         request.headers.get('x-real-ip') ??
         'unknown';
}

export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;

  // CORS preflight
  if (request.method === 'OPTIONS') {
    return new NextResponse(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        'Access-Control-Max-Age': '86400',
      },
    });
  }

  // Rate limiting
  const ip = getClientIp(request);
  const { allowed, remaining, limit } = checkRateLimit(ip, request.method, pathname);

  if (!allowed) {
    return NextResponse.json(
      { error: 'rate limit exceeded' },
      {
        status: 429,
        headers: {
          'Retry-After': '60',
          'X-RateLimit-Limit': String(limit),
          'X-RateLimit-Remaining': '0',
          'Access-Control-Allow-Origin': '*',
        },
      },
    );
  }

  // Continue with CORS + rate limit headers
  const response = NextResponse.next();
  response.headers.set('Access-Control-Allow-Origin', '*');
  response.headers.set('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  response.headers.set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  response.headers.set('X-RateLimit-Limit', String(limit));
  response.headers.set('X-RateLimit-Remaining', String(remaining));
  return response;
}

export const config = {
  matcher: '/api/:path*',
};
