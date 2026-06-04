import { NextRequest, NextResponse } from 'next/server';
import { getStorage } from '@/lib/storage';

/**
 * Badge endpoint — returns an SVG badge for a package.
 *
 * GET /api/badge/react → SVG with verification status
 *
 * Usage in README: ![npmvc](https://npmvc.com/api/badge/react)
 */
export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ package: string[] }> },
) {
  const { package: pkgParts } = await params; const pkgName = pkgParts.join("/");
  const storage = getStorage();

  // Check if any attestations exist for this package (any version)
  const vcsPath = `vcs/pkg:npm/${pkgName}`;
  const entries = await storage.list(vcsPath);

  let status: 'verified' | 'partial' | 'unverified';
  let color: string;
  let label: string;

  if (entries.length > 0) {
    status = 'verified';
    color = '#22c55e'; // green-500
    label = 'verified';
  } else {
    status = 'unverified';
    color = '#6b7280'; // gray-500
    label = 'unverified';
  }

  const svg = generateBadge('npmvc', label, color);

  return new NextResponse(svg, {
    headers: {
      'content-type': 'image/svg+xml',
      'cache-control': 'public, max-age=3600, stale-while-revalidate=86400',
    },
  });
}

function generateBadge(leftText: string, rightText: string, rightColor: string): string {
  const leftWidth = leftText.length * 7 + 12;
  const rightWidth = rightText.length * 7 + 12;
  const totalWidth = leftWidth + rightWidth;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${leftText}: ${rightText}">
  <title>${leftText}: ${rightText}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="${totalWidth}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${leftWidth}" height="20" fill="#555"/>
    <rect x="${leftWidth}" width="${rightWidth}" height="20" fill="${rightColor}"/>
    <rect width="${totalWidth}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text x="${leftWidth / 2}" y="14">${leftText}</text>
    <text x="${leftWidth + rightWidth / 2}" y="14">${rightText}</text>
  </g>
</svg>`;
}
