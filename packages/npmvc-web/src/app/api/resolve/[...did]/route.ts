import { NextRequest, NextResponse } from 'next/server';
import { getStorage } from '@/lib/storage';

export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ did: string[] }> },
) {
  const { did: didParts } = await params;
  const didStr = didParts.join(':');

  // Parse did:webvh:{SCID}:{domain}:{path...}
  if (!didStr.startsWith('did:webvh:')) {
    return NextResponse.json(
      { error: 'only did:webvh resolution is supported' },
      { status: 400 },
    );
  }

  const tail = didStr.slice('did:webvh:'.length);
  const parts = tail.split(':');
  if (parts.length < 2) {
    return NextResponse.json({ error: 'invalid did:webvh format' }, { status: 400 });
  }

  // parts[0] = SCID, parts[1] = domain, parts[2..] = path
  const pathParts = parts.slice(2);
  // Block path traversal
  if (pathParts.some(p => p === '..' || p.includes('/') || p.includes('\\'))) {
    return NextResponse.json({ error: 'invalid DID path' }, { status: 400 });
  }
  const issuerPath = pathParts.join('/');
  const logPath = issuerPath
    ? `${issuerPath}/did.jsonl`
    : '.well-known/did.jsonl';

  const storage = getStorage();
  const data = await storage.get(logPath);
  if (!data) {
    return NextResponse.json({ error: 'DID not found' }, { status: 404 });
  }

  // Return the latest DID document from the log
  const lines = data.trim().split('\n').filter(Boolean);
  if (lines.length === 0) {
    return NextResponse.json({ error: 'empty DID log' }, { status: 404 });
  }

  try {
    const lastEntry = JSON.parse(lines[lines.length - 1]!) as {
      state?: unknown;
      parameters?: { deactivated?: boolean };
    };

    if (lastEntry.parameters?.deactivated) {
      return NextResponse.json({ error: 'DID is deactivated' }, { status: 410 });
    }

    return NextResponse.json({
      didDocument: lastEntry.state,
      didDocumentMetadata: {
        versionId: (lastEntry as { versionId?: string }).versionId,
        logEntryCount: lines.length,
      },
    });
  } catch {
    return NextResponse.json({ error: 'malformed DID log' }, { status: 500 });
  }
}
