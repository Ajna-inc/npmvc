import { NextRequest, NextResponse } from 'next/server';
import { getStorage } from '@/lib/storage';
import { createToken } from '@/lib/auth';

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { name, publicKey, didLog } = body as {
      name?: string;
      publicKey?: string;
      didLog?: string;
    };

    if (!name || !publicKey || !didLog) {
      return NextResponse.json(
        { error: 'name, publicKey, and didLog are required' },
        { status: 400 },
      );
    }

    // Validate name: alphanumeric + hyphens only
    if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(name)) {
      return NextResponse.json(
        { error: 'name must be lowercase alphanumeric with hyphens, 1-63 chars' },
        { status: 400 },
      );
    }

    const storage = getStorage();

    // Atomic create — prevents race condition
    const created = await storage.createExclusive(`issuers/${name}/did.jsonl`, didLog + '\n');
    if (!created) {
      return NextResponse.json(
        { error: `issuer '${name}' already registered` },
        { status: 409 },
      );
    }

    // Parse the DID from the log entry
    let did = `did:webvh:pending:npmvc.com:issuers:${name}`;
    try {
      const entry = JSON.parse(didLog) as { state?: { id?: string } };
      if (entry.state?.id) {
        did = entry.state.id;
      }
    } catch {
      // use default
    }

    // Issue auth token
    const token = await createToken(name);

    return NextResponse.json({ did, token }, { status: 201 });
  } catch (err) {
    console.error('register-issuer error:', err);
    return NextResponse.json(
      { error: 'internal server error' },
      { status: 500 },
    );
  }
}
