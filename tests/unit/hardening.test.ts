import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import canonicalizeMod from 'canonicalize';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { createTempDir, cleanupTempDir } from '../setup.js';
import { assertPublicUrl, UnsafeUrlError } from '../../src/util/url.js';
import { verifyTrustRoot, TrustRootError } from '../../src/policy/trust-root.js';
import { LocalKeyStore } from '../../src/wallet/local.js';
import { computeInstalledContentDigest } from '../../src/bundle/digest.js';

const canonicalize = canonicalizeMod as unknown as (input: unknown) => string | undefined;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
(ed as any).etc.sha512Sync = (...m: Uint8Array[]) => {
  const total = m.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of m) { out.set(c, off); off += c.length; }
  return sha512(out);
};

describe('assertPublicUrl SSRF guards', () => {
  it('accepts plain https URLs', () => {
    const url = assertPublicUrl('https://npmvc.com/trust-root.json');
    assert.equal(url.hostname, 'npmvc.com');
  });

  it('rejects http://', () => {
    assert.throws(() => assertPublicUrl('http://npmvc.com'), UnsafeUrlError);
  });

  it('rejects loopback', () => {
    assert.throws(() => assertPublicUrl('https://127.0.0.1/x'), UnsafeUrlError);
    assert.throws(() => assertPublicUrl('https://localhost/x'), UnsafeUrlError);
  });

  it('rejects RFC1918 private networks', () => {
    assert.throws(() => assertPublicUrl('https://10.0.0.1/x'), UnsafeUrlError);
    assert.throws(() => assertPublicUrl('https://192.168.1.1/x'), UnsafeUrlError);
    assert.throws(() => assertPublicUrl('https://172.16.5.5/x'), UnsafeUrlError);
  });

  it('rejects AWS/GCP metadata endpoints', () => {
    assert.throws(
      () => assertPublicUrl('https://169.254.169.254/latest/meta-data/'),
      UnsafeUrlError,
    );
    assert.throws(
      () => assertPublicUrl('https://metadata.google.internal/x'),
      UnsafeUrlError,
    );
  });

  it('rejects IPv6 loopback', () => {
    assert.throws(() => assertPublicUrl('https://[::1]/x'), UnsafeUrlError);
  });

  it('rejects malformed URLs', () => {
    assert.throws(() => assertPublicUrl('not a url'), UnsafeUrlError);
  });
});

describe('trust-root signature verification', () => {
  let dir: string;
  let did: string;
  let privateKeyHex: string;
  before(async () => {
    dir = createTempDir();
    const ks = new LocalKeyStore(join(dir, 'k.json'));
    const k = await ks.createKey({ method: 'key' });
    did = k.did;
    privateKeyHex = (JSON.parse(await fs.readFile(join(dir, 'k.json'), 'utf8')) as {
      privateKeyHex: string;
    }).privateKeyHex;
  });
  after(() => cleanupTempDir(dir));

  async function sign(doc: Record<string, unknown>): Promise<Record<string, unknown>> {
    const canonical = canonicalize(doc);
    if (!canonical) throw new Error('canonicalize failed');
    const sig = await ed.signAsync(
      new TextEncoder().encode(canonical),
      new Uint8Array(Buffer.from(privateKeyHex, 'hex')),
    );
    return {
      ...doc,
      signature: { alg: 'Ed25519' as const, sig: Buffer.from(sig).toString('base64') },
    };
  }

  it('accepts a properly signed trust root', async () => {
    const signed = await sign({
      version: 1,
      updatedAt: new Date().toISOString(),
      rootDid: did,
      issuers: [{ did, name: 'me', roles: ['root'] }],
    });
    const v = await verifyTrustRoot(signed, new Date(), did);
    assert.deepEqual(v.dids, [did]);
  });

  it('rejects an unsigned trust root', async () => {
    const unsigned = { version: 1, updatedAt: 'x', issuers: [{ did }] };
    await assert.rejects(() => verifyTrustRoot(unsigned, new Date(), did), TrustRootError);
  });

  it('rejects a trust root signed by the wrong DID', async () => {
    // Sign as `did`, but verify against a different pinned root.
    const signed = await sign({
      version: 1,
      updatedAt: 'x',
      issuers: [{ did, name: 'me', roles: ['root'] }],
    });
    const otherDid = 'did:key:z6MkrLBnTPiqM4eu8z7zCpVj2zoEoP1eVRT9eaWzGW6QnzHk';
    await assert.rejects(() => verifyTrustRoot(signed, new Date(), otherDid), TrustRootError);
  });

  it('rejects an expired trust root', async () => {
    const signed = await sign({
      version: 1,
      updatedAt: 'x',
      issuers: [{ did, name: 'me', roles: ['root'] }],
      validUntil: '2020-01-01T00:00:00Z',
    });
    await assert.rejects(() => verifyTrustRoot(signed, new Date(), did), TrustRootError);
  });

  it('parses both flat-string and rich-object issuer entries', async () => {
    const signed = await sign({
      version: 1,
      updatedAt: 'x',
      issuers: ['did:key:flatA', { did: 'did:key:richB' }, 'did:key:flatC'],
    });
    const v = await verifyTrustRoot(signed, new Date(), did);
    assert.deepEqual(v.dids, ['did:key:flatA', 'did:key:richB', 'did:key:flatC']);
  });
});

describe('digest helper refuses symlinks', () => {
  it('throws when the package contains a symlink', async () => {
    const dir = createTempDir();
    try {
      await fs.writeFile(join(dir, 'package.json'), JSON.stringify({ name: 'x', version: '1.0.0' }));
      await fs.writeFile(join(dir, 'real.txt'), 'real');
      await fs.symlink('real.txt', join(dir, 'link.txt'));
      await assert.rejects(() => computeInstalledContentDigest(dir), /symlink/);
    } finally {
      cleanupTempDir(dir);
    }
  });
});
