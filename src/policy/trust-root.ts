/**
 * Trust-root verification. The trust root is the document the engine
 * fetches when `policy.trustedIssuers` contains an https URL — it
 * carries a signed list of DIDs that are allowed to issue Provenance/
 * SBOM/Lifecycle credentials.
 *
 * The root SIGNING DID is pinned in code below (TRUSTED_ROOT_DID).
 * Rotating it requires a new CLI release; that's by design — the trust
 * root is the root of trust, so its key is not supposed to be
 * configurable via the document it signs.
 */

import canonicalizeMod from 'canonicalize';
import { LocalKeyStore } from '../wallet/local.js';
import { resolveDidKey } from '../did/resolver.js';

const canonicalize = canonicalizeMod as unknown as (input: unknown) => string | undefined;

/**
 * Pinned root-of-trust DID for the npmvc community trust root. Any
 * `trust-root.json` document downloaded from `policy.trustedIssuers`
 * URLs MUST carry an Ed25519 signature from this DID; otherwise the
 * DID list inside the document is discarded.
 *
 * The env-var override `NPMVC_TRUSTED_ROOT_DID` exists for tests and
 * for self-hosted deployments running a private trust root. Operators
 * pinning a custom root should set this env var on every consumer
 * machine, since the value is checked at policy-evaluation time.
 *
 * `trustedRootDid()` is a function rather than a const so the env-var
 * override is read at call time (tests can set the env after module
 * load).
 */
const BUILTIN_TRUSTED_ROOT_DID =
  'did:key:z6MkhJ5YBSdBLHHJbji45kiJnRdLUDPuTVi7dP84MjSuEuco';

export function trustedRootDid(): string {
  return process.env.NPMVC_TRUSTED_ROOT_DID ?? BUILTIN_TRUSTED_ROOT_DID;
}

export interface TrustRootDoc {
  version: number;
  updatedAt: string;
  rootDid?: string;
  issuers?: Array<string | { did?: string }>;
  validUntil?: string;
  signature?: {
    alg: 'Ed25519';
    keyid?: string;
    sig: string; // base64
  };
}

export interface VerifiedTrustRoot {
  dids: string[];
  validUntil: string | null;
}

export class TrustRootError extends Error {}

/**
 * Verify a trust-root document and return the DID allowlist it
 * authorizes. Throws on any of: missing signature, wrong signer, bad
 * signature, expired (validUntil < now). Caller is responsible for
 * deciding policy when this throws (warn vs block).
 */
export async function verifyTrustRoot(
  raw: unknown,
  now: Date = new Date(),
  trustedDid: string = trustedRootDid(),
): Promise<VerifiedTrustRoot> {
  if (!raw || typeof raw !== 'object') {
    throw new TrustRootError('trust root is not an object');
  }
  const doc = raw as TrustRootDoc;
  if (!doc.signature || typeof doc.signature !== 'object') {
    throw new TrustRootError('trust root has no signature');
  }
  if (doc.signature.alg !== 'Ed25519') {
    throw new TrustRootError(`unsupported signature alg: ${doc.signature.alg}`);
  }
  // The signing DID is pinned, not taken from the document.
  const resolved = await resolveDidKey(trustedDid);
  if (!resolved) {
    throw new TrustRootError(`cannot resolve pinned root DID ${trustedDid}`);
  }

  // Canonicalize the document WITHOUT the signature field; that's what
  // the publisher signed.
  const unsigned = { ...doc };
  delete (unsigned as { signature?: unknown }).signature;
  const canonical = canonicalize(unsigned);
  if (!canonical) throw new TrustRootError('failed to canonicalize trust root');
  const payload = new TextEncoder().encode(canonical);
  const sigBytes = Buffer.from(doc.signature.sig, 'base64');

  const verifier = new LocalKeyStore('/dev/null');
  const ok = await verifier.verify(
    { publicKey: resolved.publicKey, algorithm: 'Ed25519' },
    payload,
    new Uint8Array(sigBytes),
  );
  if (!ok) throw new TrustRootError('trust-root signature did not verify');

  if (doc.validUntil) {
    const exp = Date.parse(doc.validUntil);
    if (Number.isFinite(exp) && exp < now.getTime()) {
      throw new TrustRootError(`trust root expired at ${doc.validUntil}`);
    }
  }

  const dids = Array.isArray(doc.issuers)
    ? doc.issuers
        .map((e) =>
          typeof e === 'string'
            ? e
            : e && typeof e === 'object' && typeof e.did === 'string'
            ? e.did
            : null,
        )
        .filter((d): d is string => d !== null)
    : [];

  return { dids, validUntil: doc.validUntil ?? null };
}
