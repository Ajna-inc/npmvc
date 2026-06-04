// canonicalize ships ESM default export; NodeNext resolution requires this shape
import canonicalizeMod from 'canonicalize';
const canonicalize = (canonicalizeMod as unknown as (input: unknown) => string | undefined);
import type { KeyStore, PublicKeyMaterial } from '../wallet/keystore.js';

/**
 * A minimal DSSE-like envelope (https://github.com/secure-systems-lab/dsse).
 *
 * DSSE is what in-toto / SLSA / Sigstore standardized on. We use its
 * pre-authentication encoding (PAE) so signatures are interoperable
 * with cosign verify-blob-attestation and witness.
 *
 * Structure:
 *   {
 *     payloadType: "application/vc+json",
 *     payload: base64(canonicalize(vc)),
 *     signatures: [{ keyid, alg, sig }]
 *   }
 *
 * PAE:
 *   "DSSEv1" SP len(type) SP type SP len(payload) SP payload
 */

export interface DsseSignature {
  keyid: string;
  alg: 'Ed25519';
  sig: string; // base64
}

export interface DsseEnvelope {
  payloadType: string;
  payload: string; // base64
  signatures: DsseSignature[];
}

const PAYLOAD_TYPE = 'application/vc+json';

export async function signEnvelope(keystore: KeyStore, credential: unknown): Promise<DsseEnvelope> {
  const canonical = canonicalize(credential);
  if (!canonical) throw new Error('Failed to canonicalize credential');
  const payloadBytes = new TextEncoder().encode(canonical);
  const pae = buildPae(PAYLOAD_TYPE, payloadBytes);
  const sig = await keystore.sign(pae);
  const key = await keystore.currentKey();
  return {
    payloadType: PAYLOAD_TYPE,
    payload: b64(payloadBytes),
    signatures: [
      {
        keyid: key.keyId,
        alg: 'Ed25519',
        sig: b64(sig),
      },
    ],
  };
}

export interface VerifyResult<T = unknown> {
  valid: boolean;
  reason?: string;
  credential?: T;
}

export async function verifyEnvelope<T = unknown>(
  keystore: KeyStore,
  envelope: DsseEnvelope,
  signerPublicKey: PublicKeyMaterial,
): Promise<VerifyResult<T>> {
  if (envelope.payloadType !== PAYLOAD_TYPE) {
    return { valid: false, reason: `unexpected payloadType: ${envelope.payloadType}` };
  }
  if (envelope.signatures.length === 0) {
    return { valid: false, reason: 'no signatures in envelope' };
  }
  const payloadBytes = fromB64(envelope.payload);
  const pae = buildPae(envelope.payloadType, payloadBytes);

  for (const s of envelope.signatures) {
    if (s.keyid !== signerPublicKey.keyId) continue;
    const sigBytes = fromB64(s.sig);
    const ok = await keystore.verify(signerPublicKey, pae, sigBytes);
    if (ok) {
      const credential = JSON.parse(new TextDecoder().decode(payloadBytes)) as T;
      return { valid: true, credential };
    }
  }
  return { valid: false, reason: 'no matching signature verified' };
}

/**
 * DSSE PAE: see https://github.com/secure-systems-lab/dsse/blob/master/protocol.md
 *   "DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload
 * with LEN as ASCII decimal.
 */
function buildPae(type: string, payload: Uint8Array): Uint8Array {
  const typeBytes = new TextEncoder().encode(type);
  const header = `DSSEv1 ${typeBytes.length} ${type} ${payload.length} `;
  const headerBytes = new TextEncoder().encode(header);
  const out = new Uint8Array(headerBytes.length + payload.length);
  out.set(headerBytes, 0);
  out.set(payload, headerBytes.length);
  return out;
}

function b64(b: Uint8Array): string {
  return Buffer.from(b).toString('base64');
}

function fromB64(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, 'base64'));
}
