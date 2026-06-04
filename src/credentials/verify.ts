import { LocalKeyStore } from '../wallet/local.js';
import type { DsseEnvelope } from './envelope.js';
import { verifyEnvelope } from './envelope.js';
import { resolveDidKey } from '../did/resolver.js';
import type { AnyCredential } from './types.js';

export interface VerificationOutcome {
  valid: boolean;
  credential?: AnyCredential;
  issuer?: string;
  reason?: string;
}

/**
 * Stateless verifier — no keystore needed for did:key because the DID
 * contains the public key. We construct a throwaway LocalKeyStore just
 * to reuse its ed25519 verify implementation (@noble/ed25519).
 */
const VERIFIER = new LocalKeyStore('/dev/null');

export async function verifyCredentialEnvelope(
  envelope: DsseEnvelope,
): Promise<VerificationOutcome> {
  // Extract issuer hint from unsigned payload (needed to resolve the pubkey)
  let issuerHint = '';
  try {
    const raw = Buffer.from(envelope.payload, 'base64').toString('utf8');
    issuerHint = (JSON.parse(raw) as { issuer?: string }).issuer ?? '';
  } catch {
    return { valid: false, reason: 'payload not valid JSON' };
  }

  const resolved = await resolveDidKey(issuerHint);
  if (!resolved) {
    return { valid: false, reason: `cannot resolve issuer DID: ${issuerHint}` };
  }

  // Try known keyId formats — did:key uses #z6Mk..., did:webvh uses #key-N
  // Do NOT add keyIds from the envelope itself — that's attacker-controlled data
  const candidateKeyIds = [
    `${issuerHint}#${issuerHint.split(':').pop()}`,
    ...Array.from({ length: 10 }, (_, i) => `${issuerHint}#key-${i + 1}`),
  ];

  let result: { valid: boolean; reason?: string; credential?: AnyCredential } = { valid: false, reason: 'no matching keyId' };
  for (const keyId of candidateKeyIds) {
    const r = await verifyEnvelope<AnyCredential>(VERIFIER, envelope, {
      did: issuerHint,
      keyId,
      publicKey: resolved.publicKey,
      algorithm: 'Ed25519',
    });
    if (r.valid) {
      result = r;
      break;
    }
  }

  if (!result.valid) {
    // Don't return parsed credential data on failure (sig not verified)
    return { valid: false, reason: result.reason, issuer: issuerHint };
  }
  return { valid: true, credential: result.credential, issuer: issuerHint };
}
