import type { DsseEnvelope } from '../credentials/envelope.js';

/**
 * On-disk format of the attestation bundle written into `.npmvc/attestations.jsonld`
 * inside a published tarball.
 *
 * Keeping it a single flat JSON file so it's trivially parsable by
 * non-Node tooling (cosign, Python, Go) and survives `tar` extraction
 * without special handling.
 */
export interface AttestationBundle {
  schema: 'https://npmvc.com/schemas/attestation-bundle/v1';
  package: { name: string; version: string; integrity?: string };
  /** ISO-8601 timestamp when the bundle was assembled. */
  bundledAt: string;
  /** One envelope per credential. */
  envelopes: DsseEnvelope[];
}
