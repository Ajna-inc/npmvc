/**
 * Pluggable key-store interface.
 *
 * Concrete backends:
 *   - LocalKeyStore  : file-backed ed25519 (default, pure JS)
 *   - HsmKeyStore    : PKCS#11 (YubiKey, SoftHSM, network HSM)
 *   - EssiKeyStore   : delegates to essi-rs FFI wallet (enabled when the
 *                       library exports create_did / sign_bytes)
 *
 * All backends expose the same surface so the policy/attest/verify
 * layers never need to know which one is active.
 */

export interface PublicKeyMaterial {
  /** Fully-qualified DID (e.g. "did:key:z6Mk...") */
  did: string;
  /** Verification method id within the DID document */
  keyId: string;
  /** Raw public key bytes (ed25519 = 32 bytes) */
  publicKey: Uint8Array;
  /** Key algorithm: currently "Ed25519" only */
  algorithm: 'Ed25519';
}

export interface KeyStore {
  /** Human label for reporting purposes (e.g. "local-file", "yubikey-slot-0") */
  readonly label: string;

  /** Create a new signing key and return its public material + DID. */
  createKey(params: { method: 'key' | 'web'; hint?: string }): Promise<PublicKeyMaterial>;

  /** Return the active signing key, or throw if none has been created. */
  currentKey(): Promise<PublicKeyMaterial>;

  /** Sign raw bytes with the currently-active key. */
  sign(payload: Uint8Array): Promise<Uint8Array>;

  /** Verify a detached signature given the signer's public key material. */
  verify(
    signer: Pick<PublicKeyMaterial, 'publicKey' | 'algorithm'>,
    payload: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean>;
}

export class KeyStoreError extends Error {
  constructor(message: string, public readonly cause?: unknown) {
    super(message);
    this.name = 'KeyStoreError';
  }
}
