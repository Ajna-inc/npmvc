import { KeyStoreError, type KeyStore, type PublicKeyMaterial } from './keystore.js';

/**
 * PKCS#11 / HSM-backed keystore.
 *
 * The PKCS#11 bindings for Node
 * (graphene-pk11, pkcs11js) require a native module that we don't want
 * to force on every install. Enable via a separate opt-in package:
 *
 *   npm install @ajna-inc/npmvc-hsm
 *
 * which ships `pkcs11js` and registers this backend. Until then, users
 * invoking `--hsm` without the optional package get the error below.
 */
export interface HsmOptions {
  /** Absolute path to the PKCS#11 provider module (e.g. OpenSC, YubiKey) */
  modulePath: string;
  /** Slot number (usually 0) */
  slot?: number;
  /** User PIN — read from env var NPMVC_HSM_PIN in production */
  pin?: string;
  /** Label of the signing key object inside the HSM */
  keyLabel: string;
}

export class HsmKeyStore implements KeyStore {
  readonly label: string;

  constructor(private readonly options: HsmOptions) {
    this.label = `hsm:${options.modulePath}#${options.keyLabel}`;
  }

  async createKey(_params: { method: 'key' | 'web'; hint?: string }): Promise<PublicKeyMaterial> {
    throw this.notInstalled();
  }
  async currentKey(): Promise<PublicKeyMaterial> {
    throw this.notInstalled();
  }
  async sign(_payload: Uint8Array): Promise<Uint8Array> {
    throw this.notInstalled();
  }
  async verify(): Promise<boolean> {
    throw this.notInstalled();
  }

  private notInstalled(): KeyStoreError {
    return new KeyStoreError(
      'HSM keystore requires the optional @ajna-inc/npmvc-hsm package.\n' +
        'Install it with: npm install @ajna-inc/npmvc-hsm\n' +
        'Then re-run with --hsm and NPMVC_HSM_PIN set in the environment.',
    );
  }
}
