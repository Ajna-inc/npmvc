import { homedir } from 'node:os';
import { join } from 'node:path';
import { LocalKeyStore } from './local.js';
import { EnvKeyStore } from './env.js';
import { HsmKeyStore, type HsmOptions } from './hsm.js';
import type { KeyStore } from './keystore.js';

export interface WalletConfig {
  backend: 'local' | 'hsm';
  localPath?: string;
  hsm?: HsmOptions;
}

/**
 * Resolve the active keystore. Priority:
 *   1. NPMVC_KEY env var (raw JSON or base64 — for CI)
 *   2. NPMVC_KEY_FILE env var (path to key file)
 *   3. Config-specified path (--key-path flag)
 *   4. Default ~/.npmvc/wallet/key.json
 */
export function resolveWallet(config?: Partial<WalletConfig>): KeyStore {
  // 1. Inline key from NPMVC_KEY env var
  const envKey = process.env.NPMVC_KEY;
  if (envKey) return new EnvKeyStore(envKey);

  // 2. Key file path from NPMVC_KEY_FILE env var
  const envKeyFile = process.env.NPMVC_KEY_FILE;
  if (envKeyFile) return new LocalKeyStore(envKeyFile);

  // 3. Configured backend
  const backend = config?.backend ?? 'local';
  switch (backend) {
    case 'local':
      // LocalKeyStore reads NPMVC_KEY_PASSPHRASE itself when needed.
      return new LocalKeyStore(config?.localPath ?? defaultKeyPath());
    case 'hsm':
      if (!config?.hsm) throw new Error('HSM backend requires config.hsm.');
      return new HsmKeyStore(config.hsm);
  }
}

export function defaultKeyPath(): string {
  return join(homedir(), '.npmvc', 'wallet', 'key.json');
}
