import pc from 'picocolors';
import { defaultKeyPath } from '../wallet/factory.js';
import { LocalKeyStore } from '../wallet/local.js';
import { NpmvcRegistryClient, saveRegistryToken } from '../registry/npmvc.js';

export interface RegisterOptions {
  name: string;
  registry: string;
  keyPath?: string;
}

export async function registerCommand(opts: RegisterOptions): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  const keystore = new LocalKeyStore(keyPath);

  let key;
  try {
    key = await keystore.currentKey();
  } catch {
    console.log(pc.dim('No key found. Creating one...'));
    key = await keystore.createKey({ method: 'key' });
  }

  // Encode public key as multibase (z + base58btc(0xed01 + pubkey))
  const mcBuf = new Uint8Array(2 + key.publicKey.length);
  mcBuf[0] = 0xed;
  mcBuf[1] = 0x01;
  mcBuf.set(key.publicKey, 2);
  const { base58btc } = await import('multiformats/bases/base58');
  const publicKeyMultibase = base58btc.encode(mcBuf);

  // Build a minimal did.jsonl genesis entry
  const genesisEntry = {
    versionId: '1-genesis',
    versionTime: new Date().toISOString(),
    parameters: {
      method: 'did:webvh:1.0',
      scid: 'pending',
      updateKeys: [publicKeyMultibase],
      deactivated: false,
      portable: true,
    },
    state: {
      id: `did:webvh:pending:${stripProtocol(opts.registry)}:issuers:${opts.name}`,
      verificationMethod: [
        {
          id: `did:webvh:pending:${stripProtocol(opts.registry)}:issuers:${opts.name}#key-1`,
          type: 'Ed25519VerificationKey2020',
          controller: `did:webvh:pending:${stripProtocol(opts.registry)}:issuers:${opts.name}`,
          publicKeyMultibase,
        },
      ],
      authentication: ['#key-1'],
    },
    proof: [],
  };

  const didLogJsonl = JSON.stringify(genesisEntry);

  const client = new NpmvcRegistryClient(opts.registry);

  try {
    const result = await client.registerIssuer(opts.name, publicKeyMultibase, didLogJsonl);
    await saveRegistryToken(opts.registry, result.token);

    console.log(pc.green(`✓ registered as issuer on ${opts.registry}`));
    console.log(`  name:     ${opts.name}`);
    console.log(`  did:      ${result.did}`);
    console.log(`  key:      ${keyPath}`);
    console.log(`  token:    saved to ~/.npmvc/registry-tokens/`);
    console.log();
    console.log(pc.dim('Next: run `npmvc attest --registry ' + opts.registry + '` to publish attestations.'));
  } catch (err) {
    console.error(pc.red(`Registration failed: ${(err as Error).message}`));
    console.error(pc.dim('Is the registry running? Try: curl ' + opts.registry + '/api/trust-root'));
    process.exitCode = 1;
  }
}

function stripProtocol(url: string): string {
  return url.replace(/^https?:\/\//, '');
}
