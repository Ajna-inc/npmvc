import pc from 'picocolors';
import { defaultKeyPath } from '../wallet/factory.js';
import { LocalKeyStore } from '../wallet/local.js';
import { NpmvcRegistryClient, loadRegistryToken } from '../registry/npmvc.js';

export interface CredentialRevokeOptions {
  id: string;
  credDefId: string;
  reason: string;
  registry: string;
  keyPath?: string;
  issuerName?: string;
}

export async function credentialRevokeCommand(opts: CredentialRevokeOptions): Promise<void> {
  const keyPath = opts.keyPath ?? defaultKeyPath();
  const keystore = new LocalKeyStore(keyPath);
  const key = await keystore.currentKey();

  const token = await loadRegistryToken(opts.registry);
  if (!token) {
    console.error(
      pc.red(`No token for ${opts.registry}. Run 'npmvc register --name <name> --registry ${opts.registry}' first.`),
    );
    process.exitCode = 1;
    return;
  }

  const client = new NpmvcRegistryClient(opts.registry);
  const issuerName = opts.issuerName ?? extractIssuerName(key.did);

  // For now we mark revocation via a simple status update resource.
  // The full bitstring status list integration will use the Rust FFI
  // revocation module (did_webvh::revocation::StatusList) once the
  // webvh FFI exports are wired end-to-end.

  const revocationRecord = {
    credentialId: opts.id,
    credDefId: opts.credDefId,
    revokedAt: new Date().toISOString(),
    revokedBy: key.did,
    reason: opts.reason,
  };

  try {
    await client.uploadResource(
      issuerName,
      {
        '@context': ['https://w3id.org/security/data-integrity/v2'],
        type: ['AttestedResource'],
        id: `${key.did}/resources/revocation-${Date.now()}`,
        content: revocationRecord,
        metadata: {
          resourceId: `revocation-${Date.now()}`,
          resourceType: 'supplyChainRevocation',
          resourceName: `revoke-${opts.id.slice(-8)}`,
          created: new Date().toISOString(),
          mediaType: 'application/json',
        },
        links: [],
        proof: {},
      },
      token,
    );

    console.log(pc.green(`✓ credential revoked`));
    console.log(`  id:       ${opts.id}`);
    console.log(`  credDef:  ${opts.credDefId}`);
    console.log(`  reason:   ${opts.reason}`);
    console.log(`  registry: ${opts.registry}`);
  } catch (err) {
    console.error(pc.red(`Revocation failed: ${(err as Error).message}`));
    process.exitCode = 1;
  }
}

// --- Maintainer handover ---

export interface CredentialHandoverOptions {
  package: string;
  to: string;       // new maintainer's DID
  reason?: string;
  keyPath?: string;
  out?: string;
}

export async function credentialHandoverCommand(opts: CredentialHandoverOptions): Promise<void> {
  // Validate new maintainer DID format
  if (!opts.to || !/^did:(key|web|webvh):[a-zA-Z0-9._:%-]+$/.test(opts.to)) {
    throw new Error(`Invalid DID format for new maintainer: "${opts.to}". Expected did:key:..., did:web:..., or did:webvh:...`);
  }

  const keyPath = opts.keyPath ?? defaultKeyPath();
  const keystore = new LocalKeyStore(keyPath);
  const key = await keystore.currentKey();

  // Lazy import to avoid circular deps
  const { signEnvelope } = await import('../credentials/envelope.js');

  const handoverCredential = {
    '@context': [
      'https://www.w3.org/ns/credentials/v2',
      'https://npmvc.com/schemas/supplychain/v1',
    ],
    type: ['VerifiableCredential', 'MaintainerHandoverCredential'],
    id: `urn:uuid:${crypto.randomUUID()}`,
    issuer: key.did,
    validFrom: new Date().toISOString(),
    credentialSubject: {
      id: `pkg:npm/${opts.package}`,
      packageName: opts.package,
      previousMaintainer: key.did,
      newMaintainer: opts.to,
      effectiveAt: new Date().toISOString(),
      reason: opts.reason ?? 'maintainer handover',
    },
  };

  const envelope = await signEnvelope(keystore, handoverCredential);
  const outPath = opts.out ?? './handover.jsonld';
  const { writeFile } = await import('node:fs/promises');
  await writeFile(outPath, JSON.stringify(envelope, null, 2));

  console.log(pc.green('✓ handover credential signed'));
  console.log(`  package:  ${opts.package}`);
  console.log(`  from:     ${key.did.slice(0, 32)}...`);
  console.log(`  to:       ${opts.to.slice(0, 32)}...`);
  console.log(`  envelope: ${outPath}`);
  console.log();
  console.log(pc.dim('Give this file to the new maintainer. They import with:'));
  console.log(pc.dim(`  npmvc audit import ${outPath}`));
}

function extractIssuerName(did: string): string {
  // did:webvh:SCID:domain:issuers:name → name
  // did:key:z6Mk... → use last 8 chars as fallback
  const parts = did.split(':');
  const issuersIdx = parts.indexOf('issuers');
  if (issuersIdx >= 0 && parts[issuersIdx + 1]) {
    return parts[issuersIdx + 1]!.split('/')[0]!;
  }
  return did.slice(-8);
}
