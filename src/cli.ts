#!/usr/bin/env node
import { Command } from 'commander';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import pc from 'picocolors';
import {
  initCommand,
  attestCommand,
  verifyCommand,
  policyInitCommand,
  policyShowCommand,
  installHookCommand,
  auditPublishCommand,
  auditImportCommand,
  walletExportCommand,
  walletImportCommand,
  walletRotateCommand,
  walletAddGuardianCommand,
  walletGuardiansCommand,
  walletSetThresholdCommand,
  walletRecoverCommand,
  walletApproveRecoveryCommand,
  walletApplyRecoveryCommand,
  walletEncryptCommand,
  walletDecryptCommand,
  anchorPublishCommand,
  registerCommand,
  credentialRevokeCommand,
  credentialHandoverCommand,
} from './commands/index.js';

const program = new Command();

program
  .name('npmvc')
  .description('Verifiable-credential supply-chain compliance for npm.')
  .version(JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'package.json'), 'utf8')).version);

program
  .command('init')
  .description('Create a publisher DID with optional backup + recovery.')
  .option('--method <m>', 'key (default) or webvh (verifiable history)', 'key')
  .option('--registry <url>', 'registry URL (required for webvh)')
  .option('--guardians <dids>', 'recovery guardian DIDs (comma-separated)')
  .option('--threshold <n>', 'guardian approval threshold', (v) => parseInt(v, 10))
  .option('--backup-passphrase <pass>', 'auto-export encrypted backup')
  .option('--backup-path <path>', 'backup file path')
  .option('--key-path <path>', 'override key file path')
  .option('--force', 'overwrite existing key')
  .option('--encrypt', 'encrypt the key at rest (requires --passphrase or NPMVC_KEY_PASSPHRASE)')
  .option('--passphrase <pass>', 'passphrase for --encrypt (8+ chars)')
  .action(async (opts) => {
    await initCommand(opts);
  });

program
  .command('attest')
  .description('Sign attestations for the current package.')
  .option('--source-repo <url>', 'override source repo URL')
  .option('--commit <sha>', 'override commit SHA')
  .option('--build-command <cmd>', 'override build command')
  .option('--skip-sbom', 'skip SBOM credential')
  .option('--slsa-level <n>', 'SLSA level (1-4)', (v) => parseInt(v, 10) as 1 | 2 | 3 | 4)
  .option('--key-path <path>', 'override key file path')
  .option('--registry <url>', 'sync attestations to an npmvc registry')
  .action(async (opts) => {
    await attestCommand({ cwd: process.cwd(), ...opts });
  });

program
  .command('verify')
  .description('Verify the installed dep tree against the policy.')
  .option('--policy <path>', 'override policy file path')
  .option('--report <path>', 'write JSON report to file')
  .option('--json', 'print machine-readable output')
  .action(async (opts) => {
    const code = await verifyCommand({
      cwd: process.cwd(),
      policyPath: opts.policy,
      reportPath: opts.report,
      json: opts.json,
    });
    process.exit(code);
  });

const wallet = program.command('wallet').description('Manage the publisher key.');
wallet
  .command('export')
  .description('Encrypt and export the key (pipe to a file).')
  .requiredOption('--passphrase <pass>', 'encryption passphrase')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await walletExportCommand(opts);
  });
wallet
  .command('import')
  .description('Decrypt and import a previously exported key.')
  .requiredOption('--passphrase <pass>', 'decryption passphrase')
  .requiredOption('--input <path>', 'path to encrypted key file')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await walletImportCommand(opts);
  });
wallet
  .command('encrypt')
  .description('Encrypt the in-use key file with a passphrase (at-rest protection).')
  .requiredOption('--passphrase <pass>', 'encryption passphrase')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await walletEncryptCommand(opts);
  });
wallet
  .command('decrypt')
  .description('Decrypt the in-use key file (undo `wallet encrypt`).')
  .requiredOption('--passphrase <pass>', 'decryption passphrase')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await walletDecryptCommand(opts);
  });
wallet
  .command('rotate')
  .description('Rotate the publisher key (did:webvh with pre-rotation).')
  .option('--key-path <path>', 'override key file path')
  .option('--registry <url>', 'registry to notify')
  .action(async (opts) => {
    await walletRotateCommand(opts);
  });
wallet
  .command('add-guardian')
  .description('Add a recovery guardian.')
  .requiredOption('--did <did>', 'guardian DID')
  .option('--key-path <path>', 'override key file path')
  .option('--registry <url>', 'registry to verify against')
  .action(async (opts) => {
    await walletAddGuardianCommand(opts);
  });
wallet
  .command('guardians')
  .description('List recovery guardians.')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await walletGuardiansCommand(opts);
  });
wallet
  .command('set-threshold')
  .description('Change the guardian approval threshold.')
  .requiredOption('--threshold <n>', 'new threshold', (v) => parseInt(v, 10))
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await walletSetThresholdCommand(opts);
  });
wallet
  .command('recover')
  .description('Create a recovery request (after key loss).')
  .requiredOption('--old-did <did>', 'your old publisher DID')
  .requiredOption('--guardians <dids>', 'guardian DIDs (comma-separated)')
  .option('--threshold <n>', 'approval threshold', '2')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await walletRecoverCommand(opts);
  });
wallet
  .command('approve-recovery')
  .description('Approve a recovery request (as a guardian).')
  .requiredOption('--request <path>', 'path to recovery-request.json')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await walletApproveRecoveryCommand(opts);
  });
wallet
  .command('apply-recovery')
  .description('Apply recovery after collecting guardian approvals.')
  .requiredOption('--approvals <paths>', 'approval files (comma-separated)')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await walletApplyRecoveryCommand(opts);
  });

const policy = program.command('policy').description('Manage the project policy file.');
policy
  .command('init')
  .option('--force', 'overwrite existing policy')
  .action(async (opts) => {
    await policyInitCommand(process.cwd(), opts.force);
  });
policy.command('show').action(async () => {
  await policyShowCommand(process.cwd());
});

program
  .command('install-hook')
  .description('Add a preinstall hook + default policy to the current project.')
  .option(
    '--preset <name>',
    'policy preset: strict | balanced | permissive',
    'balanced',
  )
  .action(async (opts) => {
    const preset = opts.preset as 'strict' | 'balanced' | 'permissive';
    if (!['strict', 'balanced', 'permissive'].includes(preset)) {
      console.error(`Unknown preset: ${preset}. Use strict | balanced | permissive.`);
      process.exit(1);
    }
    await installHookCommand(process.cwd(), { preset });
  });

const audit = program.command('audit').description('Publish or import AuditCredentials.');
audit
  .command('publish')
  .description('Issue an AuditCredential for a target package.')
  .requiredOption('--target <purl>', 'e.g. pkg:npm/lodash@4.17.21')
  .requiredOption('--scanner <name@version>', 'e.g. socket@2.3.1')
  .requiredOption('--verdict <v>', 'pass | warn | fail')
  .option('--findings <path>', 'findings JSON array')
  .option('--out <path>', 'output path', './audit.jsonld')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await auditPublishCommand({
      target: opts.target,
      scanner: opts.scanner,
      verdict: opts.verdict,
      findingsPath: opts.findings,
      outPath: opts.out,
      keyPath: opts.keyPath,
    });
  });
audit
  .command('import <path>')
  .description('Import a signed audit envelope.')
  .action(async (path: string) => {
    await auditImportCommand({ inPath: path, cwd: process.cwd() });
  });

program
  .command('register')
  .description('Register as an issuer on an npmvc registry.')
  .requiredOption('--name <n>', 'issuer name')
  .option('--registry <url>', 'registry URL', 'https://npmvc.com')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await registerCommand(opts);
  });

const credential = program.command('credential').description('Manage credentials.');
credential
  .command('revoke')
  .description('Revoke a credential on the registry.')
  .requiredOption('--id <id>', 'credential ID (urn:uuid:...)')
  .requiredOption('--cred-def-id <id>', 'credential definition ID')
  .option('--reason <text>', 'revocation reason', 'revoked')
  .option('--registry <url>', 'registry URL', 'https://npmvc.com')
  .option('--key-path <path>', 'override key file path')
  .option('--issuer-name <name>', 'override issuer name')
  .action(async (opts) => {
    await credentialRevokeCommand(opts);
  });
credential
  .command('handover')
  .description('Sign a MaintainerHandoverCredential to transfer a package to a new maintainer.')
  .requiredOption('--package <name>', 'npm package name')
  .requiredOption('--to <did>', 'new maintainer DID')
  .option('--reason <text>', 'reason for handover')
  .option('--key-path <path>', 'override key file path')
  .option('--out <path>', 'output file path', './handover.jsonld')
  .action(async (opts) => {
    await credentialHandoverCommand(opts);
  });

const anchor = program.command('anchor').description('Transparency-log anchoring.');
anchor
  .command('publish')
  .description('Build a Merkle root over issued VCs.')
  .option('--vc-dir <path>', 'directory with .jsonld envelopes', './.npmvc')
  .option('--network <net>', 'network', 'local-only')
  .option('--out <path>', 'output path')
  .option('--key-path <path>', 'override key file path')
  .action(async (opts) => {
    await anchorPublishCommand({
      vcDir: opts.vcDir,
      network: opts.network,
      outPath: opts.out,
      keyPath: opts.keyPath,
    });
  });

program.parseAsync(process.argv).catch((err) => {
  console.error(pc.red((err as Error).message));
  process.exit(1);
});
