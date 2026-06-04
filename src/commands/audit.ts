import pc from 'picocolors';
import { promises as fs } from 'node:fs';
import { existsSync } from 'node:fs';
import { basename, extname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { defaultKeyPath } from '../wallet/factory.js';
import { LocalKeyStore } from '../wallet/local.js';
import { issueAudit } from '../credentials/issue.js';
import type { AuditSubject, ResourceDescriptor } from '../credentials/types.js';

/**
 * Auditor-side and consumer-side audit credential tools.
 *
 * `publish` — third-party scanner signs an AuditCredential for a
 *             specific package version, emits a standalone DSSE envelope
 *             file that can be distributed via any channel.
 * `import`  — consumer drops an envelope file into `.npmvc/audits/` where
 *             the policy engine picks it up at verify time.
 */

export interface AuditPublishOptions {
  /** PURL-style target, e.g. "pkg:npm/lodash@4.17.21". */
  target: string;
  /** Scanner identifier with version, e.g. "socket@2.3.1". */
  scanner: string;
  /** Verdict across findings. */
  verdict: 'pass' | 'warn' | 'fail';
  /** Path to findings JSON (array of finding objects). */
  findingsPath?: string;
  /** Output path for the signed envelope. */
  outPath: string;
  /** Optional override for the keystore key file. */
  keyPath?: string;
  /** Override scannedAt (ISO-8601); defaults to now. */
  scannedAt?: string;
}

export async function auditPublishCommand(opts: AuditPublishOptions): Promise<void> {
  const keystore = new LocalKeyStore(opts.keyPath ?? defaultKeyPath());
  const key = await keystore.currentKey();
  const parsed = parsePurl(opts.target);
  if (!parsed) throw new Error(`Invalid PURL target: ${opts.target} (expected pkg:npm/<name>@<version>)`);

  const findings = opts.findingsPath ? await loadFindings(opts.findingsPath) : [];
  const scanner = parseScanner(opts.scanner);
  const tarball: ResourceDescriptor = {
    name: parsed.name,
    version: parsed.version,
    digest: {},
  };

  const subject: AuditSubject = {
    id: opts.target,
    tarball,
    scanner,
    verdict: opts.verdict,
    findings,
    scannedAt: opts.scannedAt ?? new Date().toISOString(),
  };

  const result = await issueAudit(keystore, subject);
  await fs.writeFile(opts.outPath, JSON.stringify(result.envelope, null, 2));

  console.log(pc.green(`✓ published audit for ${opts.target}`));
  console.log(`  issuer:   ${key.did}`);
  console.log(`  verdict:  ${opts.verdict}`);
  console.log(`  findings: ${findings.length}`);
  console.log(`  envelope: ${opts.outPath}`);
  console.log();
  console.log(pc.dim('Distribute this file to consumers. They import with:'));
  console.log(pc.dim(`  npmvc audit import ${opts.outPath}`));
}

export interface AuditImportOptions {
  /** Source envelope file. */
  inPath: string;
  /** Project directory (default cwd). */
  cwd: string;
}

export async function auditImportCommand(opts: AuditImportOptions): Promise<void> {
  if (!existsSync(opts.inPath)) throw new Error(`No such file: ${opts.inPath}`);
  const dest = join(opts.cwd, '.npmvc', 'audits');
  await fs.mkdir(dest, { recursive: true });

  const raw = await fs.readFile(opts.inPath);
  const sha8 = createHash('sha256').update(raw).digest('hex').slice(0, 8);
  const base = basename(opts.inPath).replace(extname(opts.inPath), '');
  const outName = `${base}-${sha8}.jsonld`;
  const outPath = join(dest, outName);
  await fs.writeFile(outPath, raw);

  console.log(pc.green(`✓ imported audit envelope`));
  console.log(`  to: ${outPath}`);
  console.log(pc.dim('Re-run `npmvc verify` to apply the new audit to policy evaluation.'));
}

function parsePurl(purl: string): { name: string; version: string } | null {
  // pkg:npm/<maybe-scoped-name>@<version>
  const m = purl.match(/^pkg:npm\/(@?[^@]+)@(.+)$/);
  if (!m || !m[1] || !m[2]) return null;
  return { name: m[1], version: m[2] };
}

function parseScanner(input: string): { name: string; version: string } {
  const at = input.lastIndexOf('@');
  if (at <= 0) return { name: input, version: 'unknown' };
  return { name: input.slice(0, at), version: input.slice(at + 1) };
}

async function loadFindings(path: string): Promise<AuditSubject['findings']> {
  const raw = await fs.readFile(path, 'utf8');
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed)) {
    throw new Error(`findings file must be a JSON array at ${path}`);
  }
  return parsed as AuditSubject['findings'];
}
