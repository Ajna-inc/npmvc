import pc from 'picocolors';
import { promises as fs } from 'node:fs';
import { detectLockfile } from '../lockfile/detect.js';
import { evaluatePolicy, type PolicyReport } from '../policy/engine.js';
import { loadPolicy } from '../policy/io.js';
import { NpmRegistryHttp } from '../registry/npm.js';

export interface VerifyOptions {
  cwd: string;
  policyPath?: string;
  reportPath?: string;
  json?: boolean;
}

export async function verifyCommand(opts: VerifyOptions): Promise<number> {
  const policy = await loadPolicy(opts.cwd, opts.policyPath);
  const lockfile = await detectLockfile(opts.cwd);
  const registry = new NpmRegistryHttp();

  const report = await evaluatePolicy({
    projectDir: opts.cwd,
    policy,
    lockfile,
    registry,
  });

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printHumanReport(report);
  }

  if (opts.reportPath) {
    await fs.writeFile(opts.reportPath, JSON.stringify(report, null, 2));
    console.log(pc.dim(`report written to ${opts.reportPath}`));
  }

  return report.decision === 'block' ? 1 : 0;
}

function printHumanReport(report: PolicyReport): void {
  const { summary, decision, policy } = report;
  const title = `npmvc verify  [enforcement=${policy.enforcement}]`;
  console.log(pc.bold(title));
  console.log(
    `  ${pc.green(`${summary.ok} ok`)}  ` +
      `${pc.yellow(`${summary.warn} warn`)}  ` +
      `${pc.red(`${summary.fail} fail`)}  ` +
      pc.dim(`(${summary.unattested} unattested of ${summary.total} total)`),
  );
  console.log();

  const problems = report.packages.filter((p) =>
    p.findings.some((f) => f.level !== 'ok'),
  );
  if (problems.length === 0) {
    console.log(pc.green('✓ all packages satisfy policy'));
  } else {
    for (const pkg of problems) {
      const header = `${pkg.direct ? pc.bold(pkg.name) : pkg.name}@${pkg.version}`;
      console.log(header + pc.dim(`  ${pkg.path.join(' > ')}`));
      for (const f of pkg.findings) {
        if (f.level === 'ok') continue;
        const color = f.level === 'fail' ? pc.red : pc.yellow;
        console.log(`  ${color(`• [${f.rule}]`)} ${f.message}`);
      }
    }
  }

  console.log();
  if (decision === 'block') {
    console.log(pc.red(pc.bold('✗ install blocked by policy')));
  } else if (summary.fail > 0) {
    console.log(pc.yellow('△ failures present (enforcement=warn, not blocking)'));
  } else {
    console.log(pc.green('✓ install allowed'));
  }
}
