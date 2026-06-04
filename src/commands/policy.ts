import pc from 'picocolors';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { DEFAULT_POLICY } from '../policy/defaults.js';
import { loadPolicy, savePolicy, POLICY_FILENAME } from '../policy/io.js';

export async function policyInitCommand(cwd: string, force = false): Promise<void> {
  const path = join(cwd, POLICY_FILENAME);
  if (existsSync(path) && !force) {
    console.log(pc.yellow(`${POLICY_FILENAME} already exists. Use --force to overwrite.`));
    return;
  }
  await savePolicy(cwd, DEFAULT_POLICY);
  console.log(pc.green(`✓ wrote ${POLICY_FILENAME}`));
  console.log(pc.dim('Edit it to:'));
  console.log(pc.dim('  • flip enforcement from "warn" → "block" when ready'));
  console.log(pc.dim('  • tighten minAge (e.g. "30d" for production)'));
  console.log(pc.dim('  • add trusted issuers beyond the community trust root'));
}

export async function policyShowCommand(cwd: string): Promise<void> {
  const policy = await loadPolicy(cwd);
  console.log(JSON.stringify(policy, null, 2));
}
