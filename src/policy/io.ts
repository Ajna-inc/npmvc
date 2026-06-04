import { promises as fs } from 'node:fs';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { DEFAULT_POLICY } from './defaults.js';
import { PolicySchema, type Policy } from './types.js';

export const POLICY_FILENAME = 'npmvc-policy.json';

export async function loadPolicy(cwd: string, customPath?: string): Promise<Policy> {
  const path = customPath ?? join(cwd, POLICY_FILENAME);
  if (!existsSync(path)) return DEFAULT_POLICY;
  const raw = await fs.readFile(path, 'utf8');
  const parsed = JSON.parse(raw);
  return PolicySchema.parse(parsed);
}

export async function savePolicy(cwd: string, policy: Policy): Promise<string> {
  const path = join(cwd, POLICY_FILENAME);
  await fs.writeFile(
    path,
    JSON.stringify(
      {
        $schema: 'https://npmvc.com/schemas/policy/v1',
        ...policy,
      },
      null,
      2,
    ),
  );
  return path;
}
