import { promises as fs } from 'node:fs';
import { join } from 'node:path';

export interface PackageJson {
  name: string;
  version: string;
  scripts?: Record<string, string>;
  repository?: string | { type?: string; url?: string };
  [key: string]: unknown;
}

export async function readPackageJson(dir: string): Promise<PackageJson> {
  const raw = await fs.readFile(join(dir, 'package.json'), 'utf8');
  return JSON.parse(raw) as PackageJson;
}

export async function writePackageJson(dir: string, pkg: PackageJson): Promise<void> {
  await fs.writeFile(join(dir, 'package.json'), JSON.stringify(pkg, null, 2) + '\n');
}
