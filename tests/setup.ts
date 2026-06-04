import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execSync } from 'node:child_process';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI = join(__dirname, '..', 'dist', 'cli.js');

export function createTempDir(): string {
  return mkdtempSync(join(tmpdir(), 'ajna-test-'));
}

export function cleanupTempDir(dir: string) {
  try { rmSync(dir, { recursive: true, force: true }); } catch {}
}

export function runCli(args: string, opts?: { env?: Record<string, string>; cwd?: string }): string {
  const env = { ...process.env, ...opts?.env };
  return execSync(`node ${CLI} ${args}`, {
    cwd: opts?.cwd ?? process.cwd(),
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
    timeout: 30000,
  }).toString();
}

export function runCliExpectFail(args: string, opts?: { env?: Record<string, string>; cwd?: string }): string {
  try {
    runCli(args, opts);
    throw new Error(`Expected CLI to fail but it succeeded: ${args}`);
  } catch (err: any) {
    if (err.message?.startsWith('Expected CLI to fail')) throw err;
    return err.stderr?.toString() ?? err.stdout?.toString() ?? err.message;
  }
}

export function createTestKey(dir: string): { keyPath: string; did: string } {
  const keyPath = join(dir, 'key.json');
  const output = runCli(`init --key-path ${keyPath} --force`);
  const didMatch = output.match(/did:\s+(did:key:\S+)/);
  return { keyPath, did: didMatch?.[1] ?? '' };
}

export function createTestWebVHKey(dir: string): { keyPath: string; didLogPath: string; did: string } {
  const keyPath = join(dir, 'key.json');
  const output = runCli(`init --method webvh --registry https://test.npmvc.com --key-path ${keyPath} --force`);
  const didMatch = output.match(/did:\s+(did:webvh:\S+)/);
  const didLogPath = join(dir, 'did.jsonl');
  return { keyPath, didLogPath, did: didMatch?.[1] ?? '' };
}

export function createTestPackage(dir: string, name = 'test-pkg', version = '1.0.0'): string {
  const pkgDir = join(dir, 'pkg');
  mkdirSync(pkgDir, { recursive: true });
  writeFileSync(join(pkgDir, 'package.json'), JSON.stringify({ name, version }));
  return pkgDir;
}
