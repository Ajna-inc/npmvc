import pc from 'picocolors';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { readPackageJson, writePackageJson } from '../util/pkg.js';
import { savePolicy } from '../policy/io.js';
import { policyForPreset, type PresetName } from '../policy/defaults.js';

/**
 * Install the `preinstall` hook + a default policy.
 *
 *   • Detects pnpm / yarn workspaces and lerna/nx monorepos; installs
 *     the hook once at the root rather than per-package.
 *   • No env-var kill switch. If a user needs to disable verification
 *     they must edit `package.json#scripts.preinstall` directly. An
 *     unauthenticated `NPMVC_SKIP=1` would let any process or `.env`
 *     leak disable the entire defense, so we deliberately removed it.
 */
export interface InstallHookOptions {
  preset?: PresetName;
}

const PRESET_BLURB: Record<PresetName, string> = {
  strict: 'block on failure AND on unattested deps; require revocation + audit credentials',
  balanced: 'block on failure (bad signature, tampered bytes, revoked); warn on unattested',
  permissive: 'warn-only — never blocks an install (legacy 0.4.x behavior)',
};

export async function installHookCommand(
  cwd: string,
  opts: InstallHookOptions = {},
): Promise<void> {
  const preset: PresetName = opts.preset ?? 'balanced';
  const policy = policyForPreset(preset);

  const root = detectMonorepoRoot(cwd) ?? cwd;
  if (root !== cwd) {
    console.log(pc.dim(`detected monorepo; installing hook at root: ${root}`));
  }

  const pkg = await readPackageJson(root);
  pkg.scripts ??= {};

  detectPackageManager(root); // surface package-manager hint to logs below if needed
  // The hook must survive fresh installs where npmvc isn't on PATH yet
  // (devDep not extracted, no global install). We check both locations
  // and silently no-op if neither is reachable. Failing hard would
  // brick legitimate first installs, which is worse than soft-skipping
  // — once npmvc is actually installed, every subsequent install runs
  // the verifier.
  const hook =
    'node -e "let p=null;try{p=require.resolve(\'@ajna-inc/npmvc/dist/cli.js\')}catch{}; ' +
    'if(p){require(\'child_process\').spawnSync(process.execPath,[p,\'verify\'],{stdio:\'inherit\'}).status&&process.exit(1)} ' +
    'else{console.warn(\'npmvc: not installed yet; verify skipped\')}"';

  const existing = pkg.scripts.preinstall;
  if (existing && (existing.includes('npmvc') || existing.includes('@ajna-inc/npmvc'))) {
    console.log(pc.yellow('preinstall hook already installed.'));
  } else {
    pkg.scripts.preinstall = existing ? `${existing} && ${hook}` : hook;
    await writePackageJson(root, pkg);
    console.log(pc.green(`✓ added preinstall hook`));
  }

  const policyPath = join(root, 'npmvc-policy.json');
  if (!existsSync(policyPath)) {
    await savePolicy(root, policy);
    console.log(pc.green(`✓ wrote npmvc-policy.json (preset: ${preset})`));
  } else {
    console.log(pc.dim('npmvc-policy.json already present; left untouched.'));
  }

  console.log();
  console.log(pc.bold(`Preset: ${preset}`));
  console.log(`  ${PRESET_BLURB[preset]}`);
  console.log();
  console.log(pc.bold('What happens next:'));
  console.log('  • Every `npm install` now runs `npmvc verify` first.');
  if (preset === 'permissive') {
    console.log('  • Enforcement is "warn" — nothing is blocked. Flip to --preset balanced or strict when ready.');
  } else if (preset === 'balanced') {
    console.log('  • Bad signatures, tampered bytes, and revoked credentials are blocked.');
    console.log('  • Unattested deps warn but install — most of npm is still unattested.');
  } else {
    console.log('  • Strict mode blocks anything that isn\'t fully attested. CI must have npmvc installed.');
  }
  console.log('  • There is no env-var bypass; edit package.json#scripts.preinstall to skip.');
}

/**
 * Detect which package manager is in use by checking lockfiles + env.
 */
function detectPackageManager(cwd: string): 'npm' | 'pnpm' | 'yarn' {
  // Check environment first (set by the package manager itself)
  const ua = process.env.npm_config_user_agent ?? '';
  if (ua.startsWith('pnpm/')) return 'pnpm';
  if (ua.startsWith('yarn/')) return 'yarn';

  // Check lockfiles
  if (existsSync(join(cwd, 'pnpm-lock.yaml'))) return 'pnpm';
  if (existsSync(join(cwd, 'yarn.lock'))) return 'yarn';
  if (existsSync(join(cwd, 'pnpm-workspace.yaml'))) return 'pnpm';

  return 'npm';
}

/**
 * Walks up from `cwd` looking for a monorepo root marker. Returns null
 * if the current directory is already the root (or not inside a
 * monorepo).
 */
function detectMonorepoRoot(cwd: string): string | null {
  let dir = cwd;
  while (true) {
    const candidates = [
      join(dir, 'pnpm-workspace.yaml'),
      join(dir, 'lerna.json'),
      join(dir, 'nx.json'),
    ];
    if (candidates.some(existsSync)) {
      return dir === cwd ? null : dir;
    }
    // Check yarn / npm workspaces via package.json
    try {
      const pkgPath = join(dir, 'package.json');
      if (existsSync(pkgPath)) {
        // lazy read to avoid import loop overhead
        // eslint-disable-next-line @typescript-eslint/no-var-requires, @typescript-eslint/no-require-imports
        const pkg = JSON.parse(require('node:fs').readFileSync(pkgPath, 'utf8'));
        if (pkg?.workspaces) return dir === cwd ? null : dir;
      }
    } catch {
      // ignore
    }
    const parent = join(dir, '..');
    if (parent === dir) return null;
    dir = parent;
  }
}
