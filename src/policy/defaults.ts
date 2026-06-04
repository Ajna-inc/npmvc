import type { Policy } from './types.js';

/**
 * Default policy shipped by `npmvc install-hook` without `--preset`.
 *
 * The default ("balanced") preset blocks any package that fails an
 * explicit check (bad signature, tarball-digest mismatch, revoked
 * credential, publisher-DID switch) but only WARNS for packages that
 * are simply not yet attested — since most of npm hasn't adopted
 * supply-chain attestations yet, blocking unattested by default would
 * brick every install.
 *
 * Use `npmvc install-hook --preset strict` for the "block everything
 * suspicious, including unattested" behavior, or `--preset permissive`
 * for the legacy 0.4.x warn-only behavior.
 */
export const DEFAULT_POLICY: Policy = {
  enforcement: 'block',
  transitive: true,
  minAge: '7d',
  perPackage: {},
  unattested: 'warn',
  unattestedMinAge: '30d',
  trustedIssuers: ['https://npmvc.com/trust-root.json'],
  trustedAuditIssuers: [],
  auditMaxAge: '180d',
  attestationSources: ['local', 'registry'],
  requireAuditWithin: undefined,
  requireChainAnchor: false,
  requireZkAuditPredicate: undefined,
  registry: 'https://npmvc.com',
  allowPrivateRegistry: false,
  publisherContinuity: { required: true, onUnauthorizedChange: 'block' as const, pinned: {} },
  revocation: {
    required: true,
    checkVia: 'webvh',
    registryUrl: 'https://npmvc.com',
    maxCacheAge: '10m',
  },
  waivers: [],
  lifecycleScripts: { postInstall: 'whitelisted', whitelist: [] },
  licenses: { allowed: [], denied: [] },
};

/**
 * Preset policies selectable via `npmvc install-hook --preset <name>`.
 * The CLI writes the resulting object to `npmvc-policy.json`.
 */
export type PresetName = 'strict' | 'balanced' | 'permissive';

export function policyForPreset(preset: PresetName): Policy {
  switch (preset) {
    case 'strict':
      // Block everything suspicious, including unattested deps. Right
      // for orgs where every internal package is attested.
      return {
        ...DEFAULT_POLICY,
        enforcement: 'block',
        unattested: 'block',
        revocation: { ...DEFAULT_POLICY.revocation, required: true },
        requireAuditWithin: '90d',
      };
    case 'balanced':
      // Default. Block explicit failures, warn on unattested.
      return DEFAULT_POLICY;
    case 'permissive':
      // Warn-only. Equivalent to pre-0.5 behavior — never blocks.
      return {
        ...DEFAULT_POLICY,
        enforcement: 'warn',
        unattested: 'warn',
        revocation: { ...DEFAULT_POLICY.revocation, required: false },
        publisherContinuity: {
          ...DEFAULT_POLICY.publisherContinuity,
          onUnauthorizedChange: 'warn',
        },
      };
  }
}
