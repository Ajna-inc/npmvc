import { z } from 'zod';

/**
 * Policy schema. Persisted at `npmvc-policy.json` in the consumer repo.
 * Designed to be obvious at a glance — one file, zero inheritance.
 */
export const PolicySchema = z
  .object({
    $schema: z.string().optional(),
    /** What to do on violation: pretend, report, warn, or block. */
    enforcement: z.enum(['off', 'warn', 'block']).default('warn'),
    /** How to handle transitive deps (entire lockfile tree). */
    transitive: z.boolean().default(true),
    /** Minimum age for any package version (ISO-8601 duration-ish: "7d", "24h"). */
    minAge: z.string().default('7d'),
    /** Per-package minAge overrides (higher precedence). */
    perPackage: z.record(z.string()).default({}),
    /** Policy for packages with no attestations at all. */
    unattested: z.enum(['block', 'warn', 'allow']).default('warn'),
    /** If unattested=warn, also require minAge >= `unattestedMinAge`. */
    unattestedMinAge: z.string().default('30d'),
    /** DIDs (or trust-root URLs) of accepted issuers. Empty = accept any valid signature. */
    trustedIssuers: z.array(z.string()).default([]),
    /**
     * Audit-credential issuer allowlist. Empty = accept any audit whose
     * signature verifies (today's behavior). Non-empty = only audits
     * signed by a DID on this list count toward coverage.
     */
    trustedAuditIssuers: z.array(z.string()).default([]),
    /**
     * Maximum age of an audit credential before it's reported as
     * `auditExpired`. Distinct from `requireAuditWithin`, which only
     * applies to direct deps: this rule kicks for every audit consumed,
     * so stale audits in `.npmvc/audits/` stop silently passing.
     */
    auditMaxAge: z.string().default('180d'),
    /**
     * Where to look for attestation envelopes, in order. `local` reads
     * `.npmvc/attestations.jsonld` from the installed package. `registry`
     * fetches from the npmvc HTTP registry — necessary at preinstall
     * time because node_modules/ doesn't exist yet.
     */
    attestationSources: z.array(z.enum(['local', 'registry'])).default(['local', 'registry']),
    /** Require an AuditCredential no older than this age for direct deps. */
    requireAuditWithin: z.string().optional(),
    /**
     * Refuse to trust a VC unless it's listed in a chain-anchored
     * Merkle tree. Requires consumers to fetch the latest anchor
     * record for the issuer.
     */
    requireChainAnchor: z.boolean().default(false),
    /**
     * Require a ZkAuditCredential whose predicate evaluates true.
     * When the AnonCreds FFI is unavailable, evaluation is treated
     * as 'warn' rather than fail.
     */
    requireZkAuditPredicate: z
      .object({
        attr: z.string(),
        op: z.enum(['<', '<=', '>', '>=']),
        value: z.number(),
      })
      .optional(),
    /** npmvc registry URL for remote attestation lookups + revocation checks. */
    registry: z.string().default('https://npmvc.com'),
    /**
     * Opt-in to allow `policy.registry` to be an http:// URL or a
     * private-network host. Default false enforces SSRF-style guards
     * on every outbound fetch. Self-hosted setups (internal mirrors,
     * dev environments) flip this to true.
     */
    allowPrivateRegistry: z.boolean().default(false),
    /** Publisher continuity — detect unauthorized DID changes across versions. */
    publisherContinuity: z
      .object({
        required: z.boolean().default(true),
        onUnauthorizedChange: z.enum(['block', 'warn']).default('warn'),
        pinned: z.record(z.string()).default({}),
      })
      .default({ required: true, onUnauthorizedChange: 'warn', pinned: {} }),
    /** On-chain / did:webvh revocation checking. */
    revocation: z
      .object({
        required: z.boolean().default(false),
        checkVia: z.enum(['webvh', 'none']).default('webvh'),
        registryUrl: z.string().default('https://npmvc.com'),
        maxCacheAge: z.string().default('10m'),
      })
      .default({
        required: false,
        checkVia: 'webvh',
        registryUrl: 'https://npmvc.com',
        maxCacheAge: '10m',
      }),
    /** Packages we know about and explicitly waive (for legacy deps). */
    waivers: z
      .array(
        z.object({
          package: z.string(),
          versionRange: z.string().default('*'),
          reason: z.string(),
          expiresAt: z.string().optional(),
        }),
      )
      .default([]),
    /** Block install if any package declares a postinstall script, unless in the whitelist. */
    lifecycleScripts: z
      .object({
        postInstall: z.enum(['forbidden', 'whitelisted', 'allowed']).default('whitelisted'),
        whitelist: z.array(z.string()).default([]),
      })
      .default({ postInstall: 'whitelisted', whitelist: [] }),
    /** SPDX license policy. */
    licenses: z
      .object({
        allowed: z.array(z.string()).default([]),
        denied: z.array(z.string()).default([]),
      })
      .default({ allowed: [], denied: [] }),
  })
  .strict();

export type Policy = z.infer<typeof PolicySchema>;
