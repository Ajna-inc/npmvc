# Security policy

## Reporting vulnerabilities

Please email security issues to **vinay@ajna.inc** rather than opening
a public issue. We will acknowledge within 72 hours and aim to
publish a fix within 14 days for High/Critical issues.

## Trust root

`@ajna-inc/npmvc` ships a hardcoded pinned trust-root DID
(`TRUSTED_ROOT_DID`) in `src/policy/trust-root.ts`. Any
`trust-root.json` document downloaded from a URL in
`policy.trustedIssuers` MUST carry an Ed25519 signature from this DID
before the engine extends its allowlist with the listed issuers.

The current pinned root is:

```
did:key:z6MkhJ5YBSdBLHHJbji45kiJnRdLUDPuTVi7dP84MjSuEuco
```

### Known limitation

Today the same key signs:

- the community trust root
- every `@ajna-inc/npmvc` package release
- this repo's own attestations

That is a single point of failure. A separate, cold-storage root key
distinct from the day-to-day publisher key is on the roadmap. Until
that lands, the entire ecosystem's integrity is bounded by the
operational security of one developer machine.

### Rotating the root

1. Generate a new Ed25519 key with `npmvc init --key-path
   ./new-root.json --encrypt --passphrase '...'`.
2. Update `BUILTIN_TRUSTED_ROOT_DID` in
   `src/policy/trust-root.ts` to the new DID.
3. Cut a new CLI release (minor bump). Every consumer who upgrades
   picks up the new pin.
4. Sign and upload a new `trust-root.json` with the new root key.
5. The old root's signature is no longer accepted on any consumer
   running the new CLI. Plan a transition window — older CLIs will
   only trust the old root.

Consumers running self-hosted infrastructure can override the pin via
`NPMVC_TRUSTED_ROOT_DID` (env var, read at runtime).

## Key storage

`npmvc init` writes the wallet key to `~/.npmvc/wallet/key.json` at
mode 0600. By default the private seed is plaintext, protected only
by POSIX user-ownership. Use `--encrypt` (or `npmvc wallet encrypt`)
for AES-256-GCM at-rest encryption, with the passphrase passed via
`NPMVC_KEY_PASSPHRASE`.

Tokens for the npmvc registry (`~/.npmvc/registry-tokens/`) are
machine-key-encrypted by default in 0.4.x+. The machine key lives at
`~/.npmvc/.machine-key` (mode 0600). Anyone with the user's UID can
read it; encryption protects against backup leaks and accidental
commits, not against a same-machine compromise.

## Threat model — what npmvc DOES protect against

- An attacker swaps the npm tarball after publish but before consumer
  install (tarball content digest verification, see
  `src/bundle/digest.ts`).
- An attacker compromises a publisher's npm credentials and pushes a
  trojan version. If the publisher's DID is pinned (or the
  `publisher` field is set in `package.json`), the new envelope is
  signed by a different DID and `publisherContinuity` rejects it.
- A publisher rotates their key, then revokes the old credential.
  Consumers with `policy.revocation.required` refuse the revoked
  credential within `maxCacheAge`.
- A drive-by malware version published 6 hours ago: blocked by
  `minAge`.

## Threat model — what npmvc DOES NOT protect against

- The pinned trust-root key being compromised — see "Known
  limitation" above.
- A publisher attesting malware. Signatures only attest that the
  publisher signed; the content's safety is separate.
- An attacker with same-UID access to the user's machine (can read
  plaintext keys, machine key, etc.).
- A compromised CI runner exporting `NPMVC_KEY_PASSPHRASE` to an
  attacker-controlled service.
- A registry that selectively serves attestations / revocations to
  different consumers. Mitigated by `requireChainAnchor` (roadmap)
  via Merkle anchoring.

## SSRF

`policy.trustedIssuers` and `policy.registry` are user-controlled.
The verifier applies SSRF guards (`src/util/url.ts`) to refuse
outbound fetches to private IPs / cloud metadata endpoints /
non-HTTPS hosts. Self-hosted setups can opt in to private registries
via `policy.allowPrivateRegistry: true`; this exemption applies only
to `policy.registry`-derived calls, NOT to `policy.trustedIssuers`
URLs (which can be set by a malicious policy file committed to a
repo).

## Bypass

There is no env-var bypass for the install-time verification in 0.4.1+
(`NPMVC_SKIP=1` was removed). To temporarily skip verification, the
operator must edit `package.json#scripts.preinstall` directly.
