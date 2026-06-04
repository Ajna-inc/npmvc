# npmvc-web

Next.js application for **npmvc.com** — the public registry for
attestations and revocations consumed by the `@ajna-inc/npmvc` CLI.

## What it serves

- `/api/vcs/<purl>` — attestation envelopes per package
- `/api/revoked-credentials` — flat list of revoked credential IDs
- `/trust-root.json` — signed community trust root (DIDs allowed to issue
  Provenance / SBOM / Lifecycle credentials)
- `/api/issuers/<name>/...` — issuer DIDs, did:webvh logs, resources
- `/explore`, `/pkg/<name>`, `/issuer/<name>` — UI

## Local dev

```bash
cd packages/npmvc-web
npm install
npm run dev    # http://localhost:3000
```

Without `BLOB_READ_WRITE_TOKEN` set, storage falls back to local
filesystem under `.data/`.

## Deploy

Deployed to Vercel. Production storage is Vercel Blob.

```bash
vercel --prod
```

## Sign and upload the trust root

```bash
vercel env pull .env.production.local
set -a && source .env.production.local && set +a
npx tsx scripts/sign-trust-root.ts
```

Uses `~/.npmvc/wallet/key.json` (or `NPMVC_ROOT_KEY` env) to sign,
then uploads to blob storage at `npmvc/trust-root.json` and
`npmvc/trust-root.lkg.json`.

The DID that signs must match the CLI's `TRUSTED_ROOT_DID` constant
(see [SECURITY.md](../../SECURITY.md)).
