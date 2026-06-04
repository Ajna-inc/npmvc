import { DocNav } from '../doc-nav';

export default function PolicyDocs() {
  return (
    <div>
      <div className="mono" style={{ fontSize: 11, color: 'var(--fg-3)', marginBottom: 16 }}>
        Docs / Reference / Policy configuration
      </div>
      <div className="prose">
        <h1>Policy Configuration</h1>
        <p><code>npmvc-policy.json</code> controls what gets checked and how strictly.</p>

        <h2>Quick start: presets</h2>
        <p>
          Use <code>npmvc install-hook --preset strict|balanced|permissive</code> to
          generate a policy. The fields below are documented for hand-tuning.
        </p>

        <h2>Full schema</h2>
        <pre><code>{`{
  "enforcement": "block | warn | off",
  "transitive": true,
  "minAge": "7d",
  "perPackage": { "left-pad": "30d" },
  "unattested": "warn | block | allow",
  "unattestedMinAge": "30d",
  "trustedIssuers": ["https://npmvc.com/trust-root.json", "did:key:z6Mk..."],
  "trustedAuditIssuers": ["did:key:z6MkSCANNER..."],
  "auditMaxAge": "180d",
  "attestationSources": ["local", "registry"],
  "requireAuditWithin": "90d",
  "registry": "https://npmvc.com",
  "allowPrivateRegistry": false,
  "publisherContinuity": {
    "required": true,
    "onUnauthorizedChange": "block | warn",
    "pinned": { "express": "did:key:z6Mk..." }
  },
  "revocation": {
    "required": true,
    "checkVia": "webvh | none",
    "registryUrl": "https://npmvc.com",
    "maxCacheAge": "10m"
  },
  "waivers": [{
    "package": "legacy-dep",
    "versionRange": "*",
    "reason": "reviewed manually",
    "expiresAt": "2027-01-01"
  }],
  "lifecycleScripts": {
    "postInstall": "forbidden | whitelisted | allowed",
    "whitelist": ["esbuild", "sharp"]
  },
  "licenses": {
    "allowed": ["MIT", "Apache-2.0", "ISC"],
    "denied": ["AGPL-3.0", "SSPL-1.0"]
  }
}`}</code></pre>

        <h2>enforcement</h2>
        <p>
          <code>block</code> (default) — exit non-zero on any failure, so
          <code>npm install</code> aborts. <code>warn</code> — report
          but allow. <code>off</code> — skip checks entirely.
        </p>

        <h2>minAge</h2>
        <p>Reject versions published less than this duration ago. Formats: <code>7d</code>, <code>24h</code>, <code>30m</code>, <code>1y</code>. Falls back to a verified PublishTimestampCredential when the public npm registry can&apos;t be reached.</p>

        <h2>unattested</h2>
        <p>Packages with no attestation bundle. <code>allow</code> accepts silently; <code>warn</code> logs (default); <code>block</code> fails. Block is only practical when every dep is attested.</p>

        <h2>trustedIssuers</h2>
        <p>Allowlist of DIDs that may sign Provenance / SBOM / Lifecycle credentials. Entries beginning with <code>https://</code> are treated as signed trust-root URLs: the fetched document must carry an Ed25519 signature from the pinned root DID before its issuers are added.</p>

        <h2>trustedAuditIssuers + auditMaxAge</h2>
        <p>Audit credentials count toward coverage only if their issuer DID is in <code>trustedAuditIssuers</code> (empty = accept any) and they&apos;re no older than <code>auditMaxAge</code>.</p>

        <h2>attestationSources</h2>
        <p>Where to look up envelopes, in order. <code>local</code> reads <code>node_modules/&lt;pkg&gt;/.npmvc/attestations.jsonld</code>; <code>registry</code> fetches from <code>policy.registry</code>. Pre-install needs <code>registry</code> because node_modules doesn&apos;t exist yet.</p>

        <h2>publisherContinuity</h2>
        <p>Detect when a package&apos;s publisher DID changes. <code>pinned</code> maps package names to expected DIDs. did:webvh DIDs sharing the same SCID prefix count as the same identity (legitimate key rotation is allowed).</p>

        <h2>revocation</h2>
        <p>When <code>required</code>, the engine fetches the registry&apos;s revoked-credential list once per evaluation and refuses any envelope whose credential ID is on it.</p>

        <h2>allowPrivateRegistry</h2>
        <p>By default, <code>policy.registry</code> URLs must be <code>https://</code> and not point at private IPs / metadata endpoints. Self-hosted setups flip this to <code>true</code>.</p>

        <h2>waivers</h2>
        <p>Explicit exceptions for reviewed packages. Downgrades failures to warnings. Supports <code>expiresAt</code>.</p>

        <h2>lifecycleScripts</h2>
        <p><code>forbidden</code> — fail on any install script. <code>whitelisted</code> — allow named packages. <code>allowed</code> — no restriction.</p>

        <h2>licenses</h2>
        <p>SPDX license filtering. <code>allowed</code> is a whitelist; <code>denied</code> is a blacklist.</p>
      </div>
      <DocNav current="/docs/policy" />
    </div>
  );
}
