import { DocNav } from '../doc-nav';

export default function ConsumerDocs() {
  return (
    <div>
      <div className="mono" style={{ fontSize: 11, color: 'var(--fg-3)', marginBottom: 16 }}>
        Docs / Getting Started / Consumer setup
      </div>
      <div className="prose">
        <h1>Consumer Setup</h1>
        <p>Verify your npm dependencies in 2 minutes.</p>

        <h2>1. Install npmvc</h2>
        <pre><code>{`# Install globally (recommended)
npm install -g @ajna-inc/npmvc

# Or as a dev dependency
npm install -D @ajna-inc/npmvc
# pnpm add -D @ajna-inc/npmvc
# yarn add -D @ajna-inc/npmvc`}</code></pre>

        <h2>2. Set up the verification hook</h2>
        <pre><code>{`# Default — block on explicit failures, warn on unattested deps
npmvc install-hook

# Or:
npmvc install-hook --preset strict       # block on unattested too
npmvc install-hook --preset permissive   # warn-only (legacy 0.4.x behavior)`}</code></pre>
        <p>
          This adds a <code>preinstall</code> hook to your <code>package.json</code> and
          writes <code>npmvc-policy.json</code>. Every subsequent <code>npm install</code> runs
          verification automatically. Works with npm, pnpm, and yarn.
        </p>

        <h2>What gets checked</h2>
        <ul>
          <li><strong>Signatures</strong> — every attestation is verified against the publisher&apos;s DID</li>
          <li><strong>Tarball digest</strong> — installed bytes are hashed and compared to the signed claim</li>
          <li><strong>Revocation</strong> — credentials on the registry&apos;s revocation list are refused</li>
          <li><strong>Age</strong> — versions younger than <code>minAge</code> (default 7 days) are flagged</li>
          <li><strong>Publisher continuity</strong> — DID changes across versions block (did:webvh rotations allowed via SCID)</li>
          <li><strong>Trust root</strong> — <code>trustedIssuers</code> URL is fetched and its Ed25519 signature verified against the pinned root DID</li>
          <li><strong>Lifecycle scripts</strong> — <code>postinstall</code> scripts flagged unless whitelisted</li>
          <li><strong>Transitive deps</strong> — the entire lockfile tree is walked</li>
          <li><strong>Audit credentials</strong> — only DIDs in <code>trustedAuditIssuers</code> (when set) count; credentials older than <code>auditMaxAge</code> are rejected</li>
        </ul>

        <h2>Preset behavior</h2>
        <table>
          <thead><tr><th>Preset</th><th>Bad sig</th><th>Tampered bytes</th><th>Revoked</th><th>Unattested</th></tr></thead>
          <tbody>
            <tr><td>strict</td><td>block</td><td>block</td><td>block</td><td><strong>block</strong></td></tr>
            <tr><td>balanced (default)</td><td>block</td><td>block</td><td>block</td><td>warn</td></tr>
            <tr><td>permissive</td><td>warn</td><td>warn</td><td>warn</td><td>warn</td></tr>
          </tbody>
        </table>

        <h2>Verify manually</h2>
        <pre><code>{`npmvc verify
npmvc verify --json
npmvc verify --report report.json`}</code></pre>

        <h2>Skip temporarily</h2>
        <p>
          There is no env-var bypass. To temporarily disable verification,
          edit <code>package.json#scripts.preinstall</code> directly (e.g.
          comment it out for the affected install).
        </p>
      </div>
      <DocNav current="/docs/consumer" />
    </div>
  );
}
