import { DocNav } from '../doc-nav';

export default function APIDocs() {
  return (
    <div>
      <div className="mono" style={{ fontSize: 11, color: 'var(--fg-3)', marginBottom: 16 }}>
        Docs / Reference / REST API
      </div>
      <div className="prose">
        <h1>API Reference</h1>
        <p>npmvc.com REST API for publishers and consumers.</p>

        <h2>Authentication</h2>
        <p>Write operations require a Bearer token issued during registration. Read operations are public.</p>
        <pre><code>Authorization: Bearer &lt;token&gt;</code></pre>

        <h2>POST /api/register-issuer</h2>
        <p>Register as a publisher. No auth required.</p>
        <pre><code>{`curl -X POST https://npmvc.com/api/register-issuer \\
  -H 'content-type: application/json' \\
  -d '{"name":"my-company","publicKey":"z6Mk...","didLog":"{...}"}'

→ { "did": "did:webvh:...", "token": "eyJ..." }`}</code></pre>

        <h2>GET /api/issuers/[name]/did.jsonl</h2>
        <p>Fetch an issuer&apos;s DID log (JSON Lines, hash-chained).</p>

        <h2>PUT /api/issuers/[name]/resources/[id]</h2>
        <p>Upload an Attested Resource. Auth required.</p>

        <h2>GET /api/issuers/[name]/resources/[id]</h2>
        <p>Fetch an Attested Resource by content-addressable ID.</p>

        <h2>POST /api/vcs/[purl]</h2>
        <p>Upload an attestation envelope. Auth required.</p>

        <h2>GET /api/vcs/[purl]</h2>
        <p>Fetch attestation envelopes for a package version. Returns an array.</p>

        <h2>GET /api/resolve/[did]</h2>
        <p>Resolve a <code>did:webvh</code> identifier. Returns the latest DID document.</p>

        <h2>GET /api/trust-root</h2>
        <p>Community trust root (list of trusted issuer DIDs).</p>

        <h2>GET /api/badge/[package]</h2>
        <p>SVG badge for README embedding.</p>
        <pre><code>![npmvc](https://npmvc.com/api/badge/my-lib)</code></pre>

        <h2>GET /api/stats</h2>
        <p>Registry-wide counts (issuers, packages, attestations).</p>

        <h2>GET /api/health</h2>
        <pre><code>{`{ "status": "ok", "version": "0.1.0" }`}</code></pre>
      </div>
      <DocNav current="/docs/api" />
    </div>
  );
}
