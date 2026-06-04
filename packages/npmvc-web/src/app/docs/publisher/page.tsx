import { DocNav } from '../doc-nav';

export default function PublisherDocs() {
  return (
    <div>
      <div className="mono" style={{ fontSize: 11, color: 'var(--fg-3)', marginBottom: 16 }}>
        Docs / Getting Started / Publisher setup
      </div>
      <div className="prose">
        <h1>Publisher Setup</h1>
        <p>Sign attestations for your npm packages in 5 minutes.</p>

        <h2>1. Install npmvc</h2>
        <pre><code>{`npm install -g @ajna-inc/npmvc`}</code></pre>
        <p>Pure TypeScript, zero native dependencies. Works everywhere Node 20+ runs.</p>

        <h2>2. Create your identity</h2>
        <pre><code>npmvc init</code></pre>
        <p>Creates an Ed25519 key pair and a <code>did:key</code> identifier. Stored at <code>~/.npmvc/wallet/key.json</code>.</p>

        <h2>3. Set up recovery (recommended)</h2>
        <pre><code>{`npmvc init --force \\
  --guardians "did:key:z6MkFriend1,did:key:z6MkFriend2,did:key:z6MkFriend3" \\
  --threshold 2 \\
  --backup-passphrase "strong-passphrase"`}</code></pre>

        <h2>4. Add your DID to package.json</h2>
        <pre><code>{`{ "name": "my-lib", "publisher": "did:key:z6Mk..." }`}</code></pre>

        <h2>5. Register on npmvc.com</h2>
        <pre><code>{`npmvc register --name my-company --registry https://npmvc.com`}</code></pre>
        <p>This registers your DID on the public registry and saves an auth token locally.</p>

        <h2>6. Add a prepack hook</h2>
        <p>Add <code>--registry</code> so attestations are automatically synced to npmvc.com on every publish:</p>
        <pre><code>{`npm pkg set scripts.prepack="npmvc attest --registry https://npmvc.com"`}</code></pre>
        <p>Include <code>.npmvc</code> in your files array so attestations ship with the tarball:</p>
        <pre><code>{`npm pkg set files='["dist", ".npmvc"]' --json`}</code></pre>
        <p>Works with npm, pnpm, and yarn. For pnpm monorepos, SBOM is generated automatically from the root lockfile.</p>

        <h2>7. Publish</h2>
        <pre><code>{`npm publish --access public
# prepack hook runs: npmvc attest --registry https://npmvc.com
# → signs Provenance + Lifecycle + SBOM credentials
# → syncs to npmvc.com registry
# → .npmvc/attestations.jsonld included in the tarball`}</code></pre>

        <h2>8. Back up your key</h2>
        <pre><code>npmvc wallet export --passphrase &quot;strong-pass&quot; &gt; key.enc</code></pre>

        <h2>9. Transfer to a new maintainer</h2>
        <pre><code>npmvc credential handover --package my-lib --to did:key:z6MkNewOwner...</code></pre>
      </div>
      <DocNav current="/docs/publisher" />
    </div>
  );
}
