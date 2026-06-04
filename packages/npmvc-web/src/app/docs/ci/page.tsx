import { DocNav } from '../doc-nav';

export default function CIDocs() {
  return (
    <div>
      <div className="mono" style={{ fontSize: 11, color: 'var(--fg-3)', marginBottom: 16 }}>
        Docs / Guides / CI/CD integration
      </div>
      <div className="prose">
        <h1>CI/CD Integration</h1>
        <p>Automate attestation signing in your CI pipeline.</p>

        <h2>Install</h2>
        <p>Add <code>@ajna-inc/npmvc</code> as a dev dependency so it&apos;s available in CI:</p>
        <pre><code>{`npm install -D @ajna-inc/npmvc`}</code></pre>

        <h2>GitHub Actions</h2>
        <pre><code>{`name: Publish
on:
  push:
    tags: ['v*']

jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
          registry-url: https://registry.npmjs.org
      - run: npm ci
      - run: npm run build
      - name: Install npmvc
        run: npm install -g @ajna-inc/npmvc
      - name: Attest
        env:
          NPMVC_KEY: \${{ secrets.NPMVC_KEY }}
        run: npmvc attest --registry https://npmvc.com
      - run: npm publish --access public
        env:
          NODE_AUTH_TOKEN: \${{ secrets.NPM_TOKEN }}`}</code></pre>

        <h3>Setting up the secret</h3>
        <ol>
          <li>Run <code>npmvc init</code> locally</li>
          <li>Copy: <code>cat ~/.npmvc/wallet/key.json | pbcopy</code></li>
          <li><strong>Settings → Secrets → Actions → New secret</strong></li>
          <li>Name: <code>NPMVC_KEY</code>, Value: paste the JSON</li>
        </ol>

        <h2>GitLab CI</h2>
        <pre><code>{`publish:
  stage: deploy
  variables:
    NPMVC_KEY: $NPMVC_KEY
  script:
    - npm install -g @ajna-inc/npmvc
    - npm ci && npm run build
    - npmvc attest --registry https://npmvc.com
    - npm publish`}</code></pre>

        <h2>Syncing to npmvc.com</h2>
        <pre><code>npmvc attest --registry https://npmvc.com</code></pre>

        <h2>Verification in CI</h2>
        <pre><code>npmvc verify --json &gt; report.json</code></pre>
      </div>
      <DocNav current="/docs/ci" />
    </div>
  );
}
