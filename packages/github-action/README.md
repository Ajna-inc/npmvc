# ajna-inc/attest-action

Composite GitHub Action that signs supply-chain attestations for an npm package
before `npm publish`. Thin wrapper around `@ajna-inc/npmvc`.

## Usage

```yaml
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

      - uses: ajna-inc/attest-action@v1
        with:
          backend: essi
          key-secret-name: NPMVC_KEY   # repository secret
          slsa-level: 3

      - run: npm publish --access public
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
```

The secret `NPMVC_KEY` should contain the contents of your
`~/.npmvc/wallet/key.json` created by `npmvc init`. Generate and copy:

```
npmvc init                                        # plaintext key
# or:
npmvc init --encrypt --passphrase "..."           # encrypted key (recommended)
cat ~/.npmvc/wallet/key.json | pbcopy
```

Then paste into **Settings → Secrets and variables → Actions → New
secret**. If the key was created with `--encrypt`, also create
`NPMVC_KEY_PASSPHRASE` and reference it in the workflow.

## Inputs

| Input | Default | Purpose |
|---|---|---|
| `version` | `latest` | `@ajna-inc/npmvc` version to install |
| `backend` | `local` | `local` (pure JS) or `essi` (Rust FFI) |
| `key-secret-name` | — | Name of the secret holding the publisher key |
| `skip-sbom` | `false` | Skip SBOM generation |
| `slsa-level` | `2` | Declared SLSA level (1-4) |
| `working-directory` | `.` | Directory containing package.json |

## Outputs

- `did` — The publisher DID that signed this release.
