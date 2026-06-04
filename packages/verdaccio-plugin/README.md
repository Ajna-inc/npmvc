# verdaccio-ajna-supplychain — STUB

> ⚠ **Not production-ready.** This package is marked `"private": true`
> and will not be published. Tarball interception logic is a stub —
> see the source. Tracked for a future release; consumers should use
> the `npmvc verify` install-hook on the consumer side instead.

# verdaccio-ajna-supplychain

Verdaccio middleware that enforces `@ajna-inc/npmvc` policy on tarball
fetches. Drop-in defense for enterprise private-registry setups.

## Install

```
npm install --save verdaccio-ajna-supplychain @ajna-inc/npmvc
```

## Configure

In `~/.config/verdaccio/config.yaml`:

```yaml
middlewares:
  ajna-supplychain:
    policy: ./npmvc-policy.json    # same format as npmvc-policy.json on consumers
    enforcement: warn              # warn | block | off
```

Restart Verdaccio. Tarball requests now run through the plugin before
they are served.

## Behavior

- `enforcement: off` — plugin is disabled.
- `enforcement: warn` — every fetch logs a pass/fail verdict but still
  serves the tarball.
- `enforcement: block` — fetches of tarballs that fail policy evaluation
  return **HTTP 403** with a JSON body listing the failing credentials.

This is v0.1. Tarball interception is a stub — we log requests but do
not yet block at response time. A future release wires the
`ResponseTransformer` hook so unverified bytes never leave the proxy.
