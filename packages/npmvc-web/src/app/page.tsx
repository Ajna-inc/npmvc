import { VerifyTerminal } from './terminal';

const STATS = { packages: 3, issuers: 1, credentials: 9 };

const ACTIVITY = [
  { t: '2d ago', actor: 'ajna-inc', action: 'published', target: '@ajna-inc/npmvc@0.1.0', kind: 'pass' },
  { t: '2d ago', actor: 'ajna-inc', action: 'signed', target: 'ProvenanceCredential + SBOM + Lifecycle', kind: 'pass' },
  { t: '2d ago', actor: 'ajna-inc', action: 'published', target: '@ajna-inc/github-action@0.1.0', kind: 'pass' },
  { t: '2d ago', actor: 'ajna-inc', action: 'published', target: '@ajna-inc/verdaccio-plugin@0.1.0', kind: 'pass' },
  { t: '19d ago', actor: 'ajna-inc', action: 'bootstrapped', target: 'did:webvh:npmvc.com:ajna-inc (genesis)', kind: 'info' },
  { t: '19d ago', actor: 'npmvc.com', action: 'launched', target: 'registry v0.1.0', kind: 'info' },
];

const THREATS = [
  { t: 'Typosquats', d: 'chaik → chalk. Unattested look-alikes fail policy before install.', p: 'unattested=block' },
  { t: 'Maintainer takeover', d: 'Old DID disappears, new DID arrives. No handover credential = block.', p: 'publisherContinuity' },
  { t: 'Protestware / sabotage', d: 'New version from a trusted issuer still requires fresh audit within 90d.', p: 'requireAuditWithin' },
  { t: 'Lifecycle scripts', d: 'postinstall hooks whitelisted only. Everything else refuses to run.', p: 'lifecycleScripts' },
  { t: 'Zero-day exploitation', d: 'minAge enforces a 7-day quarantine. Fresh CVEs are not your problem.', p: 'minAge=7d' },
  { t: 'Stolen signing keys', d: 'did:webvh pre-rotation means a stolen key cannot update the DID log.', p: 'did:webvh' },
];

export default function LandingPage() {
  return (
    <>
      {/* Hero */}
      <section style={{ position: 'relative', overflow: 'hidden', borderBottom: '1px solid var(--border-1)' }}>
        <div className="hairgrid" style={{ position: 'absolute', inset: 0, opacity: 0.35, maskImage: 'radial-gradient(ellipse at center top, black 30%, transparent 75%)' }} />
        <div className="container" style={{ position: 'relative', padding: '80px 24px 60px' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 48, alignItems: 'start' }}>
            <div>
              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10, padding: '6px 12px', background: 'var(--bg-1)', border: '1px solid var(--border-2)', borderRadius: 4 }}>
                <span style={{ width: 6, height: 6, borderRadius: '50%', background: 'var(--signal-pass)' }} className="live" />
                <span className="mono" style={{ fontSize: 11, color: 'var(--fg-2)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>
                  v0.1.0 · early access · be the first to sign
                </span>
              </div>
              <h1 style={{ marginTop: 20, fontSize: 76 }}>
                Stop supply chain<br/>attacks <span style={{ color: 'var(--signal-pass)' }}>at install time.</span>
              </h1>
              <p className="lede" style={{ marginTop: 20 }}>
                A new credential system for npm. Publishers sign every release
                with a DID. Consumers verify every install against a policy
                they write. We&apos;re live — you&apos;re early.
              </p>
              <div style={{ marginTop: 28, display: 'flex', gap: 10 }}>
                <a href="/docs/consumer" className="btn btn-primary">Install in 2 minutes →</a>
                <a href="/explore" className="btn btn-ghost">Browse registry</a>
              </div>
              <div style={{ marginTop: 28, display: 'flex', gap: 28, fontSize: 12, color: 'var(--fg-3)' }} className="mono">
                <span><span style={{ color: 'var(--fg-0)' }}>{STATS.packages}</span> packages attested</span>
                <span><span style={{ color: 'var(--fg-0)' }}>{STATS.issuers}</span> issuer</span>
                <span><span style={{ color: 'var(--fg-0)' }}>{STATS.credentials}</span> credentials</span>
              </div>
            </div>
            <div>
              <VerifyTerminal />
              <div style={{ marginTop: 10, display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'var(--fg-3)' }} className="mono">
                <span>~/my-app$ npmvc verify</span>
                <span>▲ honest output — most of npm is still unattested</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Threat model */}
      <section className="section" style={{ borderBottom: '1px solid var(--border-1)' }}>
        <div className="container">
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 60, alignItems: 'start' }}>
            <div>
              <div className="eyebrow">Threat model</div>
              <h2>Attacks that npmvc kills before they run.</h2>
              <p style={{ marginTop: 16, color: 'var(--fg-2)' }}>
                npm dependencies execute arbitrary code on your machine, in CI, in production.
                If the publisher can be impersonated, or the tarball replaced, you lose.
              </p>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
              {THREATS.map((x) => (
                <div key={x.t} className="panel" style={{ padding: 16 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'start', gap: 8 }}>
                    <h3 style={{ fontSize: 15 }}>{x.t}</h3>
                    <span className="mono" style={{ fontSize: 10, color: 'var(--fg-3)' }}>{x.p}</span>
                  </div>
                  <p style={{ marginTop: 8, fontSize: 13, color: 'var(--fg-2)' }}>{x.d}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* How it works */}
      <section className="section" style={{ borderBottom: '1px solid var(--border-1)' }}>
        <div className="container">
          <div className="eyebrow">How it works</div>
          <h2 style={{ maxWidth: 780 }}>Three moving parts. No native deps. Works with npm, pnpm, yarn.</h2>
          <div style={{ marginTop: 36, display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 16 }}>
            {[
              { n: '01', t: 'Publishers sign', c: 'npmvc init && npmvc attest', b: 'Ed25519 key pair. Provenance + SBOM + Lifecycle wrapped in DSSE envelopes. Uploaded to npmvc.com or self-hosted.' },
              { n: '02', t: 'Registry resolves', c: 'did:webvh + did.jsonl', b: 'Hash-chained DID log with pre-rotation. Public-key lookup, revocation status, trust root — all from one URL.' },
              { n: '03', t: 'Consumers verify', c: 'npmvc install-hook', b: 'Preinstall hook walks the lockfile, checks every signature against your policy. Block, warn, or allow — your call.' },
            ].map((s) => (
              <div key={s.n} className="panel" style={{ padding: 20 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--fg-3)' }}>{s.n}</span>
                  <span style={{ color: 'var(--fg-3)' }}>→</span>
                </div>
                <h3 style={{ marginTop: 24, fontSize: 20 }}>{s.t}</h3>
                <div className="mono" style={{ marginTop: 10, fontSize: 12, color: 'var(--signal-pass)', background: 'var(--bg-0)', padding: '8px 10px', borderRadius: 4, border: '1px solid var(--border-1)' }}>
                  $ {s.c}
                </div>
                <p style={{ marginTop: 12, color: 'var(--fg-2)', fontSize: 13 }}>{s.b}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Activity + stats */}
      <section className="section" style={{ borderBottom: '1px solid var(--border-1)' }}>
        <div className="container">
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 40 }}>
            <div>
              <div className="eyebrow">Registry · day zero</div>
              <h2>The supply chain, from an empty canvas.</h2>
              <p className="lede" style={{ marginTop: 16 }}>
                Three packages. One issuer. Every credential public and verifiable.
                This page will fill in as the ecosystem signs.
              </p>
              <div style={{ marginTop: 24, display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                {[
                  { n: STATS.packages, l: 'packages' },
                  { n: STATS.issuers, l: 'issuers' },
                  { n: STATS.credentials, l: 'credentials' },
                  { n: '0', l: 'revocations', color: 'var(--signal-pass)' },
                ].map((s) => (
                  <div key={s.l} className="panel" style={{ padding: 14 }}>
                    <div className="mono" style={{ fontSize: 26, color: s.color || 'var(--fg-0)', letterSpacing: '-0.02em' }}>{s.n}</div>
                    <div className="mono" style={{ fontSize: 10, color: 'var(--fg-3)', marginTop: 4, textTransform: 'uppercase', letterSpacing: '0.06em' }}>{s.l}</div>
                  </div>
                ))}
              </div>
            </div>
            <div className="panel">
              <div className="panel-head">
                <span style={{ width: 6, height: 6, borderRadius: '50%', background: 'var(--signal-pass)', display: 'inline-block' }} className="live" />
                <span>activity · global</span>
              </div>
              <div>
                {ACTIVITY.map((a, i) => {
                  const dot: Record<string, string> = { pass: 'var(--signal-pass)', fail: 'var(--signal-fail)', warn: 'var(--signal-warn)', info: 'var(--signal-info)' };
                  return (
                    <div key={i} style={{ display: 'grid', gridTemplateColumns: '70px 120px 90px 1fr', gap: 10, padding: '10px 14px', borderBottom: '1px solid var(--border-1)', fontFamily: 'var(--font-mono)', fontSize: 12, alignItems: 'center' }}>
                      <span style={{ color: 'var(--fg-4)', fontSize: 11 }}>{a.t}</span>
                      <span style={{ color: 'var(--fg-1)' }}>{a.actor}</span>
                      <span style={{ color: dot[a.kind], fontSize: 11 }}>{a.action}</span>
                      <span style={{ color: 'var(--fg-2)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{a.target}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Install strip */}
      <section className="section-sm" style={{ borderBottom: '1px solid var(--border-1)', background: 'var(--bg-1)' }}>
        <div className="container">
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 14 }}>
            {[
              { l: 'Add to your project', c: 'npm i -D @ajna-inc/npmvc' },
              { l: 'Create a policy', c: 'npmvc policy init && npmvc install-hook' },
              { l: 'Verify on every install', c: 'npm ci  # preinstall hook runs verify' },
            ].map((s, i) => (
              <div key={i} className="panel" style={{ padding: 16 }}>
                <div className="mono" style={{ fontSize: 10, color: 'var(--fg-3)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>step {i + 1} · {s.l}</div>
                <div className="mono" style={{ marginTop: 10, fontSize: 13, color: 'var(--fg-0)' }}>$ {s.c}</div>
              </div>
            ))}
          </div>
        </div>
      </section>
    </>
  );
}
