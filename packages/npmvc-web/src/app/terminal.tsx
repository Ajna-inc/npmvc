'use client';

import { useState, useEffect, useRef } from 'react';

const VERIFY_SCRIPT = [
  { delay: 0,    type: 'prompt', text: '$ npmvc verify' },
  { delay: 200,  type: 'muted',  text: '→ reading package-lock.json (v3)' },
  { delay: 350,  type: 'muted',  text: '→ resolving 412 packages' },
  { delay: 550,  type: 'muted',  text: '→ policy: ./npmvc-policy.json  (enforcement=warn · unattested=warn)' },
  { delay: 680,  type: 'dim',    text: '' },
  { delay: 740,  type: 'pass',   text: '✓ @ajna-inc/npmvc@0.1.0    did:webvh:ajna-inc   pass  (provenance, sbom, lifecycle)' },
  { delay: 820,  type: 'pass',   text: '✓ @ajna-inc/github-action@0.1.0  did:webvh:ajna-inc   pass  (provenance, sbom, lifecycle)' },
  { delay: 900,  type: 'dim',    text: '' },
  { delay: 950,  type: 'warn',   text: '⚠ commander@13.0.0               <unattested>         warn  (no publisher DID)' },
  { delay: 1030, type: 'warn',   text: '⚠ zod@4.2.0                      <unattested>         warn  (no publisher DID)' },
  { delay: 1110, type: 'warn',   text: '⚠ @noble/ed25519@2.3.0           <unattested>         warn  (no publisher DID)' },
  { delay: 1190, type: 'warn',   text: '⚠ jose@6.1.0                     <unattested>         warn  (no publisher DID)' },
  { delay: 1350, type: 'warn',   text: '⚠ 406 more packages              <unattested>         warn  (transitive)' },
  { delay: 1520, type: 'dim',    text: '' },
  { delay: 1580, type: 'muted',  text: '─────────────────────────────────────────────────' },
  { delay: 1640, type: 'line',   text: '  412 packages · 2 attested · 410 unattested · 0 blocked' },
  { delay: 1750, type: 'pass',   text: '  install allowed — you\'re the first mover' },
  { delay: 1880, type: 'dim',    text: '' },
  { delay: 1940, type: 'muted',  text: 'exited 0 · 0.41s' },
];

export function VerifyTerminal() {
  const [lines, setLines] = useState<typeof VERIFY_SCRIPT>([]);
  const [done, setDone] = useState(false);
  const [runKey, setRunKey] = useState(0);
  const bodyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setLines([]);
    setDone(false);
    const timeouts = VERIFY_SCRIPT.map((item, i) =>
      setTimeout(() => {
        setLines((prev) => [...prev, item]);
        if (bodyRef.current) bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
        if (i === VERIFY_SCRIPT.length - 1) setDone(true);
      }, item.delay)
    );
    return () => timeouts.forEach(clearTimeout);
  }, [runKey]);

  const cls = (t: string) => {
    const map: Record<string, string> = { pass: 'term-pass', fail: 'term-fail', warn: 'term-warn', info: 'term-info', muted: 'term-muted', dim: 'term-dim', prompt: 'term-prompt' };
    return map[t] ?? '';
  };

  return (
    <div className="term">
      <div className="term-chrome">
        <div className="term-dots"><span/><span/><span/></div>
        <span className="mono" style={{ color: 'var(--fg-3)', fontSize: 11, marginLeft: 6 }}>~/acme-app — npmvc verify</span>
        <div style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
          <span className="pill pill-muted">live</span>
          <button className="btn btn-sm btn-ghost" onClick={() => setRunKey(k => k + 1)} style={{ fontSize: 11 }}>
            → re-run
          </button>
        </div>
      </div>
      <div className="term-body" ref={bodyRef}>
        {lines.map((l, i) => (
          <div key={i} className={'term-line ' + cls(l.type)}>{l.text || '\u00a0'}</div>
        ))}
        {!done && <div className="term-line term-prompt cursor-blink">&nbsp;</div>}
      </div>
    </div>
  );
}
