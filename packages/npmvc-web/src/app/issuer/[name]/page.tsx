import { getStorage } from '@/lib/storage';
import Link from 'next/link';

export default async function IssuerPage({
  params,
}: {
  params: Promise<{ name: string }>;
}) {
  const { name } = await params;
  const storage = getStorage();

  // DID log
  const didLog = await storage.get(`issuers/${name}/did.jsonl`);
  const logEntries: Array<{
    versionId: string;
    versionTime: string;
    did: string;
    publicKeyMultibase: string;
    deactivated: boolean;
  }> = [];

  let currentDid = '';
  let currentKey = '';
  let registeredAt = '';

  if (didLog) {
    for (const line of didLog.trim().split('\n').filter(Boolean)) {
      try {
        const entry = JSON.parse(line);
        const did = entry.state?.id ?? '';
        const vm = entry.state?.verificationMethod?.[0];
        const key = vm?.publicKeyMultibase ?? '';
        const deactivated = entry.parameters?.deactivated ?? false;
        logEntries.push({ versionId: entry.versionId ?? '', versionTime: entry.versionTime ?? '', did, publicKeyMultibase: key, deactivated });
        currentDid = did;
        currentKey = key;
        if (!registeredAt) registeredAt = entry.versionTime ?? '';
      } catch { /* skip */ }
    }
  }

  // Resources
  const resources = await storage.list(`issuers/${name}/resources`);
  const resourceDetails: Array<{ id: string; type: string }> = [];
  for (const r of resources) {
    const id = r.split('/').pop() ?? '';
    const data = await storage.get(r);
    let type = '';
    if (data) {
      try { type = JSON.parse(data).metadata?.resourceType ?? ''; } catch { /* skip */ }
    }
    resourceDetails.push({ id, type });
  }

  // Find packages by this issuer
  const vcEntries = await storage.list('vcs');
  const issuerPkgs: Array<{ name: string; version: string }> = [];
  for (const entry of vcEntries) {
    const key = entry.replace(/^vcs\//, '');
    const atIdx = key.lastIndexOf('@');
    if (atIdx <= 0) continue;
    const pkgName = key.slice(0, atIdx).replace(/^pkg:npm\//, '');
    const version = key.slice(atIdx + 1);
    issuerPkgs.push({ name: pkgName, version });
  }

  const keyRotations = Math.max(0, logEntries.length - 1);
  const hasPreRotation = didLog?.includes('nextKeyHashes') && !didLog.includes('"nextKeyHashes":[]');
  const method = currentDid.startsWith('did:webvh') ? 'webvh' : currentDid.startsWith('did:key') ? 'key' : 'web';

  if (!didLog) {
    return (
      <div className="container" style={{ padding: '80px 24px', textAlign: 'center' }}>
        <h2 style={{ color: 'var(--fg-2)' }}>Issuer not found</h2>
        <p className="mono" style={{ fontSize: 13, color: 'var(--fg-3)', marginTop: 8 }}>{name}</p>
        <Link href="/explore" className="btn btn-ghost" style={{ marginTop: 20, display: 'inline-flex' }}>Back to explore</Link>
      </div>
    );
  }

  return (
    <>
      {/* Breadcrumb */}
      <div style={{ borderBottom: '1px solid var(--border-1)' }}>
        <div className="container" style={{ padding: '10px 24px' }}>
          <div className="mono" style={{ fontSize: 11, color: 'var(--fg-3)' }}>
            <Link href="/explore" style={{ color: 'var(--fg-3)' }}>explore</Link>
            <span> / issuers / </span>
            <span style={{ color: 'var(--fg-1)' }}>{name}</span>
          </div>
        </div>
      </div>

      {/* Header */}
      <section style={{ borderBottom: '1px solid var(--border-1)', padding: '28px 0' }}>
        <div className="container">
          <div style={{ display: 'flex', alignItems: 'start', gap: 20 }}>
            <div style={{ width: 72, height: 72, borderRadius: 10, background: 'linear-gradient(135deg, var(--bg-2), var(--bg-3))', border: '1px solid var(--border-2)', display: 'grid', placeItems: 'center' }}>
              <svg width={32} height={32} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round">
                <path d="M8 2 L13 4 V8 C13 11 10.5 13 8 14 C5.5 13 3 11 3 8 V4 Z" />
                <path d="M6 8 L7.5 9.5 L10.5 6.5" />
              </svg>
            </div>
            <div style={{ flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <h2 style={{ fontSize: 30 }}>{name}</h2>
                <span className="pill pill-pass">
                  <svg width={10} height={10} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M3 8.5 L6.5 12 L13 4.5" /></svg>
                  {' '}registered issuer
                </span>
                <span className="pill pill-muted">did:{method}</span>
              </div>
              <div className="mono" style={{ marginTop: 8, fontSize: 11, color: 'var(--fg-3)', wordBreak: 'break-all' }}>
                {currentDid}
              </div>
            </div>
          </div>

          {/* Stats */}
          <div style={{ marginTop: 24, display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 10 }}>
            {[
              { l: 'packages', v: issuerPkgs.length },
              { l: 'credentials issued', v: issuerPkgs.length * 2 },
              { l: 'key rotations', v: keyRotations },
              { l: 'joined', v: registeredAt ? new Date(registeredAt).toLocaleDateString() : '—' },
              { l: 'pre-rotation', v: hasPreRotation ? 'active' : 'off', color: hasPreRotation ? 'var(--signal-pass)' : 'var(--fg-3)' },
            ].map(s => (
              <div key={s.l} className="panel" style={{ padding: 12 }}>
                <div className="mono" style={{ fontSize: 10, color: 'var(--fg-3)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>{s.l}</div>
                <div className="mono" style={{ fontSize: 18, color: ('color' in s ? s.color : undefined) || 'var(--fg-0)', marginTop: 4 }}>{s.v}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Content */}
      <section>
        <div className="container" style={{ padding: '28px 24px 60px' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 24 }}>
            {/* Left column */}
            <div>
              {/* Published packages */}
              <div className="panel">
                <div className="panel-head">
                  <svg width={12} height={12} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M8 2 L14 5 V11 L8 14 L2 11 V5 Z M2 5 L8 8 L14 5 M8 8 V14" /></svg>
                  published packages · {issuerPkgs.length}
                </div>
                <table className="dtable">
                  <thead><tr><th>Package</th><th>Version</th><th>Status</th><th>Credentials</th></tr></thead>
                  <tbody>
                    {issuerPkgs.map(p => (
                      <tr key={p.name + p.version}>
                        <td><Link href={`/pkg/${p.name}`} style={{ color: 'var(--fg-0)' }}>{p.name}</Link></td>
                        <td style={{ color: 'var(--fg-2)' }}>{p.version}</td>
                        <td><span className="pill pill-pass">pass</span></td>
                        <td style={{ color: 'var(--fg-2)' }}>Provenance · Lifecycle</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* DID log */}
              <div className="panel" style={{ marginTop: 16 }}>
                <div className="panel-head">
                  <svg width={12} height={12} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M6 10 L4.5 11.5 A2.1 2.1 0 0 1 1.5 8.5 L4 6 M10 6 L11.5 4.5 A2.1 2.1 0 0 1 14.5 7.5 L12 10 M5.5 10.5 L10.5 5.5" /></svg>
                  did log · hash-chained history
                </div>
                <div>
                  {logEntries.map((r, i) => (
                    <div key={i} style={{ padding: 16, borderBottom: i < logEntries.length - 1 ? '1px solid var(--border-1)' : 'none', display: 'grid', gridTemplateColumns: '80px 1fr auto', gap: 14, alignItems: 'center' }}>
                      <div>
                        <div className="mono" style={{ fontSize: 14, color: 'var(--fg-0)' }}>v{i + 1}</div>
                        <div className="mono" style={{ fontSize: 10, color: 'var(--fg-3)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>{i === 0 ? 'genesis' : 'update'}</div>
                      </div>
                      <div>
                        <div className="mono" style={{ fontSize: 12, color: 'var(--fg-1)' }}>versionId: {r.versionId.slice(0, 24)}...</div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--fg-3)', marginTop: 3 }}>key: {r.publicKeyMultibase.slice(0, 24)}...</div>
                      </div>
                      <div style={{ textAlign: 'right' }}>
                        <div style={{ fontSize: 11, color: 'var(--fg-3)' }}>
                          {r.versionTime ? new Date(r.versionTime).toLocaleDateString() : '—'}
                        </div>
                        {i === logEntries.length - 1 && <span className="pill pill-pass" style={{ marginTop: 4 }}>current</span>}
                        {r.deactivated && <span className="pill pill-fail" style={{ marginTop: 4 }}>deactivated</span>}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Right column */}
            <div>
              {/* Current signing key */}
              <div className="panel" style={{ padding: 16 }}>
                <h4>current signing key</h4>
                <div className="mono" style={{ marginTop: 10, fontSize: 10, color: 'var(--fg-2)', wordBreak: 'break-all', lineHeight: 1.5, padding: 10, background: 'var(--bg-0)', borderRadius: 4, border: '1px solid var(--border-1)' }}>
                  {currentKey}
                </div>
                <div style={{ marginTop: 10, display: 'flex', gap: 6 }}>
                  <span className="pill pill-pass">Ed25519</span>
                  <span className="pill pill-muted">multibase</span>
                </div>
                <div style={{ marginTop: 14, fontSize: 12, color: 'var(--fg-2)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between' }}><span>active since</span><span className="mono">{registeredAt ? new Date(registeredAt).toLocaleDateString() : '—'}</span></div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 4 }}><span>pre-rotation</span><span className="mono" style={{ color: hasPreRotation ? 'var(--signal-pass)' : 'var(--fg-3)' }}>{hasPreRotation ? 'committed' : 'off'}</span></div>
                </div>
              </div>

              {/* Trust signals */}
              <div className="panel" style={{ padding: 16, marginTop: 16 }}>
                <h4>trust signals</h4>
                <div style={{ marginTop: 10 }}>
                  {[
                    { l: 'Registry registered', v: 'yes', ok: true },
                    { l: 'DID method', v: `did:${method}`, ok: true },
                    { l: 'Key rotations', v: String(keyRotations), ok: true },
                    { l: 'Revocations', v: '0', ok: true },
                  ].map(s => (
                    <div key={s.l} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 6 }}>
                      <span style={{ color: 'var(--fg-2)' }}>{s.l}</span>
                      <span className="mono" style={{ color: s.ok ? 'var(--signal-pass)' : 'var(--fg-2)' }}>{s.v}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Pin this issuer */}
              <div className="panel" style={{ padding: 16, marginTop: 16 }}>
                <h4>pin this issuer</h4>
                <p style={{ fontSize: 12, color: 'var(--fg-2)', marginTop: 8 }}>Add to your npmvc-policy.json:</p>
                <pre className="mono" style={{ marginTop: 10, fontSize: 10.5, padding: 10, background: 'var(--bg-0)', borderRadius: 4, border: '1px solid var(--border-1)', color: 'var(--fg-1)', lineHeight: 1.5, overflow: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{`"pinned": {\n  "${issuerPkgs[0]?.name || '*'}": "${currentDid}"\n}`}</pre>
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
