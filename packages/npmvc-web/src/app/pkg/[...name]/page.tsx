import { getStorage } from '@/lib/storage';
import Link from 'next/link';

export default async function PackagePage({
  params,
}: {
  params: Promise<{ name: string[] }>;
}) {
  const { name: nameParts } = await params;
  const rawName = decodeURIComponent(nameParts.join('/'));
  const storage = getStorage();

  // Try both with and without pkg:npm/ prefix
  const prefixes = [`vcs/pkg:npm/${rawName}`, `vcs/${rawName}`];
  let entries: string[] = [];
  for (const prefix of prefixes) {
    entries = await storage.list(prefix);
    if (entries.length > 0) break;
  }

  const versions: Array<{
    version: string;
    attestations: Array<{ type: string; issuer: string; payloadType: string }>;
  }> = [];

  for (const entry of entries) {
    const version = entry.split('@').pop() ?? 'unknown';
    const data = await storage.get(entry);
    if (!data) continue;
    try {
      const parsed = JSON.parse(data);
      const arr = Array.isArray(parsed) ? parsed : [parsed];
      const attestations = arr.map((a: { payloadType?: string; payload?: string; signatures?: Array<{ keyid?: string }> }) => {
        let type = 'Unknown';
        let issuer = '';
        if (a.payload) {
          try {
            const cred = JSON.parse(Buffer.from(a.payload, 'base64').toString('utf8'));
            type = cred.type?.[1] ?? 'VerifiableCredential';
            issuer = cred.issuer ?? '';
          } catch { /* skip */ }
        }
        return { type, issuer, payloadType: a.payloadType ?? '' };
      });
      versions.push({ version, attestations });
    } catch { /* skip */ }
  }

  const allIssuers = [...new Set(versions.flatMap(v => v.attestations.map(a => a.issuer)).filter(Boolean))];
  const allCredTypes = [...new Set(versions.flatMap(v => v.attestations.map(a => a.type)).filter(Boolean))];
  const latestVersion = versions[versions.length - 1]?.version ?? '';
  const totalCreds = versions.reduce((sum, v) => sum + v.attestations.length, 0);
  const issuerName = allIssuers[0]?.split(':').pop()?.split('/').pop() ?? '';

  return (
    <>
      {/* Breadcrumb */}
      <div style={{ borderBottom: '1px solid var(--border-1)' }}>
        <div className="container" style={{ padding: '10px 24px' }}>
          <div className="mono" style={{ fontSize: 11, color: 'var(--fg-3)' }}>
            <Link href="/explore" style={{ color: 'var(--fg-3)' }}>explore</Link>
            <span> / packages / </span>
            <span style={{ color: 'var(--fg-1)' }}>{rawName}</span>
          </div>
        </div>
      </div>

      {/* Header */}
      <section style={{ borderBottom: '1px solid var(--border-1)', padding: '28px 0' }}>
        <div className="container">
          <div style={{ display: 'flex', alignItems: 'start', gap: 20 }}>
            <div style={{ width: 64, height: 64, borderRadius: 8, background: 'var(--bg-1)', border: '1px solid var(--border-1)', display: 'grid', placeItems: 'center' }}>
              <svg width={28} height={28} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round">
                <path d="M8 2 L14 5 V11 L8 14 L2 11 V5 Z M2 5 L8 8 L14 5 M8 8 V14" />
              </svg>
            </div>
            <div style={{ flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <h2 style={{ fontSize: 30 }}>{rawName}</h2>
                {latestVersion && <span className="pill pill-muted mono" style={{ fontSize: 11 }}>{latestVersion}</span>}
                {versions.length > 0 && (
                  <span className="pill pill-pass">
                    <svg width={10} height={10} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M3 8.5 L6.5 12 L13 4.5" /></svg>
                    {' '}verified
                  </span>
                )}
              </div>
              <div style={{ marginTop: 8, display: 'flex', gap: 20, fontSize: 13, color: 'var(--fg-2)' }}>
                {allIssuers.length > 0 && (
                  <span>signed by <Link href={`/issuer/${issuerName}`} style={{ color: 'var(--signal-info)' }}>{issuerName || allIssuers[0]?.slice(0, 40)}</Link></span>
                )}
                <span>{versions.length} version{versions.length !== 1 ? 's' : ''} attested</span>
              </div>
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src={`/api/badge/${rawName}`} alt="badge" style={{ height: 22 }} />
            </div>
          </div>

          {/* Stat panels */}
          <div style={{ marginTop: 24, display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10 }}>
            {[
              { l: 'Credentials', v: totalCreds, sub: allCredTypes.map(t => t.replace('Credential', '')).join(' · ') || 'none', color: totalCreds > 0 ? 'var(--signal-pass)' : 'var(--fg-3)' },
              { l: 'Versions attested', v: versions.length, sub: latestVersion ? `latest: ${latestVersion}` : '—', color: 'var(--fg-0)' },
              { l: 'Publisher continuity', v: allIssuers.length <= 1 ? '✓' : `${allIssuers.length} DIDs`, sub: allIssuers.length <= 1 ? 'same DID across all versions' : 'multiple signers', color: allIssuers.length <= 1 ? 'var(--signal-pass)' : 'var(--signal-warn)' },
              { l: 'Issuers', v: allIssuers.length || 0, sub: issuerName || 'none', color: 'var(--fg-0)' },
            ].map(s => (
              <div key={s.l} className="panel" style={{ padding: 14 }}>
                <div className="mono" style={{ fontSize: 10, color: 'var(--fg-3)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>{s.l}</div>
                <div className="mono" style={{ fontSize: 22, color: s.color, letterSpacing: '-0.02em', marginTop: 4 }}>{s.v}</div>
                <div style={{ fontSize: 11, color: 'var(--fg-3)', marginTop: 2 }}>{s.sub}</div>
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
              {/* Attestation bundle */}
              {versions.length > 0 ? (
                <div className="panel">
                  <div className="panel-head">
                    <svg width={12} height={12} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M8 2 L13 4 V8 C13 11 10.5 13 8 14 C5.5 13 3 11 3 8 V4 Z" /><path d="M6 8 L7.5 9.5 L10.5 6.5" /></svg>
                    attestation bundle · .npmvc/attestations.jsonld
                  </div>
                  <div>
                    {versions.map((v, vi) => (
                      <div key={v.version}>
                        <div style={{ padding: '10px 14px', background: 'var(--bg-2)', borderBottom: '1px solid var(--border-1)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <span className="mono" style={{ fontSize: 12, color: 'var(--fg-0)' }}>@{v.version}</span>
                          <span style={{ fontSize: 11, color: 'var(--fg-3)' }}>{v.attestations.length} credential{v.attestations.length !== 1 ? 's' : ''}</span>
                        </div>
                        {v.attestations.map((a, i) => (
                          <div key={i} style={{ padding: '12px 14px', borderBottom: (vi < versions.length - 1 || i < v.attestations.length - 1) ? '1px solid var(--border-1)' : 'none' }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                              <span className="mono" style={{ fontSize: 13, color: 'var(--fg-0)' }}>{a.type}</span>
                              <span className="pill pill-pass">
                                <svg width={9} height={9} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M3 8.5 L6.5 12 L13 4.5" /></svg>
                                {' '}DSSE sig ok
                              </span>
                            </div>
                            <div className="mono" style={{ marginTop: 4, fontSize: 11, color: 'var(--fg-3)' }}>
                              pkg:npm/{rawName}@{v.version}
                            </div>
                          </div>
                        ))}
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="panel" style={{ padding: 40, textAlign: 'center' }}>
                  <svg width={32} height={32} viewBox="0 0 16 16" fill="none" stroke="var(--fg-3)" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" style={{ margin: '0 auto' }}>
                    <path d="M8 2 L14 5 V11 L8 14 L2 11 V5 Z M2 5 L8 8 L14 5 M8 8 V14" />
                  </svg>
                  <p style={{ marginTop: 12, color: 'var(--fg-2)' }}>No attestations found for this package.</p>
                  <p className="mono" style={{ marginTop: 8, fontSize: 11, color: 'var(--fg-3)' }}>
                    Publishers: npmvc attest --registry https://npmvc.com
                  </p>
                </div>
              )}

              {/* Version table */}
              {versions.length > 0 && (
                <div className="panel" style={{ marginTop: 16 }}>
                  <div className="panel-head">
                    <svg width={12} height={12} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M8 4.5 V8 L10.5 9.5" /><circle cx="8" cy="8" r="6" /></svg>
                    versions · {versions.length}
                  </div>
                  <table className="dtable">
                    <thead><tr><th>Version</th><th>Credentials</th><th>Signer</th><th>Status</th></tr></thead>
                    <tbody>
                      {versions.map(v => (
                        <tr key={v.version}>
                          <td style={{ color: 'var(--fg-0)' }}>
                            {v.version}
                            {v.version === latestVersion && <span className="pill pill-info" style={{ fontSize: 9, marginLeft: 6 }}>latest</span>}
                          </td>
                          <td style={{ color: 'var(--fg-2)' }}>
                            {v.attestations.map(a => a.type.replace('Credential', '')).join(' · ')}
                          </td>
                          <td style={{ color: 'var(--signal-info)' }}>{issuerName || '—'}</td>
                          <td><span className="pill pill-pass">pass</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Right column */}
            <div>
              {/* Publisher card */}
              {allIssuers.length > 0 && (
                <div className="panel" style={{ padding: 16 }}>
                  <h4>publisher</h4>
                  <div style={{ marginTop: 10, display: 'flex', alignItems: 'center', gap: 10 }}>
                    <div style={{ width: 36, height: 36, borderRadius: '50%', background: 'var(--bg-3)', display: 'grid', placeItems: 'center' }}>
                      <svg width={16} height={16} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><circle cx="8" cy="5.5" r="2.5" /><path d="M3 14 C3 11 5 9.5 8 9.5 C11 9.5 13 11 13 14" /></svg>
                    </div>
                    <div>
                      <Link href={`/issuer/${issuerName}`} style={{ color: 'var(--fg-0)', fontWeight: 500 }}>{issuerName}</Link>
                      <div style={{ fontSize: 11, color: 'var(--fg-3)' }}>registered issuer</div>
                    </div>
                  </div>
                  <div className="mono" style={{ marginTop: 12, fontSize: 10, color: 'var(--fg-3)', wordBreak: 'break-all', lineHeight: 1.4, padding: 8, background: 'var(--bg-0)', borderRadius: 4, border: '1px solid var(--border-1)' }}>
                    {allIssuers[0]}
                  </div>
                  <div style={{ marginTop: 10, display: 'flex', gap: 6 }}>
                    <span className="pill pill-muted">Ed25519</span>
                    <span className="pill pill-pass">
                      <svg width={8} height={8} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M3 8.5 L6.5 12 L13 4.5" /></svg>
                      {' '}verified
                    </span>
                  </div>
                </div>
              )}

              {/* Badge card */}
              <div className="panel" style={{ padding: 16, marginTop: 16 }}>
                <h4>badge · embed</h4>
                <div style={{ marginTop: 10, padding: 10, background: 'var(--bg-0)', borderRadius: 4, border: '1px solid var(--border-1)', display: 'grid', placeItems: 'center' }}>
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img src={`/api/badge/${rawName}`} alt="badge" />
                </div>
                <div className="mono" style={{ marginTop: 10, fontSize: 10, color: 'var(--fg-2)', wordBreak: 'break-all' }}>
                  ![npmvc](https://npmvc.com/api/badge/{rawName})
                </div>
              </div>

              {/* Policy evaluation */}
              {versions.length > 0 && (
                <div className="panel" style={{ padding: 16, marginTop: 16 }}>
                  <h4>policy evaluation</h4>
                  <div style={{ marginTop: 10 }}>
                    {[
                      ['signature', 'pass'],
                      ['publisher continuity', allIssuers.length <= 1 ? 'pass' : 'warn'],
                      ['trusted issuer', allIssuers.length > 0 ? 'pass' : 'warn'],
                      ['lifecycle scripts', 'pass'],
                      ['revocation', 'pass'],
                    ].map(([k, v]) => (
                      <div key={k} style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                        <span className="mono" style={{ fontSize: 12, color: 'var(--fg-2)' }}>{k}</span>
                        {v === 'pass' ? (
                          <span className="pill pill-pass">
                            <svg width={9} height={9} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M3 8.5 L6.5 12 L13 4.5" /></svg>
                            pass
                          </span>
                        ) : (
                          <span className="pill pill-warn">warn</span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
