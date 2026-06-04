'use client';

import { useState } from 'react';
import Link from 'next/link';
import { SearchBox, TabBar } from './search';

interface PackageInfo {
  name: string;
  purl: string;
  versions: string[];
  latestVersion: string;
  issuer: string;
  credentials: string[];
  status: 'pass' | 'warn' | 'none';
}

interface IssuerInfo {
  name: string;
  did: string;
  method: string;
  resourceCount: number;
  packageCount: number;
  registeredAt: string;
}

interface ActivityItem {
  time: string;
  actor: string;
  action: string;
  target: string;
  kind: 'pass' | 'info' | 'warn';
}

export function ExploreClient({
  packages,
  issuers,
  activity,
  stats,
}: {
  packages: PackageInfo[];
  issuers: IssuerInfo[];
  activity: ActivityItem[];
  stats: { issuers: number; packages: number; credentials: number };
}) {
  const [tab, setTab] = useState('packages');
  const [filter, setFilter] = useState('all');
  const [query, setQuery] = useState('');

  const q = query.toLowerCase();
  const filteredPkgs = packages.filter(p => {
    if (filter !== 'all' && p.status !== filter) return false;
    if (!q) return true;
    return p.name.toLowerCase().includes(q) || p.issuer.toLowerCase().includes(q);
  });
  const filteredIssuers = issuers.filter(i => !q || i.name.toLowerCase().includes(q) || i.did.toLowerCase().includes(q));

  return (
    <>
      {/* Header */}
      <section style={{ borderBottom: '1px solid var(--border-1)', padding: '28px 0 20px' }}>
        <div className="container">
          <div className="eyebrow">Registry · npmvc.com</div>
          <h2 style={{ fontSize: 36 }}>The registry, as of today.</h2>
          <div style={{ marginTop: 20, display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10 }}>
            {[
              { n: stats.packages, l: 'packages' },
              { n: stats.issuers, l: 'issuers' },
              { n: stats.credentials, l: 'credentials' },
              { n: 0, l: 'revocations', color: 'var(--signal-pass)' },
            ].map(s => (
              <div key={s.l} className="panel" style={{ padding: 12 }}>
                <div className="mono" style={{ fontSize: 22, color: s.color || 'var(--fg-0)', letterSpacing: '-0.02em' }}>{s.n}</div>
                <div className="mono" style={{ fontSize: 10, color: 'var(--fg-3)', marginTop: 2, textTransform: 'uppercase', letterSpacing: '0.06em' }}>{s.l}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Content */}
      <section style={{ padding: '20px 0 60px' }}>
        <div className="container">
          {/* Toolbar */}
          <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginBottom: 16 }}>
            <div style={{ flex: 1, maxWidth: 500 }}>
              <SearchBox onSearch={setQuery} />
            </div>
            <TabBar tabs={['packages', 'issuers', 'activity']} active={tab} onChange={setTab} />
            {tab === 'packages' && (
              <div style={{ display: 'flex', gap: 2, padding: 3, background: 'var(--bg-1)', border: '1px solid var(--border-1)', borderRadius: 6 }}>
                {['all', 'pass', 'warn', 'none'].map(f => (
                  <button
                    key={f}
                    onClick={() => setFilter(f)}
                    className="btn btn-sm mono"
                    style={{
                      background: filter === f ? 'var(--bg-3)' : 'transparent',
                      color: filter === f ? 'var(--fg-0)' : 'var(--fg-3)',
                      fontSize: 11, textTransform: 'uppercase', cursor: 'pointer',
                    }}
                  >
                    {f}
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Packages tab */}
          {tab === 'packages' && (
            <div className="panel">
              <table className="dtable">
                <thead>
                  <tr>
                    <th style={{ width: 40 }}></th>
                    <th>Package</th>
                    <th>Version</th>
                    <th>Issuer</th>
                    <th>Credentials</th>
                    <th>Versions</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {filteredPkgs.length === 0 ? (
                    <tr><td colSpan={7} style={{ textAlign: 'center', color: 'var(--fg-3)', padding: 40 }}>No packages match your filter.</td></tr>
                  ) : filteredPkgs.map(p => (
                    <tr key={p.purl} onClick={() => window.location.href = `/pkg/${p.name}`} style={{ cursor: 'pointer' }}>
                      <td>
                        {p.status === 'pass' && <span className="pill pill-pass"><span className="pill-dot" />pass</span>}
                        {p.status === 'warn' && <span className="pill pill-warn"><span className="pill-dot" />warn</span>}
                        {p.status === 'none' && <span className="pill pill-muted">--</span>}
                      </td>
                      <td style={{ color: 'var(--fg-0)' }}>{p.name}</td>
                      <td style={{ color: 'var(--fg-2)' }}>{p.latestVersion}</td>
                      <td>
                        <span style={{ color: 'var(--signal-info)' }}>{p.issuer}</span>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                          {p.credentials.map(c => (
                            <span key={c} className="pill pill-muted" style={{ fontSize: 9 }}>{c}</span>
                          ))}
                          {p.credentials.length === 0 && <span style={{ color: 'var(--signal-fail)', fontSize: 11 }}>none</span>}
                        </div>
                      </td>
                      <td style={{ color: 'var(--fg-3)' }}>{p.versions.length}</td>
                      <td>
                        <svg width={12} height={12} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round">
                          <path d="M3 8 H13 M9 4 L13 8 L9 12" />
                        </svg>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Issuers tab */}
          {tab === 'issuers' && (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 12 }}>
              {filteredIssuers.length === 0 ? (
                <div className="panel" style={{ padding: 40, textAlign: 'center', color: 'var(--fg-3)', gridColumn: 'span 2' }}>
                  No issuers match your search.
                </div>
              ) : filteredIssuers.map(i => (
                <Link key={i.name} href={`/issuer/${i.name}`} className="panel" style={{ padding: 18, transition: 'border-color 0.1s', display: 'block' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'start' }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <h3>{i.name}</h3>
                        <span className="pill pill-pass" style={{ fontSize: 9 }}>
                          <svg width={8} height={8} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M3 8.5 L6.5 12 L13 4.5" /></svg>
                          {' '}registered
                        </span>
                      </div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--fg-3)', marginTop: 4, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 320 }}>
                        {i.did}
                      </div>
                    </div>
                    <span className="pill pill-muted">did:{i.method}</span>
                  </div>
                  <div style={{ marginTop: 14, display: 'flex', gap: 18, fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--fg-3)' }}>
                    <span><span style={{ color: 'var(--fg-1)' }}>{i.packageCount}</span> packages</span>
                    <span><span style={{ color: 'var(--fg-1)' }}>{i.resourceCount}</span> resources</span>
                    <span>joined {i.registeredAt ? new Date(i.registeredAt).toLocaleDateString() : 'unknown'}</span>
                  </div>
                </Link>
              ))}
            </div>
          )}

          {/* Activity tab */}
          {tab === 'activity' && (
            <div className="panel">
              {activity.length === 0 ? (
                <div style={{ padding: 40, textAlign: 'center', color: 'var(--fg-3)' }}>No activity recorded yet.</div>
              ) : (
                <table className="dtable">
                  <thead><tr><th style={{ width: 80 }}>When</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead>
                  <tbody>
                    {activity.map((a, i) => {
                      const color: Record<string, string> = { pass: 'var(--signal-pass)', fail: 'var(--signal-fail)', warn: 'var(--signal-warn)', info: 'var(--signal-info)' };
                      return (
                        <tr key={i}>
                          <td style={{ color: 'var(--fg-3)' }}>{a.time}</td>
                          <td style={{ color: 'var(--fg-0)' }}>{a.actor}</td>
                          <td style={{ color: color[a.kind] || 'var(--fg-1)' }}>{a.action}</td>
                          <td style={{ color: 'var(--fg-2)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 400 }}>{a.target}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </div>
      </section>
    </>
  );
}
