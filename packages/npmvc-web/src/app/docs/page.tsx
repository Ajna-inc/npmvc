import Link from 'next/link';

const DOCS = [
  { slug: 'consumer', title: 'Consumer setup', desc: 'Verify every dependency in 2 minutes.', time: '2 min', icon: 'shield' },
  { slug: 'publisher', title: 'Publisher setup', desc: 'Create a DID, attest, publish.', time: '5 min', icon: 'pen' },
  { slug: 'policy', title: 'Policy reference', desc: 'Every npmvc-policy.json key, documented.', time: '15 min', icon: 'book' },
  { slug: 'api', title: 'REST API', desc: 'Every endpoint, every response shape.', time: '20 min', icon: 'api' },
  { slug: 'ci', title: 'CI/CD integration', desc: 'GitHub Actions, GitLab CI.', time: '8 min', icon: 'cog' },
  { slug: 'key-management', title: 'Key management', desc: 'Backup, rotation, recovery, env vars.', time: '10 min', icon: 'key' },
];

const ICONS: Record<string, React.ReactNode> = {
  shield: <svg width={16} height={16} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M8 2 L13 4 V8 C13 11 10.5 13 8 14 C5.5 13 3 11 3 8 V4 Z" /></svg>,
  pen: <svg width={16} height={16} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M2 14 L3 10 L11 2 L14 5 L6 13 L2 14 Z M9 4 L12 7" /></svg>,
  book: <svg width={16} height={16} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M3 3 H7 A2 2 0 0 1 9 5 V14 A1.5 1.5 0 0 0 10.5 12.5 H13 V2.5 H9.5 A1.5 1.5 0 0 0 8 4" /><path d="M3 3 V13 H7 A1.5 1.5 0 0 1 8.5 14.5" /></svg>,
  api: <svg width={16} height={16} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d="M2 5 H5 V11 H2 Z M8 3 V13 M11 5 H14 V11 H11 Z M11 8 H14" /></svg>,
  cog: <svg width={16} height={16} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><circle cx="8" cy="8" r="2" /><path d="M8 1 V3 M8 13 V15 M1 8 H3 M13 8 H15 M3.2 3.2 L4.6 4.6 M11.4 11.4 L12.8 12.8 M3.2 12.8 L4.6 11.4 M11.4 4.6 L12.8 3.2" /></svg>,
  key: <svg width={16} height={16} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><circle cx="5.5" cy="10.5" r="2.5" /><path d="M7 9 L13.5 2.5 M11 5 L13 7" /></svg>,
};

export default function DocsIndex() {
  return (
    <div>
      {/* Hero header */}
      <div style={{ borderBottom: '1px solid var(--border-1)', paddingBottom: 28, marginBottom: 32 }}>
        <div className="eyebrow">Documentation</div>
        <h1 style={{ fontSize: 44, marginTop: 8 }}>Read once. Never think about the supply chain again.</h1>
        <p className="lede" style={{ marginTop: 16 }}>
          Six short guides — most under 10 minutes. A REST API reference for automation,
          and a threat model for the security-minded.
        </p>
      </div>

      {/* Doc cards grid */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        {DOCS.map(d => (
          <Link key={d.slug} href={`/docs/${d.slug}`} className="panel" style={{ padding: 20, display: 'flex', gap: 14, alignItems: 'start', transition: 'border-color 0.1s' }}>
            <div style={{ width: 34, height: 34, borderRadius: 6, background: 'var(--bg-2)', border: '1px solid var(--border-1)', display: 'grid', placeItems: 'center', color: 'var(--signal-pass)', flexShrink: 0 }}>
              {ICONS[d.icon]}
            </div>
            <div style={{ flex: 1 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <h3 style={{ fontSize: 16 }}>{d.title}</h3>
                <span className="mono" style={{ fontSize: 10, color: 'var(--fg-3)' }}>{d.time}</span>
              </div>
              <p style={{ fontSize: 13, color: 'var(--fg-2)', marginTop: 4 }}>{d.desc}</p>
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}
