import Link from 'next/link';

const DOCS_NAV = [
  {
    title: 'Getting Started',
    items: [
      { href: '/docs/consumer', label: 'Consumer setup' },
      { href: '/docs/publisher', label: 'Publisher setup' },
    ],
  },
  {
    title: 'Reference',
    items: [
      { href: '/docs/policy', label: 'Policy configuration' },
      { href: '/docs/api', label: 'REST API' },
    ],
  },
  {
    title: 'Guides',
    items: [
      { href: '/docs/ci', label: 'CI/CD integration' },
      { href: '/docs/key-management', label: 'Key management' },
    ],
  },
];

const ALL_PAGES = DOCS_NAV.flatMap((g) => g.items);

export default function DocsLayout({ children }: { children: React.ReactNode }) {
  return (
    <div style={{ display: 'flex', width: '100%', minHeight: 'calc(100vh - 120px)' }}>
      {/* Sidebar */}
      <aside style={{
        width: 260, flexShrink: 0, padding: '28px 20px 28px 24px',
        borderRight: '1px solid var(--border-1)',
        position: 'sticky', top: 48, height: 'calc(100vh - 48px)', overflowY: 'auto',
      }}>
        <div style={{ marginBottom: 20 }}>
          <Link href="/docs" style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--fg-2)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>
            Documentation
          </Link>
        </div>
        {DOCS_NAV.map((group) => (
          <div key={group.title} style={{ marginBottom: 24 }}>
            <div style={{
              fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--fg-3)',
              textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 8, paddingLeft: 10,
            }}>
              {group.title}
            </div>
            {group.items.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                style={{
                  display: 'block', padding: '6px 10px', borderRadius: 4,
                  fontSize: 13, color: 'var(--fg-1)', transition: 'background 0.1s',
                }}
                className="doc-sidebar-link"
              >
                {item.label}
              </Link>
            ))}
          </div>
        ))}
      </aside>

      {/* Content */}
      <div style={{ flex: 1, minWidth: 0, padding: '28px 48px 80px', maxWidth: 960 }}>
        {children}
      </div>
    </div>
  );
}
