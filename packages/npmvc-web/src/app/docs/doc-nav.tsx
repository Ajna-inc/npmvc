import Link from 'next/link';

const ALL_PAGES = [
  { href: '/docs/consumer', label: 'Consumer setup' },
  { href: '/docs/publisher', label: 'Publisher setup' },
  { href: '/docs/policy', label: 'Policy configuration' },
  { href: '/docs/api', label: 'REST API' },
  { href: '/docs/ci', label: 'CI/CD integration' },
  { href: '/docs/key-management', label: 'Key management' },
];

export function DocNav({ current }: { current: string }) {
  const idx = ALL_PAGES.findIndex((p) => p.href === current);
  const prev = idx > 0 ? ALL_PAGES[idx - 1] : null;
  const next = idx < ALL_PAGES.length - 1 ? ALL_PAGES[idx + 1] : null;

  return (
    <div style={{
      marginTop: 60, paddingTop: 24, borderTop: '1px solid var(--border-1)',
      display: 'flex', justifyContent: 'space-between',
    }}>
      {prev ? (
        <Link href={prev.href} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <span className="mono" style={{ fontSize: 11, color: 'var(--fg-3)' }}>← previous</span>
          <span style={{ fontSize: 14, color: 'var(--fg-0)' }}>{prev.label}</span>
        </Link>
      ) : <div />}
      {next ? (
        <Link href={next.href} style={{ display: 'flex', flexDirection: 'column', gap: 4, textAlign: 'right' }}>
          <span className="mono" style={{ fontSize: 11, color: 'var(--fg-3)' }}>next →</span>
          <span style={{ fontSize: 14, color: 'var(--fg-0)' }}>{next.label}</span>
        </Link>
      ) : <div />}
    </div>
  );
}
