'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';

interface PackageResult {
  name: string;
  versions: string[];
  attestationCount: number;
}

export function SearchBox({ onSearch }: { onSearch?: (q: string) => void }) {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<PackageResult[]>([]);
  const [searching, setSearching] = useState(false);

  useEffect(() => {
    onSearch?.(query);
    if (!query.trim()) { setResults([]); return; }
    const timer = setTimeout(async () => {
      setSearching(true);
      try {
        const res = await fetch(`/api/search?q=${encodeURIComponent(query)}`);
        if (res.ok) setResults(await res.json());
      } catch { /* ignore */ }
      setSearching(false);
    }, 300);
    return () => clearTimeout(timer);
  }, [query, onSearch]);

  return (
    <div style={{ position: 'relative' }}>
      <div className="nav-search" style={{ width: '100%', maxWidth: 500 }}>
        <svg width={12} height={12} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round">
          <circle cx="7" cy="7" r="4.5" /><path d="M10.5 10.5 L14 14" />
        </svg>
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search packages, issuers, DIDs..."
          style={{ flex: 1, fontSize: 12, color: 'var(--fg-0)', fontFamily: 'var(--font-mono)', background: 'none', border: 'none', outline: 'none' }}
        />
      </div>
      {query.trim() && (
        <div style={{
          position: 'absolute', top: '100%', left: 0, right: 0, maxWidth: 500,
          marginTop: 4, background: 'var(--bg-1)', border: '1px solid var(--border-2)',
          borderRadius: 'var(--radius-md)', zIndex: 10, overflow: 'hidden'
        }}>
          {searching && <div style={{ padding: '10px 14px', fontSize: 12, color: 'var(--fg-3)' }}>searching...</div>}
          {!searching && results.length === 0 && (
            <div style={{ padding: '10px 14px', fontSize: 12, color: 'var(--fg-3)' }}>no results</div>
          )}
          {results.map((r) => (
            <Link
              key={r.name}
              href={`/pkg/${encodeURIComponent(r.name.replace('pkg:npm/', ''))}`}
              style={{
                display: 'flex', justifyContent: 'space-between', alignItems: 'center',
                padding: '8px 14px', borderBottom: '1px solid var(--border-1)',
                fontSize: 12, fontFamily: 'var(--font-mono)', transition: 'background 0.08s',
              }}
              className="search-result"
            >
              <span style={{ color: 'var(--fg-0)' }}>{r.name}</span>
              <span style={{ color: 'var(--fg-3)', fontSize: 11 }}>
                {r.attestationCount} attestation{r.attestationCount !== 1 ? 's' : ''}
              </span>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}

export function TabBar({ tabs, active, onChange }: {
  tabs: string[];
  active: string;
  onChange: (t: string) => void;
}) {
  return (
    <div style={{
      display: 'flex', gap: 2, padding: 3,
      background: 'var(--bg-1)', border: '1px solid var(--border-1)',
      borderRadius: 6,
    }}>
      {tabs.map(t => (
        <button
          key={t}
          onClick={() => onChange(t)}
          className="btn btn-sm"
          style={{
            background: active === t ? 'var(--bg-3)' : 'transparent',
            color: active === t ? 'var(--fg-0)' : 'var(--fg-2)',
            textTransform: 'capitalize',
            cursor: 'pointer',
          }}
        >
          {t}
        </button>
      ))}
    </div>
  );
}
