import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'npmvc — supply chain credentials for npm',
  description: 'Stop supply chain attacks at install time.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500;600&display=swap" rel="stylesheet" />
      </head>
      <body style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>
        <nav className="nav">
          <a href="/" className="nav-brand">
            <svg width={22} height={22} viewBox="0 0 22 22" fill="none">
              <path d="M11 1.5 L20 6.5 L20 15.5 L11 20.5 L2 15.5 L2 6.5 Z" stroke="var(--signal-pass)" strokeWidth="1.4" fill="none" />
              <path d="M11 6 L15.5 8.5 L15.5 13.5 L11 16 L6.5 13.5 L6.5 8.5 Z" fill="var(--signal-pass)" fillOpacity="0.22" stroke="var(--signal-pass)" strokeWidth="1" />
              <circle cx="11" cy="11" r="1.6" fill="var(--signal-pass)" />
            </svg>
            npmvc
          </a>
          <div className="nav-links">
            <a href="/" className="nav-link">Home</a>
            <a href="/explore" className="nav-link">Explore</a>
            <a href="/docs" className="nav-link">Docs</a>
          </div>
          <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 12 }}>
            <a href="https://github.com/ajna-inc/npmvc" className="btn btn-ghost btn-sm" target="_blank" rel="noopener noreferrer">
              GitHub
            </a>
          </div>
        </nav>
        <main style={{ flex: 1, display: 'flex', flexDirection: 'column' }}>{children}</main>
        <footer className="footer">
          <span className="mono" style={{ color: 'var(--fg-2)' }}>npmvc.com</span>
          <span>·</span>
          <span>Supply chain credentials for npm</span>
          <div style={{ marginLeft: 'auto', display: 'flex', gap: 20 }}>
            <a href="/docs">Docs</a>
            <a href="/explore">Explore</a>
            <a href="https://github.com/ajna-inc/npmvc">Source</a>
          </div>
        </footer>
      </body>
    </html>
  );
}
