import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  redirects: async () => [
    // Nested doc paths → flat doc paths
    { source: '/docs/getting-started/consumer', destination: '/docs/consumer', permanent: true },
    { source: '/docs/getting-started/publisher', destination: '/docs/publisher', permanent: true },
    { source: '/docs/getting-started/auditor', destination: '/docs/publisher', permanent: true },
    { source: '/docs/guides/ci', destination: '/docs/ci', permanent: true },
    { source: '/docs/guides/key-rotation', destination: '/docs/key-management', permanent: true },
    { source: '/docs/guides/key-management', destination: '/docs/key-management', permanent: true },
    { source: '/docs/reference/policy', destination: '/docs/policy', permanent: true },
    { source: '/docs/reference/api', destination: '/docs/api', permanent: true },
  ],
};

export default nextConfig;
