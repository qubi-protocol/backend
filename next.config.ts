import type { NextConfig } from 'next';

const config: NextConfig = {
  poweredByHeader: false,
  serverExternalPackages: ['@qubi-protocol/sdk'],
  outputFileTracingIncludes: {
    '/api/\\[\\[\\.\\.\\.path\\]\\]': ['./evidence/*.json'],
  },
};

export default config;
