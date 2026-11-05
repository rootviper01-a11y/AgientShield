import type { NextConfig } from "next";

const standaloneOutput = process.env.NEXT_STANDALONE_OUTPUT !== "false";

const nextConfig: NextConfig = {
  // Docker keeps standalone packaging; local builds can opt out of copying the
  // traced node_modules tree with NEXT_STANDALONE_OUTPUT=false.
  output: standaloneOutput ? "standalone" : undefined,

  // Strict mode for React — catches common errors in development
  reactStrictMode: true,
  // Keep builds predictable on smaller Windows development hosts.
  experimental: { cpus: 1 },

  // Security headers applied to all responses
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          {
            key: "X-Content-Type-Options",
            value: "nosniff",
          },
          {
            key: "X-Frame-Options",
            value: "DENY",
          },
          {
            key: "X-XSS-Protection",
            value: "1; mode=block",
          },
          {
            key: "Referrer-Policy",
            value: "strict-origin-when-cross-origin",
          },
          {
            key: "Permissions-Policy",
            value: "camera=(), microphone=(), geolocation=()",
          },
        ],
      },
    ];
  },

  // Redirect root to dashboard (dashboard is auth-gated server-side)
  async redirects() {
    return [
      {
        source: "/",
        destination: "/overview",
        permanent: false,
      },
    ];
  },
};

export default nextConfig;
