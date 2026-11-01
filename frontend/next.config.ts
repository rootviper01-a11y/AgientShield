import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "standalone",

  // Strict mode for React — catches common errors in development
  reactStrictMode: true,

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
        destination: "/agents",
        permanent: false,
      },
    ];
  },
};

export default nextConfig;
