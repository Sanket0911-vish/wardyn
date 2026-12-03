import type { NextConfig } from "next";

const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";
const FIREBASE_AUTH_DOMAIN = process.env.NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN;

const nextConfig: NextConfig = {
  allowedDevOrigins: ["127.0.0.1", "localhost", "10.238.98.206"],
  async headers() {
    const frameSrc = [
      "'self'",
      "https://*.firebaseapp.com",
      "https://*.web.app",
      "https://accounts.google.com",
      "https://www.google.com",
    ];
    if (FIREBASE_AUTH_DOMAIN) frameSrc.push(`https://${FIREBASE_AUTH_DOMAIN}`);

    const csp = [
      "default-src 'self'",
      "base-uri 'self'",
      "form-action 'self'",
      "frame-ancestors 'none'",
      "object-src 'none'",
      "script-src 'self' 'unsafe-inline' https://apis.google.com https://www.gstatic.com https://www.google.com",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: https:",
      "font-src 'self' data:",
      `frame-src ${frameSrc.join(" ")}`,
      "connect-src 'self' https: wss: http://localhost:8000 ws://localhost:8000",
      "upgrade-insecure-requests",
    ].join("; ");
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "Content-Security-Policy", value: csp },
          { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        ],
      },
    ];
  },
  async rewrites() {
    return [
      {
        source: "/api/:path*",
        destination: `${API_URL}/:path*`,
      },
    ];
  },

  async redirects() {
    return [
      { source: "/signin", destination: "/login", permanent: false },
      { source: "/auth", destination: "/login", permanent: false },
    ];
  },
};

export default nextConfig;
