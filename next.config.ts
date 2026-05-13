import path from "node:path";
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // All cryptographic operations happen client-side via WebCrypto.
  // We keep the config intentionally minimal.
  reactStrictMode: true,
  // Pin the Turbopack root to this directory so the outer workspace lockfile
  // is not mistakenly picked up.
  turbopack: {
    root: path.resolve(__dirname),
  },
};

export default nextConfig;
