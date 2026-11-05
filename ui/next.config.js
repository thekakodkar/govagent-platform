/** @type {import('next').NextConfig} */
const apiOrigin = process.env.PLATFORM_API_ORIGIN || "http://127.0.0.1:8070";
const exporting = process.env.NEXT_OUTPUT === "export";

const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  images: { unoptimized: true },
  trailingSlash: true,
  ...(exporting ? { output: "export" } : {}),
};

if (!exporting) {
  nextConfig.rewrites = async () => [
    { source: "/platform/v1/:path*", destination: `${apiOrigin}/platform/v1/:path*` },
    { source: "/tenant/v1/:path*", destination: `${apiOrigin}/tenant/v1/:path*` },
    { source: "/docs", destination: `${apiOrigin}/docs` },
    { source: "/docs/:path*", destination: `${apiOrigin}/docs/:path*` },
    { source: "/openapi.json", destination: `${apiOrigin}/openapi.json` },
    { source: "/redoc", destination: `${apiOrigin}/redoc` },
  ];
}

module.exports = nextConfig;
