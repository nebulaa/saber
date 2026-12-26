import { join } from "node:path";

// The app imports shared code from packages/core, so the build root is the repository.
const root = join(import.meta.dirname, "../..");

/** @type {import("next").NextConfig} */
export default {
  poweredByHeader: false,
  images: { unoptimized: true },
  outputFileTracingRoot: root,
  turbopack: { root },
};
