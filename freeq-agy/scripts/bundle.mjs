#!/usr/bin/env node
/**
 * Bundle `src/server.ts` into a self-contained `dist/server.js` so the
 * plugin works from an installed copy without `node_modules`.
 */
import { chmodSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { build } from "esbuild";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const outfile = join(root, "dist", "server.js");

await build({
  entryPoints: [join(root, "src", "server.ts")],
  outfile,
  bundle: true,
  platform: "node",
  target: "node22",
  format: "esm",
  // Some dependencies still `require` Node built-ins.
  banner: {
    js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);",
  },
  logLevel: "warning",
});

chmodSync(outfile, 0o755);
