#!/usr/bin/env node
/**
 * Build the sibling packages this one links to (`freeq-sdk-js`,
 * `freeq-bot-kit-js`, `freeq-harness-kit`) when their `dist/index.js` is
 * missing. Idempotent: skips anything already built.
 */
import { existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const deps = ["freeq-sdk-js", "freeq-bot-kit-js", "freeq-harness-kit"];

for (const name of deps) {
  const dir = resolve(here, "..", "..", name);
  if (!existsSync(dir)) {
    console.error(`[build-deps] ${name} not found at ${dir} — skipping.`);
    continue;
  }
  if (existsSync(join(dir, "dist", "index.js"))) continue;

  console.error(`[build-deps] building ${name}…`);
  try {
    if (!existsSync(join(dir, "node_modules"))) {
      execFileSync("npm", ["install", "--silent"], { cwd: dir, stdio: "inherit" });
    }
    execFileSync("npm", ["run", "build", "--silent"], { cwd: dir, stdio: "inherit" });
  } catch (err) {
    console.error(
      `[build-deps] could not build ${name}: ${err.message}\n` +
        `  Build it by hand:  cd ${dir} && npm install && npm run build`,
    );
    process.exit(1);
  }
}
