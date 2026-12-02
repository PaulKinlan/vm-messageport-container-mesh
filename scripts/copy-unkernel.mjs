import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const VERSION = "0.3.0-261202-b033dc7";

const srcDist = path.join(root, "node_modules", "unkernel", "dist");
const targetDir = path.join(root, "public", "vendor", "unkernel", VERSION);

const FILES_TO_COPY = [
  "web.mjs",
  "unkernel.wasm",
  "_chunks/core.mjs",
  "_chunks/rolldown-runtime.mjs",
];

for (const rel of FILES_TO_COPY) {
  const from = path.join(srcDist, rel);
  const to = path.join(targetDir, rel);
  if (!fs.existsSync(from)) {
    throw new Error(`Missing unkernel dist artifact: ${from}`);
  }
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.copyFileSync(from, to);
}

console.log(
  `Copied ${FILES_TO_COPY.length} unkernel ${VERSION} artifacts to ${path.relative(root, targetDir)}`
);
