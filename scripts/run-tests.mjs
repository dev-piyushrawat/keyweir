import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distDir = path.join(rootDir, "dist");

function findTestFiles(dir, out = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      findTestFiles(fullPath, out);
    } else if (entry.isFile() && entry.name.endsWith(".test.js")) {
      out.push(fullPath);
    }
  }
  return out;
}

if (!fs.existsSync(distDir) || !fs.statSync(distDir).isDirectory()) {
  console.error(`Error: Compiled output directory not found: ${distDir}`);
  console.error("Run `npm run build:test` before running tests.");
  process.exit(1);
}

const testFiles = findTestFiles(distDir).sort((a, b) => a.localeCompare(b));
if (testFiles.length === 0) {
  console.error(`Error: No compiled *.test.js files found under ${distDir}`);
  process.exit(1);
}

const result = spawnSync(process.execPath, ["--test", ...testFiles], {
  stdio: "inherit",
});

if (result.error) {
  console.error(`Error: Failed to invoke node --test: ${result.error.message}`);
  process.exit(1);
}
if (result.signal) {
  console.error(`Error: node --test terminated by signal ${result.signal}`);
  process.exit(1);
}
process.exit(result.status ?? 1);
