import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";
import { AuditLogger } from "./vault/audit.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Audit key initialization concurrency", () => {
  it("serializes simultaneous .audit.key creation across processes with one shared key and intact chain", async () => {
    const auditUrl = pathToFileURL(path.resolve("dist/vault/audit.js")).href;
    // Run multiple rounds against fresh dirs so any Windows rename/init race reproduces reliably.
    for (let round = 0; round < 5; round++) {
      const dir = makeTempDir(`kw-audit-race-${round}-`);
      try {
        const script = (idx: number) =>
          `import(${JSON.stringify(auditUrl)}).then(({ AuditLogger }) => {` +
          ` const a = new AuditLogger(${JSON.stringify(dir)});` +
          ` a.log({ kind: "vault_op", detail: "race-" + ${idx} });` +
          `}).catch((e) => { console.error(e && e.stack ? e.stack : String(e)); process.exit(1); });`;

        const results = await Promise.all(
          Array.from({ length: 6 }, (_, idx) =>
            new Promise<{ status: number | null; stderr: string }>((resolve) => {
              const child = spawn(process.execPath, ["--input-type=module", "-e", script(idx)], {
                stdio: ["ignore", "pipe", "pipe"],
                windowsHide: true,
              });
              let stderr = "";
              child.stderr.setEncoding("utf8");
              child.stderr.on("data", (c: string) => { stderr += c; });
              child.once("close", (code) => resolve({ status: code, stderr }));
            })
          )
        );

        for (const r of results) {
          assert.equal(r.status, 0, `Round ${round} worker failed: ${r.stderr}`);
        }
        const verifier = new AuditLogger(dir);
        const v = verifier.verify();
        assert.equal(v.valid, true, `Round ${round} audit verify failed: ${v.reason ?? ""}`);
        assert.equal(v.count, 6);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });
});
