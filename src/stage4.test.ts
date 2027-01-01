import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirUiServer } from "./ui/server.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Stage 4: Secure Local Web Dashboard UI", () => {
  it("serves hardened HTML, enforces session token and same-origin checks, and never returns plaintext secrets", async () => {
    const dir = makeTempDir("keyweir-ui-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "test-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const secretVal = ["sk", "ant", "UI_SECRET_NEVER_LEAK_777888999000abcdef"].join("-");
      vault.setSecret({ name: "anthropic", value: secretVal }, "test-master-pass-123");
      const audit = new AuditLogger(dir);

      const ui = new KeyweirUiServer({ vault, audit, port: 0 });
      const started = await ui.start();
      const token = ui.getSessionToken();

      try {
        // 1) Root HTML loads with strict CSP and no plaintext secret
        const htmlRes = await fetch(started.baseUrl);
        assert.equal(htmlRes.status, 200);
        assert.ok(htmlRes.headers.get("content-security-policy")?.includes("frame-ancestors 'none'"));
        const html = await htmlRes.text();
        assert.equal(html.includes(secretVal), false);
        assert.equal(html.includes(token), false);

        // 1b) Nonce-protected dashboard <script> parses cleanly with zero JS syntax errors
        const scriptMatch = html.match(/<script(?:\s+nonce="[^"]+")?>([\s\S]*?)<\/script>/);
        assert.ok(scriptMatch && scriptMatch[1]);
        assert.doesNotThrow(() => new Function(scriptMatch[1]!));

        // 2) Missing session token rejected with 401
        const unauth = await fetch(`${started.baseUrl}/api/overview`);
        assert.equal(unauth.status, 401);

        // 3) Cross-origin attacker rejected with 403
        const csrf = await fetch(`${started.baseUrl}/api/overview`, {
          headers: {
            "x-keyweir-session": token,
            origin: "https://evil.attacker.example",
          },
        });
        assert.equal(csrf.status, 403);

        // 4) Authenticated overview returns masked data only
        const okRes = await fetch(`${started.baseUrl}/api/overview`, {
          headers: { "x-keyweir-session": token },
        });
        assert.equal(okRes.status, 200);
        const bodyText = await okRes.text();
        assert.equal(bodyText.includes(secretVal), false);
        assert.equal(bodyText.includes("anthropic"), true);

        // 5) Kill switch toggles cleanly via API
        const haltRes = await fetch(`${started.baseUrl}/api/kill-switch`, {
          method: "POST",
          headers: { "x-keyweir-session": token, "content-type": "application/json" },
          body: JSON.stringify({ enabled: true, reason: "ui test" }),
        });
        assert.equal(haltRes.status, 200);
        assert.equal(vault.getSettings().killSwitch, true);
      } finally {
        await ui.stop();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
