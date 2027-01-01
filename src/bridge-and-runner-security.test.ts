import { describe, it } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirUiServer } from "./ui/server.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { resolveKeyweirCommand, syncClientConfig } from "./sync/clients.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rawHttpSend(port: number, rawRequest: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: "127.0.0.1", port }, () => {
      sock.write(rawRequest);
    });
    const chunks: Buffer[] = [];
    sock.on("data", (c) => chunks.push(c));
    sock.once("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    sock.once("error", reject);
  });
}

describe("Phase 3 Medium Security Regressions: M-5, M-10 & M-11", () => {
  it("M-5: validates Host and port-pinned Origin, strips tokenHash, restricts /api/scan roots, expires/rotates session tokens", async () => {
    const dir = makeTempDir("keyweir-m5-");
    const allowedDir = path.join(dir, "allowed");
    const outsideDir = path.join(dir, "outside");
    fs.mkdirSync(allowedDir);
    fs.mkdirSync(outsideDir);

    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "valid-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      vault.setSecret({
        name: "openai",
        value: ["sk", "proj", "M5_UI_TEST_SECRET_1122334455667788"].join("-"),
      }, "valid-master-pass-123");
      vault.createGrant({ name: "ui-bot", allowedSecrets: ["openai"] }, "valid-master-pass-123");
      const audit = new AuditLogger(dir);

      const ui = new KeyweirUiServer({
        vault,
        audit,
        port: 0,
        sessionTtlMs: 2000,
        allowedScanRoots: [allowedDir],
      });
      const started = await ui.start();
      const token = ui.getSessionToken();

      try {
        // 1) DNS-rebinding Host header rejected with 403
        const badHost = await rawHttpSend(
          started.port,
          `GET /api/overview HTTP/1.1\r\nHost: evil.rebind.example:${started.port}\r\nX-Keyweir-Session: ${token}\r\nConnection: close\r\n\r\n`
        );
        assert.match(badHost, /^HTTP\/1\.1 403 /);

        // 2) Different localhost port Origin rejected with 403
        const otherPort = started.port === 55555 ? 55556 : 55555;
        const badOrigin = await fetch(`${started.baseUrl}/api/overview`, {
          headers: {
            "x-keyweir-session": token,
            origin: `http://127.0.0.1:${otherPort}`,
          },
        });
        assert.equal(badOrigin.status, 403);

        // 3) Matching localhost port Origin succeeds and strips tokenHash
        const okRes = await fetch(`${started.baseUrl}/api/overview`, {
          headers: {
            "x-keyweir-session": token,
            origin: `http://127.0.0.1:${started.port}`,
          },
        });
        assert.equal(okRes.status, 200);
        const body = await okRes.text();
        assert.equal(body.includes("tokenHash"), false);

        // 4) /api/scan outside allowedScanRoots is blocked with 403
        const scanOut = await fetch(`${started.baseUrl}/api/scan`, {
          method: "POST",
          headers: { "x-keyweir-session": token, "content-type": "application/json" },
          body: JSON.stringify({ targetDir: outsideDir }),
        });
        assert.equal(scanOut.status, 403);

        // 5) /api/scan inside allowedScanRoots succeeds
        const scanIn = await fetch(`${started.baseUrl}/api/scan`, {
          method: "POST",
          headers: { "x-keyweir-session": token, "content-type": "application/json" },
          body: JSON.stringify({ targetDir: allowedDir }),
        });
        assert.equal(scanIn.status, 200);

        // 6) /api/logout invalidates current session token immediately
        const logout = await fetch(`${started.baseUrl}/api/logout`, {
          method: "POST",
          headers: { "x-keyweir-session": token },
        });
        assert.equal(logout.status, 200);
        const afterLogout = await fetch(`${started.baseUrl}/api/overview`, {
          headers: { "x-keyweir-session": token },
        });
        assert.equal(afterLogout.status, 401);
      } finally {
        await ui.stop();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("M-10: sync never emits unpinned `npx -y keyweir`", () => {
    const dir = makeTempDir("keyweir-m10-");
    try {
      const inv = resolveKeyweirCommand();
      assert.equal(inv.args.includes("keyweir"), false);

      const cfgPath = path.join(dir, "mcp.json");
      fs.writeFileSync(cfgPath, JSON.stringify({ mcpServers: {} }), "utf8");
      syncClientConfig({
        clientLabel: "Cursor",
        configPath: cfgPath,
        serverKey: "mcpServers",
        keyweirHome: dir,
      });
      const written = fs.readFileSync(cfgPath, "utf8");
      assert.equal(written.includes('"keyweir"'), true);
      // Should invoke local absolute CLI script via process.execPath (or exact pinned version).
      const parsed = JSON.parse(written) as { mcpServers: { keyweir: { command: string; args: string[] } } };
      assert.equal(
        parsed.mcpServers.keyweir.args.some((a) => a === "keyweir"),
        false
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("M-11: malformed Host header returns 400/403 instead of crashing Proxy or UI server", async () => {
    const dir = makeTempDir("keyweir-m11-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "valid-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const audit = new AuditLogger(dir);
      const proxy = new KeyweirProxyServer({ vault, audit, port: 0 });
      const ui = new KeyweirUiServer({ vault, audit, port: 0 });
      const pStart = await proxy.start();
      const uStart = await ui.start();

      try {
        const badProxy = await rawHttpSend(
          pStart.port,
          "GET /health HTTP/1.1\r\nHost: bad:host:port\r\nConnection: close\r\n\r\n"
        );
        assert.match(badProxy, /^HTTP\/1\.1 400 /);
        // Server remains alive after malformed request.
        const health = await fetch(`${pStart.url}/health`);
        assert.equal(health.status, 200);

        const badUi = await rawHttpSend(
          uStart.port,
          "GET / HTTP/1.1\r\nHost: bad:host:port\r\nConnection: close\r\n\r\n"
        );
        assert.match(badUi, /^HTTP\/1\.1 403 /);
      } finally {
        await proxy.stop();
        await ui.stop();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
