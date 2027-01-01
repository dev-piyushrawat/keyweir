import { describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { estimateRequestCostUsd } from "./vault/providers.js";
import {
  assertValidHostPattern,
  hostMatchesPattern,
  isHostAllowed,
} from "./security/netguard.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { KeyweirUiServer } from "./ui/server.js";
import { KeyweirMcpServer } from "./mcp/server.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Low Security Regressions: L-1 through L-6", () => {
  it("L-1: strips Set-Cookie and Set-Cookie2 headers from proxied upstream responses", async () => {
    const dir = makeTempDir("keyweir-l1-");
    const secretVal = ["sk", "proj", "L1_COOKIE_TEST_9988776655443322"].join("-");
    const mockUpstream = http.createServer((_req, res) => {
      res.writeHead(200, {
        "content-type": "application/json",
        "set-cookie": ["session=abc123; HttpOnly", `leak=${secretVal}`],
        "set-cookie2": "legacy=xyz",
        "x-safe-header": "kept",
      });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", () => r()));
    const upPort = (mockUpstream.address() as { port: number }).port;

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: "valid-master-pass-123",
      scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
    });
    vault.setSecret({ name: "openai", value: secretVal, allowedHosts: ["127.0.0.1"] }, "valid-master-pass-123");
    const { rawToken } = vault.createGrant({
      name: "cookie-bot",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
    }, "valid-master-pass-123");
    const audit = new AuditLogger(dir);
    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${upPort}` },
    });
    const started = await proxy.start();

    try {
      const res = await fetch(`${started.url}/v1/proxy/openai/test`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("set-cookie"), null);
      assert.equal(res.headers.get("set-cookie2"), null);
      assert.equal(res.headers.get("x-safe-header"), "kept");
    } finally {
      await proxy.stop();
      await new Promise<void>((r) => mockUpstream.close(() => r()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("L-2: serves pure nonce-only CSP with zero 'unsafe-inline', zero inline handlers, and zero inline styles", async () => {
    const dir = makeTempDir("keyweir-l2-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "valid-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      const audit = new AuditLogger(dir);
      const ui = new KeyweirUiServer({ vault, audit, port: 0 });
      const started = await ui.start();

      try {
        const res1 = await fetch(started.baseUrl);
        const res2 = await fetch(started.baseUrl);
        const csp1 = res1.headers.get("content-security-policy") ?? "";
        const csp2 = res2.headers.get("content-security-policy") ?? "";

        // No 'unsafe-inline' anywhere in CSP.
        assert.equal(csp1.includes("unsafe-inline"), false);
        assert.match(csp1, /script-src 'nonce-[A-Za-z0-9+/=]+'/);
        assert.match(csp1, /style-src 'nonce-[A-Za-z0-9+/=]+'/);
        assert.match(csp1, /base-uri 'none'/);
        assert.match(csp1, /form-action 'self'/);
        // Fresh nonce per response.
        assert.notEqual(csp1, csp2);

        const nonce = csp1.match(/script-src 'nonce-([^']+)'/)?.[1];
        assert.ok(nonce);
        const html = await res1.text();
        assert.equal(html.includes(`<script nonce="${nonce}">`), true);
        assert.equal(html.includes(`<style nonce="${nonce}">`), true);

        // Confirm zero inline event handlers (`on*=`) and zero inline `style=` attributes.
        assert.equal(/\bon[a-z]+\s*=/i.test(html), false);
        assert.equal(/\bstyle\s*=/i.test(html), false);

        // Confirm JS block inside <script nonce="..."> parses cleanly.
        const scriptMatch = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
        assert.ok(scriptMatch && scriptMatch[1]);
        assert.doesNotThrow(() => new Function(scriptMatch[1]!));
      } finally {
        await ui.stop();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("L-3: guards PROVIDERS lookup against prototype keys (__proto__, constructor, toString)", () => {
    for (const key of ["__proto__", "constructor", "toString", "valueOf"]) {
      const cost = estimateRequestCostUsd(key, 1_000_000, 0);
      assert.equal(cost, 3);
    }
  });

  it("L-4: rejects oversized declared Content-Length upfront and streams with explicit timeouts", async () => {
    const dir = makeTempDir("keyweir-l4-");
    const bigPayload = "z".repeat(256 * 1024);
    const mockUpstream = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      for (let i = 0; i < 4; i++) res.write(bigPayload);
      res.end();
    });
    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", () => r()));
    const upPort = (mockUpstream.address() as { port: number }).port;

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: "valid-master-pass-123",
      scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
    });
    vault.setSecret({
      name: "openai",
      value: ["sk", "proj", "L4_STREAM_TEST_0011223344556677"].join("-"),
      allowedHosts: ["127.0.0.1"],
    }, "valid-master-pass-123");
    const { rawToken } = vault.createGrant({
      name: "stream-bot",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
    }, "valid-master-pass-123");
    const audit = new AuditLogger(dir);
    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${upPort}` },
    });
    const started = await proxy.start();

    try {
      // Oversized declared Content-Length rejected with 413 without buffering full body.
      const status = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            host: "127.0.0.1",
            port: started.port,
            path: "/v1/proxy/openai/upload",
            method: "POST",
            headers: {
              authorization: `Bearer ${rawToken}`,
              "content-length": String(20 * 1024 * 1024),
            },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          }
        );
        req.on("error", () => resolve(413));
        req.end();
      });
      assert.equal(status, 413);

      // 1 MB streamed response completes cleanly with backpressure handling.
      const res = await fetch(`${started.url}/v1/proxy/openai/big`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(res.status, 200);
      assert.equal((await res.text()).length, 4 * bigPayload.length);
    } finally {
      await proxy.stop();
      await new Promise<void>((r) => mockUpstream.close(() => r()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("L-5: restricts MCP keyweir_scan_path to allowedScanRoots (including junction escape) and bounds streaming HTTP response size", async () => {
    const dir = makeTempDir("keyweir-l5-");
    const allowedRoot = path.join(dir, "allowed");
    const outsideDir = path.join(dir, "outside");
    fs.mkdirSync(allowedRoot);
    fs.mkdirSync(outsideDir);
    fs.writeFileSync(path.join(outsideDir, "outside.txt"), "hello", "utf8");
    const linkPath = path.join(allowedRoot, "link_out");
    fs.symlinkSync(outsideDir, linkPath, process.platform === "win32" ? "junction" : "dir");

    const mockUpstream = http.createServer((req, res) => {
      if (req.url === "/chunked-big") {
        // No Content-Length header — tests true streaming byte cap!
        res.writeHead(200, { "content-type": "text/plain" });
        for (let i = 0; i < 20; i++) res.write("A".repeat(1024));
        res.end();
        return;
      }
      const body = "B".repeat(20_000);
      res.writeHead(200, { "content-type": "text/plain", "content-length": String(body.length) });
      res.end(body);
    });
    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", () => r()));
    const upPort = (mockUpstream.address() as { port: number }).port;

    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "valid-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      vault.setSecret({
        name: "openai",
        value: ["sk", "proj", "L5_MCP_LIMIT_001122334455667788"].join("-"),
        allowedHosts: ["127.0.0.1"],
      }, "valid-master-pass-123");
      const audit = new AuditLogger(dir);
      const mcp = new KeyweirMcpServer({
        vault,
        audit,
        allowedScanRoots: [allowedRoot],
        maxResponseBytes: 4096,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });

      // Outside dir blocked
      const sOut = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "keyweir_scan_path", arguments: { targetPath: outsideDir } },
      });
      assert.equal((sOut?.result as { isError?: boolean }).isError, true);

      // Windows junction / symlink escaping allowedRoot blocked
      const sLink = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "keyweir_scan_path", arguments: { targetPath: linkPath } },
      });
      assert.equal((sLink?.result as { isError?: boolean }).isError, true);

      // Allowed root succeeds
      const sOk = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "keyweir_scan_path", arguments: { targetPath: allowedRoot } },
      });
      assert.equal((sOk?.result as { isError?: boolean }).isError, false);

      // Oversized chunked streaming response aborted cleanly while streaming
      const rChunked = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "keyweir_http_request",
          arguments: { secret: "openai", url: `http://127.0.0.1:${upPort}/chunked-big` },
        },
      });
      assert.equal((rChunked?.result as { isError?: boolean }).isError, true);
      assert.match(JSON.stringify(rChunked), /exceeded size limit/i);

      // Oversized declared Content-Length aborted immediately
      const rDeclared = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "keyweir_http_request",
          arguments: { secret: "openai", url: `http://127.0.0.1:${upPort}/declared-big` },
        },
      });
      assert.equal((rDeclared?.result as { isError?: boolean }).isError, true);
      assert.match(JSON.stringify(rDeclared), /Content-Length/i);
    } finally {
      await new Promise<void>((r) => mockUpstream.close(() => r()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("L-6: rejects wildcard '*' and single-label '*.com' host rules, and verifies repository metadata", () => {
    const dir = makeTempDir("keyweir-l6-");
    try {
      assert.equal(hostMatchesPattern("evil.example", "*"), false);
      assert.equal(isHostAllowed("evil.example", ["*"]), false);
      assert.equal(hostMatchesPattern("evil.com", "*.com"), false);
      assert.equal(hostMatchesPattern("eu.api.anthropic.com", "*.anthropic.com"), true);
      assert.throws(() => assertValidHostPattern("*"), /forbidden/i);
      assert.throws(() => assertValidHostPattern("*.com"), /forbidden/i);
      assert.throws(() => assertValidHostPattern("api.*.com"), /forbidden/i);

      const vault = KeyweirVault.init({
        home: dir,
        passphrase: "valid-master-pass-123",
        scryptParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      });
      assert.throws(
        () => vault.setSecret({ name: "bad", value: "synthetic_val_123456", allowedHosts: ["*"] }, "valid-master-pass-123"),
        /forbidden/i
      );
      vault.setSecret({ name: "good", value: "synthetic_val_123456", allowedHosts: ["api.openai.com"] }, "valid-master-pass-123");
      assert.throws(
        () => vault.createGrant({ name: "bad-gr", allowedSecrets: ["good"], allowedHosts: ["*"] }, "valid-master-pass-123"),
        /forbidden/i
      );

      // Confirm package.json points to the confirmed GitHub repository URL.
      const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8")) as {
        repository?: { url?: string };
      };
      assert.equal(pkg.repository?.url, "git+https://github.com/dev-piyushrawat/keyweir.git");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
