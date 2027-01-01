import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";
import { AuditLogger } from "./vault/audit.js";
import { secretFingerprint } from "./vault/crypto.js";
import { KeyweirVault } from "./vault/store.js";
import {
  KeyweirMcpServer,
  MAX_MCP_CONCURRENT_REQUESTS,
  MAX_MCP_LINE_BYTES,
} from "./mcp/server.js";
import { resolveUniqueHandle, syncClientConfig } from "./sync/clients.js";
import { scanText } from "./scanner/scanner.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "phase5-audit-passphrase-12345";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function synthGh(body: string): string {
  return ["ghp", body].join("_");
}

describe("Audit Phase 5 Regressions: B-L5, B-L6, B-L7, B-L8 & B-L9", () => {
  it("B-L5: README documents x-keyweir-session header without claiming session cookie support", () => {
    const readme = fs.readFileSync(path.resolve("README.md"), "utf8");
    assert.equal(/session cookie/i.test(readme), false);
    assert.match(readme, /x-keyweir-session/);
    assert.match(readme, /#30-second-quickstart/);
    assert.match(readme, /## 30-Second Quickstart/);
  });

  it("B-L6: serveStdio enforces line-size limits, malformed-JSON handling, concurrency bounds, backpressure, and error cleanup", async () => {
    const dir = makeTempDir("keyweir-bl6-mcp-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);
      const mcp = new KeyweirMcpServer({ vault, audit });

      assert.equal(MAX_MCP_LINE_BYTES, 1 * 1024 * 1024);
      assert.equal(MAX_MCP_CONCURRENT_REQUESTS, 8);

      // 1. Oversized split line returns -32600, malformed JSON returns -32700 without echo,
      //    non-object returns -32600, and following valid ping succeeds.
      const input = new PassThrough();
      const output = new PassThrough();
      const replies: Array<Record<string, unknown>> = [];
      let outBuf = "";
      output.setEncoding("utf8");
      output.on("data", (chunk: string) => {
        outBuf += chunk;
        let idx: number;
        while ((idx = outBuf.indexOf("\n")) !== -1) {
          const line = outBuf.slice(0, idx).trim();
          outBuf = outBuf.slice(idx + 1);
          if (line) replies.push(JSON.parse(line) as Record<string, unknown>);
        }
      });

      const handle = mcp.serveStdio({ input, output, maxLineBytes: 128, maxConcurrent: 2 });
      input.write("X".repeat(90));
      input.write("Y".repeat(90) + "\n");
      input.write("{bad-secret-snippet\n");
      input.write("[1,2,3]\n");
      input.write(JSON.stringify({ jsonrpc: "2.0", id: 42, method: "ping" }) + "\n");
      input.end();

      await new Promise((r) => setTimeout(r, 80));
      handle.close();

      assert.equal(replies.length, 4);
      assert.equal((replies[0]!.error as { code: number }).code, -32600);
      assert.equal((replies[1]!.error as { code: number }).code, -32700);
      assert.equal(JSON.stringify(replies[1]).includes("bad-secret-snippet"), false);
      assert.equal((replies[2]!.error as { code: number }).code, -32600);
      assert.equal(replies[3]!.id, 42);
      assert.deepEqual(replies[3]!.result, {});

      // 2. Concurrency limit and pause/resume backpressure.
      let active = 0;
      let maxSeen = 0;
      let pauseCalls = 0;
      let resumeCalls = 0;
      const slowMcp = new KeyweirMcpServer({ vault, audit });
      const origHandle = slowMcp.handleMessage.bind(slowMcp);
      slowMcp.handleMessage = async (req) => {
        active += 1;
        maxSeen = Math.max(maxSeen, active);
        await new Promise((r) => setTimeout(r, 35));
        active -= 1;
        return origHandle(req);
      };

      const in2 = new PassThrough();
      const out2 = new PassThrough();
      const origPause = in2.pause.bind(in2);
      const origResume = in2.resume.bind(in2);
      in2.pause = () => { pauseCalls += 1; return origPause(); };
      in2.resume = () => { resumeCalls += 1; return origResume(); };
      const concReplies: string[] = [];
      out2.setEncoding("utf8");
      out2.on("data", (c: string) => {
        for (const l of c.split("\n")) {
          if (l.trim()) concReplies.push(l.trim());
        }
      });

      const h2 = slowMcp.serveStdio({ input: in2, output: out2, maxConcurrent: 2 });
      const batch = Array.from({ length: 6 }, (_, i) =>
        JSON.stringify({ jsonrpc: "2.0", id: i + 1, method: "ping" })
      ).join("\n") + "\n";
      in2.write(batch);
      await new Promise((r) => setTimeout(r, 250));
      h2.close();

      assert.equal(concReplies.length, 6);
      assert.ok(maxSeen <= 2, `Expected maxSeen <= 2, got ${maxSeen}`);
      assert.ok(pauseCalls >= 1);
      assert.ok(resumeCalls >= 1);

      // 3. Stream errors clean up cleanly without unhandled exceptions.
      const inErr = new PassThrough();
      const outErr = new PassThrough();
      mcp.serveStdio({ input: inErr, output: outErr });
      inErr.emit("error", new Error("Simulated stdin error"));

      const inOutErr = new PassThrough();
      const outBreak = new PassThrough();
      mcp.serveStdio({ input: inOutErr, output: outBreak });
      outBreak.emit("error", new Error("Simulated EPIPE"));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-L7: resolves 3+-way hash-prefix collisions uniquely and guards detectClients with Object.hasOwn", () => {
    const dir = makeTempDir("keyweir-bl7-");
    try {
      // 1. Direct 3-way and 4-way collision check via resolveUniqueHandle().
      const fp = "abcdef123456";
      const store = new Map<string, string>([
        ["openai", "111111111111"],
        ["openai_abcdef", "222222222222"],
        ["openai_abcdef123456", "333333333333"],
      ]);
      const res4 = resolveUniqueHandle("openai", fp, (h) => store.get(h));
      assert.equal(res4.status, "renamed");
      assert.equal(store.has(res4.handle), false);
      assert.match(res4.handle, /^openai_abcdef12_2$/);

      // Exact fingerprint match returns duplicate instead of renaming or overwriting.
      store.set(res4.handle, fp);
      const dup = resolveUniqueHandle("openai", fp, (h) => store.get(h));
      assert.equal(dup.status, "duplicate");
      assert.equal(dup.handle, res4.handle);

      // 2. syncClientConfig preserves distinct secrets on 3-way collision (base + _fp6 both pre-seeded).
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const keyC = ["sk", "proj", "CollisionKeyC_9mN2pQ5rS8tU1vW4xY7zA0bC"].join("-");
      const fpC = secretFingerprint(keyC);
      const keyA = ["sk", "proj", "ExistingKeyA_1aB2cD3eF4gH5iJ6kL7mN8oP"].join("-");
      const keyB = ["sk", "proj", "ExistingKeyB_9qR0sT1uV2wX3yZ4aB5cD6eF"].join("-");
      vault.setSecret({ name: "helper_openai", value: keyA, provider: "openai" }, TEST_PASS);
      vault.setSecret({ name: `helper_openai_${fpC.slice(0, 6)}`, value: keyB, provider: "openai" }, TEST_PASS);
      const origGetGrant = vault.getGrant.bind(vault);
      vault.getGrant = (name: string) =>
        name === "bl7-grant"
          ? {
              id: "gr_bl7",
              name: "bl7-grant",
              tokenHash: "0".repeat(64),
              tokenHint: "kw_ag_bl7",
              allowedSecrets: [`helper_openai_${fpC}`],
              allowedHosts: [],
              allowedMethods: ["GET", "POST"],
              maxRequestsPerMinute: 60,
              maxRequestsTotal: 0,
              unlimitedRequests: true,
              maxBudgetUsd: 0,
              unlimitedBudget: true,
              expiresAt: null,
              revoked: false,
              requestsUsed: 0,
              spendUsd: 0,
              createdAt: new Date().toISOString(),
              lastUsedAt: null,
            }
          : origGetGrant(name);

      const cfgPath = path.join(dir, "mcp.json");
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            helper: {
              command: "node",
              args: ["server.js"],
              env: { OPENAI_API_KEY: keyC },
            },
          },
        }),
        "utf8"
      );
      const syncRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: cfgPath,
        serverKey: "mcpServers",
        vault,
        adminPassphrase: TEST_PASS,
        migratePlaintext: true,
        grantName: "bl7-grant",
        keyweirHome: dir,
      });
      assert.equal(syncRes.migratedSecrets.length, 1);
      assert.equal(vault.getSecret("helper_openai")?.value, keyA);
      assert.equal(vault.getSecret(`helper_openai_${fpC.slice(0, 6)}`)?.value, keyB);
      const assignedHandle = syncRes.migratedSecrets[0]!.handle;
      assert.equal(assignedHandle, `helper_openai_${fpC}`);
      assert.equal(vault.getSecret(assignedHandle)?.value, keyC);

      // 3. detectClients ignores inherited prototype `keyweir` property and array `mcpServers`.
      const fakeHome = path.join(dir, "fakehome");
      const cursorDir = path.join(fakeHome, ".cursor");
      fs.mkdirSync(cursorDir, { recursive: true });
      fs.writeFileSync(path.join(cursorDir, "mcp.json"), JSON.stringify({ mcpServers: {} }), "utf8");
      const clientsUrl = pathToFileURL(path.resolve("dist/sync/clients.js")).href;
      const probe = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `
            import { detectClients } from ${JSON.stringify(clientsUrl)};
            Object.prototype.keyweir = { polluted: true };
            const list = detectClients({ allowedRoots: [${JSON.stringify(fakeHome)}] });
            const cursor = list.find((c) => c.id === "cursor");
            console.log(JSON.stringify({ found: Boolean(cursor), hasKeyweir: cursor?.hasKeyweir }));
          `,
        ],
        {
          env: { ...process.env, HOME: fakeHome, USERPROFILE: fakeHome },
          encoding: "utf8",
        }
      );
      assert.equal(probe.status, 0, probe.stderr);
      const parsed = JSON.parse(probe.stdout.trim()) as { found: boolean; hasKeyweir: boolean };
      assert.equal(parsed.found, true);
      assert.equal(parsed.hasKeyweir, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-L8: fsyncs appends honestly, skips partial trailing lines, and reverse-seeks readRecent without reading entire large logs", () => {
    const dir = makeTempDir("keyweir-bl8-");
    try {
      const logger = new AuditLogger(dir);

      // 1. Verify fsyncSync runs on append AND failure is surfaced before anchor update.
      logger.log({ kind: "vault_op", detail: "seed-1" });
      let fsyncCalls = 0;
      const origFsync = fs.fsyncSync;
      fs.fsyncSync = ((fd: number) => {
        fsyncCalls += 1;
        return origFsync(fd);
      }) as typeof fs.fsyncSync;
      try {
        logger.log({ kind: "vault_op", detail: "seed-2" });
      } finally {
        fs.fsyncSync = origFsync;
      }
      assert.ok(fsyncCalls >= 1);
      assert.equal(logger.getAnchor()?.count, 2);

      // Inject fsyncSync failure -> error propagates and anchor count does NOT advance.
      fs.fsyncSync = (() => {
        throw new Error("Simulated EIO on fsync");
      }) as typeof fs.fsyncSync;
      try {
        assert.throws(() => logger.log({ kind: "vault_op", detail: "must-fail" }), /Simulated EIO/);
      } finally {
        fs.fsyncSync = origFsync;
      }
      assert.equal(logger.getAnchor()?.count, 2);

      // 2. Large (~450 KiB) log tail read must read only tail chunk(s) and preserve UTF-8 ordering.
      const bigHome = path.join(dir, "big");
      fs.mkdirSync(bigHome, { recursive: true });
      const bigLogger = new AuditLogger(bigHome);
      const pad = "x".repeat(450);
      const lines: string[] = [];
      for (let i = 1; i <= 700; i++) {
        lines.push(
          JSON.stringify({
            id: `ev_${i}`,
            timestamp: `2026-01-01T00:00:00.000Z`,
            kind: "vault_op",
            detail: `event-${i}-€✓-${pad}`,
            prevHash: "0".repeat(64),
            hash: "a".repeat(64),
          })
        );
      }
      // Append a partial/corrupt trailing record (no newline) to prove readRecent skips it cleanly.
      fs.writeFileSync(bigLogger.logPath, lines.join("\n") + "\n{\"id\":\"ev_partial", "utf8");
      const totalSize = fs.statSync(bigLogger.logPath).size;
      assert.ok(totalSize > 400 * 1024);

      let bytesReadTotal = 0;
      const origReadSync = fs.readSync;
      fs.readSync = ((fd: number, buf: NodeJS.ArrayBufferView, offset: number, length: number, pos: number | null) => {
        const n = origReadSync(fd, buf, offset, length, pos);
        bytesReadTotal += n;
        return n;
      }) as typeof fs.readSync;
      let recent;
      try {
        recent = bigLogger.readRecent(5);
      } finally {
        fs.readSync = origReadSync;
      }
      assert.equal(recent.length, 5);
      assert.deepEqual(
        recent.map((e) => e.id),
        ["ev_700", "ev_699", "ev_698", "ev_697", "ev_696"]
      );
      assert.ok(recent[0]!.detail?.includes("€✓"));
      assert.ok(bytesReadTotal <= 64 * 1024, `Expected <= 64 KiB read, got ${bytesReadTotal} bytes (file=${totalSize})`);

      // verify() still detects the corrupted trailing line!
      const vRes = bigLogger.verify({ count: 700, lastHash: "a".repeat(64) });
      assert.equal(vRes.valid, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("B-L9: detects real high-entropy secrets containing sample/example/0123456/123456789 while skipping legitimate placeholders", () => {
    const realTokens = [
      ["sk", "proj", "9K2mP7xQsample4vL8wR3zT1nB6cF5jH0dY"].join("-"),
      synthGh("8mN3pQ6rexample9tU2vW5xY8zA1bC4dE7fG"),
      ["sk", "proj", "8K2mP7xQ9vL4wR123456789nB6cF3jH5dY2"].join("-"),
      ["sk", "proj", "8K2mP7xQ9vL4wR0123456nB6cF3jH5dY2wQ"].join("-"),
    ];
    for (const token of realTokens) {
      const hits = scanText(`API_KEY="${token}"\n`, "app.env", "workspace");
      assert.ok(hits.length >= 1, `Expected real-shaped token to be detected: ${token.slice(0, 14)}…`);
    }

    const realGeneric = [
      "K9mP2xQ7vL4wR8zTsample6cF3jH5dY0sA9eG",
      "K9mP2xQ7vL4wR8zTexample6cF3jH5dY0sA9eG",
      "K9mP2xQ7vL4wR8zT0123456cF3jH5dY0sA9eG",
      "K9mP2xQ7vL4wR8zT123456789cF3jH5dY0sA9eG",
    ];
    for (const val of realGeneric) {
      const hits = scanText(`SERVICE_API_KEY="${val}"\n`, "config.json", "workspace");
      assert.ok(hits.length >= 1, `Expected generic high-entropy secret to be detected: ${val.slice(0, 12)}…`);
    }

    const placeholders = [
      'SAFE_API_KEY="your_api_key_here_example"',
      'SAFE_API_KEY="kwref://openai"',
      'SAFE_API_KEY="[REDACTED:keyweir:openai]"',
      'SAFE_API_KEY="${OPENAI_API_KEY}"',
      'SAFE_API_KEY="<YOUR_API_KEY>"',
      'SAFE_API_KEY="000000000000000000000000"',
      'SAFE_API_KEY="xxxxxxxxxxxxxxxxxxxxxxxx"',
      'SAFE_API_KEY="my_example_token_value"',
      'SAFE_API_KEY="123456789012345678901234567890"',
      `OPENAI_API_KEY="${["sk", "proj", "your_api_key_here_12345678"].join("-")}"`,
    ];
    for (const line of placeholders) {
      const hits = scanText(`${line}\n`, "example.env", "workspace");
      assert.equal(hits.length, 0, `Expected placeholder to be skipped: ${line}`);
    }
  });
});
