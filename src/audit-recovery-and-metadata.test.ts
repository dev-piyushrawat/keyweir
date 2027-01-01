import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { describe, it } from "node:test";
import { KEYWEIR_VERSION } from "./paths.js";
import { AuditLogger } from "./vault/audit.js";
import { KeyweirVault } from "./vault/store.js";
import {
  KeyweirMcpServer,
  MAX_MCP_PENDING_REQUESTS,
} from "./mcp/server.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "final-remediation-passphrase-12345";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function synthSecret(tag: string): string {
  return ["sk", "proj", `${tag}9K2mP7xQ4vL8wR3zT1nB6cF5jH0dY`].join("-");
}

describe("Final Release-Readiness Remediation: FR-M1, FR-M2, FR-M3, FR-M4 & FR-L1", () => {
  it("FR-M1: v0.2.0 metadata and README accurately reflect published keyweir@0.1.1 and unreleased 0.2.0 breaking changes", () => {
    const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8")) as { version?: string; files?: string[] };
    const changelog = fs.readFileSync(path.resolve("CHANGELOG.md"), "utf8");
    const readme = fs.readFileSync(path.resolve("README.md"), "utf8");

    assert.equal(pkg.version, "0.2.0");
    assert.equal(KEYWEIR_VERSION, pkg.version);
    assert.ok(pkg.files?.includes("docs"), "Expected docs/ to be packaged in npm files");
    assert.match(changelog, /^## 0\.2\.0 — Breaking Security Hardening \(Unreleased\)/m);
    assert.match(changelog, /^## 0\.1\.1 — Security Hardening \(2026-12-26\)/m);
    assert.match(changelog, /Breaking Changes/i);
    assert.match(changelog, /--grant/);
    assert.match(changelog, /--inject-raw/);

    assert.equal(/not yet published on npm/i.test(readme), false);
    assert.equal(/not currently published/i.test(readme), false);
    assert.match(readme, /`keyweir@0\.1\.1` is published on npm/);
    assert.match(readme, /Breaking changes in `0\.2\.0`/);
    assert.match(readme, /img\.shields\.io\/npm\/v\/keyweir/);
    assert.match(readme, /npx keyweir/);
    assert.match(readme, /npm install -g keyweir/);
    assert.match(readme, /## Local Development/);
    assert.match(readme, /Phases 2–5 and final audit/);
    assert.match(readme, /\[--grant g\] \[--bridge file\]/);
    assert.match(readme, /docs\/isolation\.md/);
    assert.match(readme, /CHANGELOG\.md/);
    assert.match(readme, /upgrade to `0\.1\.1`/i);
  });

  it("FR-M2: rolls back failed initial writes, partial appends, and fsync failures; fails closed on rollback failure", () => {
    const dir = makeTempDir("keyweir-frm2-");
    try {
      const origOpen = fs.openSync;
      const origWrite = fs.writeSync;
      const origFsync = fs.fsyncSync;
      const origTruncate = fs.ftruncateSync;

      // 1. Failed initial write when audit.jsonl does NOT exist yet -> removes partial file cleanly.
      const initDir = path.join(dir, "init-fail");
      fs.mkdirSync(initDir, { recursive: true });
      const initLogger = new AuditLogger(initDir);
      let targetFd = -1;
      fs.openSync = ((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode | null) => {
        const fd = origOpen(p, flags, mode);
        if (typeof p === "string" && p.endsWith("audit.jsonl") && flags === "w") targetFd = fd;
        return fd;
      }) as typeof fs.openSync;
      fs.writeSync = ((fd: number, ...rest: unknown[]) => {
        if (fd === targetFd) throw new Error("Simulated ENOSPC before initial write");
        return (origWrite as (...a: unknown[]) => number)(fd, ...rest);
      }) as typeof fs.writeSync;
      try {
        assert.throws(() => initLogger.log({ kind: "vault_op", detail: "init-bad" }), /ENOSPC/);
      } finally {
        fs.openSync = origOpen;
        fs.writeSync = origWrite;
      }
      assert.equal(fs.existsSync(initLogger.logPath), false);
      assert.equal(initLogger.getAnchor(), null);
      // Subsequent log() succeeds cleanly!
      initLogger.log({ kind: "vault_op", detail: "init-good" });
      assert.equal(initLogger.verify().valid, true);
      assert.equal(initLogger.verify().count, 1);

      // 2. Write failure before any bytes written on existing log.
      const existingDir = path.join(dir, "existing");
      fs.mkdirSync(existingDir, { recursive: true });
      const logger = new AuditLogger(existingDir);
      logger.log({ kind: "vault_op", detail: "ok-1" });
      const sizeAfter1 = fs.statSync(logger.logPath).size;

      targetFd = -1;
      fs.openSync = ((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode | null) => {
        const fd = origOpen(p, flags, mode);
        if (typeof p === "string" && p.endsWith("audit.jsonl") && flags === "r+") targetFd = fd;
        return fd;
      }) as typeof fs.openSync;
      fs.writeSync = ((fd: number, ...rest: unknown[]) => {
        if (fd === targetFd) throw new Error("Simulated write fail before bytes");
        return (origWrite as (...a: unknown[]) => number)(fd, ...rest);
      }) as typeof fs.writeSync;
      try {
        assert.throws(() => logger.log({ kind: "vault_op", detail: "fail-0" }), /before bytes/);
      } finally {
        fs.openSync = origOpen;
        fs.writeSync = origWrite;
      }
      assert.equal(fs.statSync(logger.logPath).size, sizeAfter1);
      assert.equal(logger.getAnchor()?.count, 1);

      // 3. Partial write (10 bytes written) followed by failure -> rolled back to origSize!
      let callCount = 0;
      targetFd = -1;
      fs.openSync = ((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode | null) => {
        const fd = origOpen(p, flags, mode);
        if (typeof p === "string" && p.endsWith("audit.jsonl") && flags === "r+") targetFd = fd;
        return fd;
      }) as typeof fs.openSync;
      fs.writeSync = ((fd: number, buf: NodeJS.ArrayBufferView, offset?: number, length?: number, position?: number | null) => {
        if (fd === targetFd) {
          callCount += 1;
          if (callCount === 1) {
            return origWrite(fd, buf, offset ?? 0, Math.min(10, length ?? 10), position ?? null);
          }
          throw new Error("Simulated partial write failure");
        }
        return origWrite(fd, buf, offset ?? 0, length ?? 0, position ?? null);
      }) as typeof fs.writeSync;
      try {
        assert.throws(() => logger.log({ kind: "vault_op", detail: "fail-partial" }), /partial write failure/);
      } finally {
        fs.openSync = origOpen;
        fs.writeSync = origWrite;
      }
      assert.equal(fs.statSync(logger.logPath).size, sizeAfter1);
      assert.equal(logger.getAnchor()?.count, 1);
      assert.equal(logger.verify().valid, true);

      // 4. fsync failure after complete line bytes reached audit.jsonl -> rolled back and next append succeeds!
      targetFd = -1;
      fs.openSync = ((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode | null) => {
        const fd = origOpen(p, flags, mode);
        if (typeof p === "string" && p.endsWith("audit.jsonl") && flags === "r+") targetFd = fd;
        return fd;
      }) as typeof fs.openSync;
      fs.fsyncSync = ((fd: number) => {
        if (fd === targetFd) throw new Error("Simulated EIO on audit fsync");
        return origFsync(fd);
      }) as typeof fs.fsyncSync;
      try {
        assert.throws(() => logger.log({ kind: "vault_op", detail: "fail-fsync" }), /Simulated EIO/);
      } finally {
        fs.openSync = origOpen;
        fs.fsyncSync = origFsync;
      }
      assert.equal(fs.statSync(logger.logPath).size, sizeAfter1);
      assert.equal(logger.getAnchor()?.count, 1);
      assert.equal(logger.verify().valid, true);

      // Subsequent append succeeds cleanly after rollback!
      logger.log({ kind: "vault_op", detail: "ok-2" });
      assert.equal(logger.getAnchor()?.count, 2);
      assert.equal(logger.verify().valid, true);
      assert.equal(logger.verify().count, 2);

      // 5. Rollback failure (ftruncateSync throws) -> CRITICAL recovery error + fail-closed!
      const rbDir = path.join(dir, "rb-fail");
      fs.mkdirSync(rbDir, { recursive: true });
      const rbLogger = new AuditLogger(rbDir);
      rbLogger.log({ kind: "vault_op", detail: "rb-1" });
      targetFd = -1;
      fs.openSync = ((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode | null) => {
        const fd = origOpen(p, flags, mode);
        if (typeof p === "string" && p.endsWith("audit.jsonl") && flags === "r+") targetFd = fd;
        return fd;
      }) as typeof fs.openSync;
      fs.fsyncSync = ((fd: number) => {
        if (fd === targetFd) throw new Error("Simulated fsync fail");
        return origFsync(fd);
      }) as typeof fs.fsyncSync;
      fs.ftruncateSync = ((fd: number, len?: number) => {
        if (fd === targetFd) throw new Error("Simulated truncate fail");
        return origTruncate(fd, len);
      }) as typeof fs.ftruncateSync;
      try {
        assert.throws(
          () => rbLogger.log({ kind: "vault_op", detail: "rb-2" }),
          /CRITICAL AUDIT RECOVERY FAILURE/
        );
      } finally {
        fs.openSync = origOpen;
        fs.fsyncSync = origFsync;
        fs.ftruncateSync = origTruncate;
      }
      assert.throws(() => rbLogger.log({ kind: "vault_op", detail: "rb-3" }), /CRITICAL AUDIT RECOVERY FAILURE/);
      assert.equal(rbLogger.verify().valid, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("FR-M3: verify() rejects anchor count < log count, anchor count > log count, and matching counts with mismatched hash", () => {
    const dir = makeTempDir("keyweir-frm3-");
    try {
      const logger = new AuditLogger(dir);
      const ev1 = logger.log({ kind: "vault_op", detail: "one" });
      const ev2 = logger.log({ kind: "vault_op", detail: "two" });

      // Valid baseline.
      assert.equal(logger.verify().valid, true);
      // Anchor count LOWER than log count (e.g. anchor rollback / extra unanchored entry).
      const lowAnchor = logger.verify({ count: 1, lastHash: ev1.hash });
      assert.equal(lowAnchor.valid, false);
      assert.match(lowAnchor.reason ?? "", /unanchored|rollback/i);

      // Anchor count HIGHER than log count (truncation).
      const highAnchor = logger.verify({ count: 3, lastHash: ev2.hash });
      assert.equal(highAnchor.valid, false);
      assert.match(highAnchor.reason ?? "", /truncation|rollback/i);

      // Matching counts with mismatched head hash.
      const badHashAnchor = logger.verify({ count: 2, lastHash: "f".repeat(64) });
      assert.equal(badHashAnchor.valid, false);
      assert.match(badHashAnchor.reason ?? "", /mismatch/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("FR-M4: scrubs vault secrets from serveStdio() -32603 errors and falls back safely if scrubber/vault fails", async () => {
    const dir = makeTempDir("keyweir-frm4-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const secretVal = synthSecret("McpErr");
      vault.setSecret({ name: "mcp_secret", value: secretVal, allowedHosts: ["api.example.com"] }, TEST_PASS);
      const audit = new AuditLogger(dir);
      const mcp = new KeyweirMcpServer({ vault, audit });

      const collect = async (inp: PassThrough, out: PassThrough, fn: () => void) => {
        let buf = "";
        out.setEncoding("utf8");
        out.on("data", (c: string) => { buf += c; });
        fn();
        await new Promise((r) => setTimeout(r, 50));
        return buf.trim();
      };

      // 1. Handler throws containing vault secret -> scrubbed in -32603 response.
      mcp.handleMessage = async () => {
        throw new Error(`upstream failed with ${secretVal}`);
      };
      const in1 = new PassThrough();
      const out1 = new PassThrough();
      const h1 = mcp.serveStdio({ input: in1, output: out1 });
      const reply1Raw = await collect(in1, out1, () => {
        in1.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) + "\n");
      });
      h1.close();
      assert.equal(reply1Raw.includes(secretVal), false);
      const reply1 = JSON.parse(reply1Raw) as { id: number; error: { code: number; message: string } };
      assert.equal(reply1.id, 1);
      assert.equal(reply1.error.code, -32603);
      assert.match(reply1.error.message, /\[REDACTED:keyweir:mcp_secret\]/);

      // 2. Vault lookup fails while scrubbing -> safe static error message, NEVER raw exception!
      const origGetAll = vault.getAllSecretsInternal.bind(vault);
      vault.getAllSecretsInternal = () => {
        throw new Error("vault unavailable during scrub");
      };
      try {
        const in2 = new PassThrough();
        const out2 = new PassThrough();
        const h2 = mcp.serveStdio({ input: in2, output: out2 });
        const reply2Raw = await collect(in2, out2, () => {
          in2.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }) + "\n");
        });
        h2.close();
        assert.equal(reply2Raw.includes(secretVal), false);
        const reply2 = JSON.parse(reply2Raw) as { error: { code: number; message: string } };
        assert.equal(reply2.error.code, -32603);
        assert.equal(reply2.error.message, "Internal JSON-RPC handler error.");
      } finally {
        vault.getAllSecretsInternal = origGetAll;
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("FR-L1: bounds serveStdio() pendingLines under single-chunk burst, sustained load, recovery, disconnect, output error, and secret-bearing malformed input", async () => {
    const dir = makeTempDir("keyweir-frl1-");
    try {
      assert.equal(MAX_MCP_PENDING_REQUESTS, 32);
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const secretVal = synthSecret("Overload");
      vault.setSecret({ name: "ov_secret", value: secretVal, allowedHosts: ["api.example.com"] }, TEST_PASS);
      const audit = new AuditLogger(dir);

      const mcp = new KeyweirMcpServer({ vault, audit });
      const origHandle = mcp.handleMessage.bind(mcp);
      let active = 0;
      let maxActive = 0;
      mcp.handleMessage = async (req) => {
        active += 1;
        maxActive = Math.max(maxActive, active);
        await new Promise((r) => setTimeout(r, 20));
        active -= 1;
        return origHandle(req);
      };

      const inp = new PassThrough();
      const out = new PassThrough();
      const replies: Array<{ id: number | string | null; result?: unknown; error?: { code: number; message: string } }> = [];
      let rawOut = "";
      out.setEncoding("utf8");
      out.on("data", (chunk: string) => {
        rawOut += chunk;
        let idx: number;
        while ((idx = rawOut.indexOf("\n")) !== -1) {
          const line = rawOut.slice(0, idx).trim();
          rawOut = rawOut.slice(idx + 1);
          if (line) replies.push(JSON.parse(line));
        }
      });

      // 1. Burst 200 valid requests in ONE single chunk + 1 malformed line containing a secret!
      const h = mcp.serveStdio({ input: inp, output: out, maxConcurrent: 2, maxPending: 4 });
      const burstLines = Array.from({ length: 200 }, (_, i) =>
        JSON.stringify({ jsonrpc: "2.0", id: i + 1, method: "ping" })
      );
      burstLines.push(`{malformed-${secretVal}`);
      inp.write(burstLines.join("\n") + "\n");

      // Wait for accepted requests (2 active + 4 queued) to finish.
      await new Promise((r) => setTimeout(r, 150));

      assert.equal(maxActive <= 2, true, `Expected maxActive <= 2, got ${maxActive}`);
      const okReplies = replies.filter((r) => r.result !== undefined);
      const overloadedReplies = replies.filter((r) => r.error?.code === -32000);
      const parseReplies = replies.filter((r) => r.error?.code === -32700);
      assert.equal(okReplies.length, 6, `Expected 2 active + 4 queued = 6 accepted, got ${okReplies.length}`);
      assert.equal(overloadedReplies.length, 194);
      assert.equal(parseReplies.length, 1);
      // Every single request ID 1..200 received an explicit response (no silent loss!).
      const seenIds = new Set([...okReplies, ...overloadedReplies].map((r) => r.id));
      assert.equal(seenIds.size, 200);
      // Zero secret echo in overload or parse error responses!
      assert.equal(JSON.stringify(replies).includes(secretVal), false);

      // 2. Sustained input while saturated (PassThrough backpressure keeps all 12 resolving cleanly
      //    with maxActive <= 2), PLUS direct chunk bursts while saturated reject excess with -32000.
      replies.length = 0;
      for (let i = 0; i < 12; i++) {
        inp.write(JSON.stringify({ jsonrpc: "2.0", id: 1000 + i, method: "ping" }) + "\n");
      }
      await new Promise((r) => setTimeout(r, 220));
      assert.equal(replies.length, 12);
      assert.equal(maxActive <= 2, true);

      // Direct data-event burst bypassing pause() while saturated must still enforce maxPending.
      replies.length = 0;
      for (let i = 0; i < 12; i++) {
        inp.emit("data", JSON.stringify({ jsonrpc: "2.0", id: 2000 + i, method: "ping" }) + "\n");
      }
      await new Promise((r) => setTimeout(r, 220));
      assert.equal(replies.length, 12);
      assert.ok(replies.some((r) => r.error?.code === -32000));

      // Recovery: after queue drains, a normal ping succeeds immediately.
      replies.length = 0;
      inp.write(JSON.stringify({ jsonrpc: "2.0", id: 9999, method: "ping" }) + "\n");
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(replies.length, 1);
      assert.equal(replies[0]!.id, 9999);
      assert.deepEqual(replies[0]!.result, {});
      h.close();

      // 3. Client disconnect / close() with queued items & output failure while overloaded.
      const inDisc = new PassThrough();
      const outDisc = new PassThrough();
      const hDisc = mcp.serveStdio({ input: inDisc, output: outDisc, maxConcurrent: 1, maxPending: 3 });
      inDisc.write(
        Array.from({ length: 10 }, (_, i) => JSON.stringify({ jsonrpc: "2.0", id: i, method: "ping" })).join("\n") + "\n"
      );
      hDisc.close();

      const inOutFail = new PassThrough();
      const outFail = new PassThrough();
      mcp.serveStdio({ input: inOutFail, output: outFail, maxConcurrent: 1, maxPending: 2 });
      outFail.emit("error", new Error("Simulated EPIPE during overload"));
      inOutFail.write(
        Array.from({ length: 10 }, (_, i) => JSON.stringify({ jsonrpc: "2.0", id: i, method: "ping" })).join("\n") + "\n"
      );
      await new Promise((r) => setTimeout(r, 40));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("AA-M1 & AA-L1: rolls back audit.jsonl on anchor rename failure, removes orphan temp files, and fails closed on rollback failure", () => {
    const dir = makeTempDir("keyweir-aam1-");
    try {
      const origRename = fs.renameSync;
      const origTruncate = fs.ftruncateSync;
      const origOpen = fs.openSync;

      // 1. Existing log + anchor rename failure -> exact rollback, intact anchor, no orphan .tmp, valid verify before/after restart, next append succeeds.
      const existingDir = path.join(dir, "existing");
      fs.mkdirSync(existingDir, { recursive: true });
      const logger = new AuditLogger(existingDir);
      logger.log({ kind: "vault_op", detail: "seed-1" });
      const anchorPath = path.join(existingDir, ".audit.anchor");
      const sizeBefore = fs.statSync(logger.logPath).size;
      const anchorBefore = fs.readFileSync(anchorPath, "utf8");

      fs.renameSync = ((from: fs.PathLike, to: fs.PathLike) => {
        if (typeof to === "string" && to.endsWith(".audit.anchor")) {
          throw new Error("Simulated EPERM on anchor rename");
        }
        return origRename(from, to);
      }) as typeof fs.renameSync;
      try {
        assert.throws(() => logger.log({ kind: "vault_op", detail: "fail-anchor" }), /anchor rename/);
      } finally {
        fs.renameSync = origRename;
      }

      assert.equal(fs.statSync(logger.logPath).size, sizeBefore);
      assert.equal(fs.readFileSync(anchorPath, "utf8"), anchorBefore);
      assert.deepEqual(
        fs.readdirSync(existingDir).filter((f) => f.includes(".tmp")),
        []
      );
      assert.equal(logger.verify().valid, true);
      assert.equal(logger.verify().count, 1);
      const restarted = new AuditLogger(existingDir);
      assert.equal(restarted.verify().valid, true);
      assert.equal(restarted.verify().count, 1);
      // Subsequent append succeeds cleanly!
      logger.log({ kind: "vault_op", detail: "after-recovery" });
      assert.equal(logger.verify().valid, true);
      assert.equal(logger.verify().count, 2);
      assert.equal(logger.getAnchor()?.count, 2);

      // 2. New log (!existed) + anchor rename failure -> no orphan audit.jsonl, .audit.anchor, or .tmp; next append succeeds.
      const newDir = path.join(dir, "new-log");
      fs.mkdirSync(newDir, { recursive: true });
      const newLogger = new AuditLogger(newDir);
      fs.renameSync = ((from: fs.PathLike, to: fs.PathLike) => {
        if (typeof to === "string" && to.endsWith(".audit.anchor")) {
          throw new Error("Simulated EPERM on initial anchor rename");
        }
        return origRename(from, to);
      }) as typeof fs.renameSync;
      try {
        assert.throws(() => newLogger.log({ kind: "vault_op", detail: "first-fail" }), /initial anchor rename/);
      } finally {
        fs.renameSync = origRename;
      }

      assert.equal(fs.existsSync(newLogger.logPath), false);
      assert.equal(fs.existsSync(path.join(newDir, ".audit.anchor")), false);
      assert.deepEqual(
        fs.readdirSync(newDir).filter((f) => f.includes(".tmp")),
        []
      );
      newLogger.log({ kind: "vault_op", detail: "first-ok" });
      assert.equal(newLogger.verify().valid, true);
      assert.equal(newLogger.verify().count, 1);

      // 3. Anchor failure + rollback failure -> CRITICAL recovery error, subsequent append refused, verify invalid in-process and after restart.
      const rbDir = path.join(dir, "rb-fail");
      fs.mkdirSync(rbDir, { recursive: true });
      const rbLogger = new AuditLogger(rbDir);
      rbLogger.log({ kind: "vault_op", detail: "rb-seed" });
      let targetFd = -1;
      fs.openSync = ((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode | null) => {
        const fd = origOpen(p, flags, mode);
        if (typeof p === "string" && p.endsWith("audit.jsonl") && flags === "r+") targetFd = fd;
        return fd;
      }) as typeof fs.openSync;
      fs.renameSync = ((from: fs.PathLike, to: fs.PathLike) => {
        if (typeof to === "string" && to.endsWith(".audit.anchor")) {
          throw new Error("Simulated anchor rename error");
        }
        return origRename(from, to);
      }) as typeof fs.renameSync;
      fs.ftruncateSync = ((fd: number, len?: number) => {
        if (fd === targetFd) throw new Error("Simulated truncate error");
        return origTruncate(fd, len);
      }) as typeof fs.ftruncateSync;
      try {
        assert.throws(
          () => rbLogger.log({ kind: "vault_op", detail: "rb-fail" }),
          /CRITICAL AUDIT RECOVERY FAILURE/
        );
      } finally {
        fs.openSync = origOpen;
        fs.renameSync = origRename;
        fs.ftruncateSync = origTruncate;
      }
      assert.deepEqual(
        fs.readdirSync(rbDir).filter((f) => f.includes(".tmp")),
        []
      );
      assert.throws(() => rbLogger.log({ kind: "vault_op", detail: "rb-after" }), /CRITICAL AUDIT RECOVERY FAILURE/);
      assert.equal(rbLogger.verify().valid, false);
      const rbRestarted = new AuditLogger(rbDir);
      assert.equal(rbRestarted.verify().valid, false);
      assert.throws(() => rbRestarted.log({ kind: "vault_op", detail: "rb-after-restart" }), /anchor|mismatch|fork/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("AA-M2 & defensive hardening: handles new-log close failures fail-closed, preserves post-anchor commits, and cleans temp files on close failure", () => {
    const dir = makeTempDir("keyweir-aam2-");
    const origOpen = fs.openSync;
    const origWrite = fs.writeSync;
    const origRename = fs.renameSync;
    const origClose = fs.closeSync;
    try {
      // 1. New log + anchor rename failure + close failure -> CRITICAL recovery error, original error preserved, rollbackFailed active.
      const s1Dir = path.join(dir, "new-anchor-close-fail");
      fs.mkdirSync(s1Dir, { recursive: true });
      const s1Logger = new AuditLogger(s1Dir);
      let s1Fd = -1;
      fs.openSync = ((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode | null) => {
        const fd = origOpen(p, flags, mode);
        if (typeof p === "string" && p === s1Logger.logPath && flags === "w") s1Fd = fd;
        return fd;
      }) as typeof fs.openSync;
      fs.renameSync = ((from: fs.PathLike, to: fs.PathLike) => {
        if (typeof to === "string" && to.endsWith(".audit.anchor")) {
          throw new Error("Simulated EPERM on anchor rename");
        }
        return origRename(from, to);
      }) as typeof fs.renameSync;
      fs.closeSync = ((fd: number) => {
        if (fd === s1Fd) throw new Error("Simulated EIO on new-log close");
        return origClose(fd);
      }) as typeof fs.closeSync;
      try {
        assert.throws(
          () => s1Logger.log({ kind: "vault_op", detail: "s1-fail" }),
          (err: unknown) => {
            const msg = err instanceof Error ? err.message : String(err);
            return (
              msg.includes("CRITICAL AUDIT RECOVERY FAILURE") &&
              msg.includes("Simulated EPERM on anchor rename") &&
              msg.includes("Simulated EIO on new-log close")
            );
          }
        );
      } finally {
        fs.openSync = origOpen;
        fs.renameSync = origRename;
        fs.closeSync = origClose;
        if (s1Fd !== -1) {
          try {
            origClose(s1Fd);
          } catch {
            // ignore cleanup
          }
        }
      }
      assert.throws(() => s1Logger.log({ kind: "vault_op", detail: "s1-after" }), /CRITICAL AUDIT RECOVERY FAILURE/);
      const s1Verify = s1Logger.verify();
      assert.equal(s1Verify.valid, false);
      assert.match(s1Verify.reason ?? "", /CRITICAL AUDIT RECOVERY FAILURE/);

      // 2. New log + zero-byte write failure + close failure -> same fail-closed recovery state.
      const s2Dir = path.join(dir, "new-zero-write-close-fail");
      fs.mkdirSync(s2Dir, { recursive: true });
      const s2Logger = new AuditLogger(s2Dir);
      let s2Fd = -1;
      fs.openSync = ((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode | null) => {
        const fd = origOpen(p, flags, mode);
        if (typeof p === "string" && p === s2Logger.logPath && flags === "w") s2Fd = fd;
        return fd;
      }) as typeof fs.openSync;
      fs.writeSync = ((fd: number, ...args: unknown[]) => {
        if (fd === s2Fd) throw new Error("Simulated ENOSPC on writeSync");
        return (origWrite as (...a: unknown[]) => number)(fd, ...args);
      }) as typeof fs.writeSync;
      fs.closeSync = ((fd: number) => {
        if (fd === s2Fd) throw new Error("Simulated EIO on zero-byte close");
        return origClose(fd);
      }) as typeof fs.closeSync;
      try {
        assert.throws(
          () => s2Logger.log({ kind: "vault_op", detail: "s2-fail" }),
          (err: unknown) => {
            const msg = err instanceof Error ? err.message : String(err);
            return (
              msg.includes("CRITICAL AUDIT RECOVERY FAILURE") &&
              msg.includes("Simulated ENOSPC on writeSync") &&
              msg.includes("Simulated EIO on zero-byte close")
            );
          }
        );
      } finally {
        fs.openSync = origOpen;
        fs.writeSync = origWrite;
        fs.closeSync = origClose;
        if (s2Fd !== -1) {
          try {
            origClose(s2Fd);
          } catch {
            // ignore cleanup
          }
        }
      }
      assert.equal(fs.statSync(s2Logger.logPath).size, 0);
      assert.throws(() => s2Logger.log({ kind: "vault_op", detail: "s2-after" }), /CRITICAL AUDIT RECOVERY FAILURE/);
      const s2Verify = s2Logger.verify();
      assert.equal(s2Verify.valid, false);
      assert.match(s2Verify.reason ?? "", /CRITICAL AUDIT RECOVERY FAILURE/);

      // 3. Existing log + successful anchor write + close failure -> no truncation, observedCount updated immediately, valid chain after restart, next append succeeds.
      const s3Dir = path.join(dir, "existing-post-anchor-close-fail");
      fs.mkdirSync(s3Dir, { recursive: true });
      const s3Logger = new AuditLogger(s3Dir);
      s3Logger.log({ kind: "vault_op", detail: "s3-seed" });
      const sizeBefore = fs.statSync(s3Logger.logPath).size;
      let s3Fd = -1;
      let anchorRenamed = false;
      fs.openSync = ((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode | null) => {
        const fd = origOpen(p, flags, mode);
        if (typeof p === "string" && p === s3Logger.logPath && flags === "r+") s3Fd = fd;
        return fd;
      }) as typeof fs.openSync;
      fs.renameSync = ((from: fs.PathLike, to: fs.PathLike) => {
        const res = origRename(from, to);
        if (typeof to === "string" && to.endsWith(".audit.anchor")) anchorRenamed = true;
        return res;
      }) as typeof fs.renameSync;
      fs.closeSync = ((fd: number) => {
        if (fd === s3Fd && anchorRenamed) throw new Error("Simulated EIO on post-anchor close");
        return origClose(fd);
      }) as typeof fs.closeSync;
      try {
        assert.throws(
          () => s3Logger.log({ kind: "vault_op", detail: "s3-ev2" }),
          /Simulated EIO on post-anchor close/
        );
      } finally {
        fs.openSync = origOpen;
        fs.renameSync = origRename;
        fs.closeSync = origClose;
        if (s3Fd !== -1) {
          try {
            origClose(s3Fd);
          } catch {
            // ignore cleanup
          }
        }
      }
      assert.equal(anchorRenamed, true);
      assert.equal(fs.statSync(s3Logger.logPath).size > sizeBefore, true);
      // Prove observedCount advanced immediately after writeAnchorFile() even before closeFd() threw.
      const anchorPath = path.join(s3Dir, ".audit.anchor");
      const logBak = `${s3Logger.logPath}.bak`;
      const anchorBak = `${anchorPath}.bak`;
      origRename(s3Logger.logPath, logBak);
      origRename(anchorPath, anchorBak);
      try {
        const missingVerify = s3Logger.verify();
        assert.equal(missingVerify.valid, false);
        assert.match(missingVerify.reason ?? "", /expected 2 anchored event/);
      } finally {
        origRename(logBak, s3Logger.logPath);
        origRename(anchorBak, anchorPath);
      }
      const s3Restarted = new AuditLogger(s3Dir);
      assert.deepEqual(
        { valid: s3Restarted.verify().valid, count: s3Restarted.verify().count },
        { valid: true, count: 2 }
      );
      s3Logger.log({ kind: "vault_op", detail: "s3-ev3" });
      assert.equal(s3Logger.verify().valid, true);
      assert.equal(s3Logger.verify().count, 3);
      assert.equal(s3Logger.getAnchor()?.count, 3);

      // 4. Temporary anchor file receives best-effort cleanup when closeSync() fails in atomicWriteFile().
      const s4Dir = path.join(dir, "tmp-close-cleanup");
      fs.mkdirSync(s4Dir, { recursive: true });
      const s4Logger = new AuditLogger(s4Dir);
      s4Logger.log({ kind: "vault_op", detail: "s4-seed" });
      const s4AnchorPath = path.join(s4Dir, ".audit.anchor");
      const s4AnchorBefore = fs.readFileSync(s4AnchorPath, "utf8");
      let tmpFd = -1;
      fs.openSync = ((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode | null) => {
        const fd = origOpen(p, flags, mode);
        if (typeof p === "string" && p.startsWith(s4AnchorPath) && p.endsWith(".tmp")) {
          tmpFd = fd;
        }
        return fd;
      }) as typeof fs.openSync;
      fs.closeSync = ((fd: number) => {
        if (fd === tmpFd) {
          // Release the OS handle first so Windows allows verifying best-effort unlinkSync(tmpPath).
          origClose(fd);
          throw new Error("Simulated EIO closing temp anchor");
        }
        return origClose(fd);
      }) as typeof fs.closeSync;
      try {
        assert.throws(
          () => s4Logger.log({ kind: "vault_op", detail: "s4-fail" }),
          /Simulated EIO closing temp anchor/
        );
      } finally {
        fs.openSync = origOpen;
        fs.closeSync = origClose;
      }
      assert.notEqual(tmpFd, -1);
      assert.deepEqual(
        fs.readdirSync(s4Dir).filter((f) => f.includes(".tmp")),
        []
      );
      assert.equal(fs.readFileSync(s4AnchorPath, "utf8"), s4AnchorBefore);
      assert.equal(s4Logger.verify().valid, true);
      assert.equal(s4Logger.verify().count, 1);
    } finally {
      fs.openSync = origOpen;
      fs.writeSync = origWrite;
      fs.renameSync = origRename;
      fs.closeSync = origClose;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
