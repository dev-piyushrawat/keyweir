import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import net from "node:net";
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";
import { withFileLock } from "./vault/lock.js";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { runScan } from "./scanner/scanner.js";
import { detectClients } from "./sync/clients.js";
import {
  bridgeFromOpenApi,
  normalizeExecutableName,
  validateBridgeManifest,
} from "./bridge/manifest.js";
import { BridgeRunner } from "./bridge/runner.js";
import {
  BinarySecretDetector,
  SecretScrubber,
  StreamingScrubber,
} from "./security/scrub.js";
import { assertSafeUpstreamUrl, checkLocalHostHeader } from "./security/netguard.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { KeyweirUiServer } from "./ui/server.js";
import { KeyweirMcpServer } from "./mcp/server.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 };
const TEST_PASS = "nm-regression-passphrase-123";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeMockServer(
  handler: http.RequestListener
): Promise<{ port: number; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as { port: number }).port;
      resolve({
        port,
        close: () => new Promise<void>((r) => srv.close(() => r())),
      });
    });
  });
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

describe("Medium Security Regressions: N-M1, N-M2, N-M3, N-M5, N-M6, N-M8 & N-M9", () => {
  it("N-M1: prevents stale-lock release from deleting another holder's lock and preserves cross-process mutual exclusion", async () => {
    const dir = makeTempDir("keyweir-nm1-");
    try {
      const lockPath = path.join(dir, "state.lock");
      const counterPath = path.join(dir, "counter.txt");
      fs.writeFileSync(counterPath, "0", "utf8");

      // P04: Simulate lock replacement while holder A is inside critical section -> A must NOT delete B's lock.
      let bLockExistedBefore = false;
      withFileLock(
        lockPath,
        () => {
          fs.unlinkSync(lockPath);
          fs.writeFileSync(
            lockPath,
            JSON.stringify({ pid: process.pid, at: Date.now(), token: "owner_B_token" }),
            "utf8"
          );
          bLockExistedBefore = fs.existsSync(lockPath);
        },
        { staleMs: 5000 }
      );
      assert.equal(bLockExistedBefore, true);
      assert.equal(fs.existsSync(lockPath), true, "Holder A must not unlink Holder B's lock");
      assert.equal(JSON.parse(fs.readFileSync(lockPath, "utf8")).token, "owner_B_token");
      fs.unlinkSync(lockPath);

      // Dead-PID stale lock is cleanly recovered.
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ pid: 99999999, at: Date.now(), token: "dead_token" }),
        "utf8"
      );
      let ran = false;
      withFileLock(lockPath, () => {
        ran = true;
      });
      assert.equal(ran, true);
      assert.equal(fs.existsSync(lockPath), false);

      // Real multi-process contention: 4 child processes x 10 locked read-modify-writes = 40 exactly.
      const lockUrl = pathToFileURL(path.resolve("dist/vault/lock.js")).href;
      const worker = `
        import fs from "node:fs";
        import { withFileLock } from ${JSON.stringify(lockUrl)};
        for (let i = 0; i < 10; i++) {
          withFileLock(${JSON.stringify(lockPath)}, () => {
            const cur = Number(fs.readFileSync(${JSON.stringify(counterPath)}, "utf8"));
            fs.writeFileSync(${JSON.stringify(counterPath)}, String(cur + 1), "utf8");
          });
        }
      `;
      await Promise.all(
        Array.from(
          { length: 4 },
          () =>
            new Promise<void>((resolve, reject) => {
              const child = spawn(process.execPath, ["--input-type=module", "-e", worker], {
                stdio: ["ignore", "pipe", "pipe"],
              });
              let err = "";
              child.stderr.on("data", (d) => (err += d.toString()));
              child.once("close", (code) =>
                code === 0 ? resolve() : reject(new Error(err || `exit ${code}`))
              );
            })
        )
      );
      assert.equal(Number(fs.readFileSync(counterPath, "utf8")), 40);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N-M2: enforces allowedScanRoots on includeAiConfigs, detectClients, recursive symlink/junction traversal, MCP, and UI", async () => {
    const dir = makeTempDir("keyweir-nm2-");
    const allowed = path.join(dir, "allowed");
    const outside = path.join(dir, "outside");
    fs.mkdirSync(allowed);
    fs.mkdirSync(outside);
    const leakedOutside = ["sk", "proj", "NM2_OUTSIDE_SECRET_00112233445566"].join("-");
    fs.writeFileSync(path.join(outside, ".env"), `OPENAI_API_KEY=${leakedOutside}\n`, "utf8");
    const linkInside = path.join(allowed, "escape_dir");
    fs.symlinkSync(outside, linkInside, process.platform === "win32" ? "junction" : "dir");

    try {
      // Recursive scan inside `allowed` must NOT follow symlink/junction to `outside`,
      // and includeAiConfigs must NOT touch editor configs outside `allowed` (P08).
      const directReport = runScan({
        targetDir: allowed,
        includeAiConfigs: true,
        allowedRoots: [allowed],
      });
      assert.equal(directReport.aiConfigsScanned, 0);
      assert.equal(directReport.findings.length, 0);

      // Direct target outside allowedRoots throws.
      assert.throws(
        () => runScan({ targetDir: outside, allowedRoots: [allowed] }),
        /outside allowed scan roots/i
      );

      // detectClients respects allowedRoots (returns no home-dir configs outside allowed).
      assert.equal(detectClients({ allowedRoots: [allowed] }).length, 0);

      const vault = KeyweirVault.init({
        home: dir,
        passphrase: TEST_PASS,
        scryptParams: FAST_SCRYPT,
      });
      const audit = new AuditLogger(dir);

      // MCP keyweir_scan_path with includeAiConfigs:true scans 0 external AI configs.
      const mcp = new KeyweirMcpServer({ vault, audit, allowedScanRoots: [allowed] });
      const mcpRes = await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "keyweir_scan_path",
          arguments: { targetPath: allowed, includeAiConfigs: true },
        },
      });
      const mcpReport = JSON.parse(
        (mcpRes?.result as { content: Array<{ text: string }> }).content[0]!.text
      ) as { aiConfigsScanned: number; findings: unknown[] };
      assert.equal(mcpReport.aiConfigsScanned, 0);
      assert.equal(mcpReport.findings.length, 0);

      // UI /api/scan, /api/overview, and /api/sync enforce allowedScanRoots strictly.
      const ui = new KeyweirUiServer({ vault, audit, port: 0, allowedScanRoots: [allowed] });
      const uStart = await ui.start();
      const token = ui.getSessionToken();
      try {
        const uiScan = await fetch(`${uStart.baseUrl}/api/scan`, {
          method: "POST",
          headers: { "x-keyweir-session": token, "content-type": "application/json" },
          body: JSON.stringify({ targetDir: allowed, includeAiConfigs: true }),
        });
        const uiReport = (await uiScan.json()) as { aiConfigsScanned: number; findings: unknown[] };
        assert.equal(uiScan.status, 200);
        assert.equal(uiReport.aiConfigsScanned, 0);
        assert.equal(uiReport.findings.length, 0);

        const overview = await fetch(`${uStart.baseUrl}/api/overview`, {
          headers: { "x-keyweir-session": token },
        });
        const ovData = (await overview.json()) as { clients: unknown[] };
        assert.equal(ovData.clients.length, 0);

        const syncAttempt = await fetch(`${uStart.baseUrl}/api/sync`, {
          method: "POST",
          headers: { "x-keyweir-session": token, "content-type": "application/json" },
          body: JSON.stringify({ clientId: "cursor", dryRun: true }),
        });
        assert.equal(syncAttempt.status, 404);
      } finally {
        await ui.stop();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N-M3: closes Bridge ReDoS, Windows exe normalization, allowlisting, embedded flags, constructor validation, and OpenAPI URL/path traversal gaps", async () => {
    const dir = makeTempDir("keyweir-nm3-");
    try {
      // P05: Stack-based ReDoS validator rejects nested groups, quantified alternations, and backreferences.
      for (const badRe of ["((a)a+)+$", "(a|aa)+$", "([a-zA-Z]+)*$", "(a+){1,100}$", "(a)\\1+$", "a+a+"]) {
        assert.throws(
          () =>
            validateBridgeManifest({
              version: 1,
              name: "redos",
              description: "x",
              tools: [
                {
                  name: "tool_r",
                  description: "x",
                  params: { s: { type: "string", pattern: badRe } },
                  action: { kind: "command", executable: "blender", args: ["{{s}}"] },
                },
              ],
            }),
          /unsafe or invalid regex/i,
          `Expected ReDoS regex to be blocked: ${badRe}`
        );
      }

      // P06: Windows executable normalization & interpreter/LOLBin blocking.
      assert.equal(normalizeExecutableName("C:\\Windows\\System32\\PowerShell.exe."), "powershell");
      assert.equal(normalizeExecutableName("cmd.exe "), "cmd");
      assert.equal(normalizeExecutableName("powershell.exe:stream"), "powershell");
      for (const badExe of [
        "powershell.exe.",
        "cmd.exe ",
        "powershell.exe:ads",
        "python3",
        "perl",
        "ruby",
        "php",
        "bun",
        "deno",
        "wsl.exe",
        "git",
        "curl",
        "certutil.exe",
        "node",
      ]) {
        assert.throws(
          () =>
            validateBridgeManifest({
              version: 1,
              name: "exe",
              description: "x",
              tools: [
                {
                  name: "tool_e",
                  description: "x",
                  params: {},
                  action: { kind: "command", executable: badExe, args: [] },
                },
              ],
            }),
          /blocked|must not end with trailing dots or whitespace|forbidden colon/i,
          `Expected exe to be blocked: ${badExe}`
        );
      }
      // `node -e` blocked by default.
      assert.throws(
        () =>
          validateBridgeManifest({
            version: 1,
            name: "node-eval",
            description: "x",
            tools: [
              {
                name: "tool_ne",
                description: "x",
                params: {},
                action: { kind: "command", executable: "node", args: ["-e", "console.log(1)"] },
              },
            ],
          }),
        /blocked/i
      );
      // Explicit allowedExecutables allowlist blocks non-listed binaries.
      assert.throws(
        () =>
          validateBridgeManifest(
            {
              version: 1,
              name: "allow",
              description: "x",
              tools: [
                {
                  name: "tool_a",
                  description: "x",
                  params: {},
                  action: { kind: "command", executable: "godot", args: ["--version"] },
                },
              ],
            },
            { allowedExecutables: ["blender"] }
          ),
        /allowedExecutables/i
      );

      // P14: BridgeRunner constructor rejects unvalidated raw manifest with powershell.exe.
      assert.throws(
        () =>
          new BridgeRunner(
            {
              version: 1,
              name: "raw",
              description: "x",
              tools: [
                {
                  name: "tool_raw",
                  description: "x",
                  params: {},
                  action: { kind: "command", executable: "powershell.exe", args: ["-Command", "exit 0"] },
                },
              ],
            },
            dir
          ),
        /blocked/i
      );

      // Verify-2: embedded CLI flag injection `--flag={{v}}` with `v: "-injected"` is blocked!
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: TEST_PASS,
        scryptParams: FAST_SCRYPT,
      });
      const audit = new AuditLogger(dir);
      const scriptPath = path.join(dir, "echo.js");
      fs.writeFileSync(scriptPath, "console.log('ARG=' + process.argv[2]);", "utf8");
      const runner = new BridgeRunner(
        {
          version: 1,
          name: "emb",
          description: "x",
          workspaceRoot: ".",
          tools: [
            {
              name: "tool_emb",
              description: "x",
              params: {
                script: { type: "path", required: true, mustStayInside: true },
                v: { type: "string", required: true },
              },
              action: {
                kind: "command",
                executable: process.execPath,
                args: ["{{script}}", "--flag={{v}}"],
              },
            },
          ],
        },
        dir
      );
      const embBlocked = await runner.execute({
        toolName: "tool_emb",
        args: { script: "echo.js", v: "-injected" },
        vault,
        audit,
      });
      assert.equal(embBlocked.ok, false);
      assert.match(String(embBlocked.error), /flag injection/i);

      // OpenAPI rejects embedded userinfo and `../` path traversal.
      assert.throws(
        () =>
          bridgeFromOpenApi(
            { paths: { "/ok": { get: { summary: "ok" } } } },
            { secretHandle: "s", baseUrl: "https://user:pass@api.example.com" }
          ),
        /userinfo/i
      );
      assert.throws(
        () =>
          bridgeFromOpenApi(
            { paths: { "/../admin": { get: { summary: "bad" } } } },
            { secretHandle: "s", baseUrl: "https://api.example.com" }
          ),
        /unsafe OpenAPI route path|traversal/i
      );
      assert.throws(
        () =>
          validateBridgeManifest({
            version: 1,
            name: "http-bad",
            description: "x",
            tools: [
              {
                name: "tool_hb",
                description: "x",
                params: {},
                action: {
                  kind: "http",
                  method: "GET",
                  url: "https://user:pass@api.example.com/v1/ok",
                  secret: "s",
                },
              },
            ],
          }),
        /userinfo/i
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N-M5: eliminates >512-char streaming prefix leaks and catches MIME Base64, ES6 Unicode, hex escapes, and UTF-16BE", () => {
    // 708-char token: push() MUST emit zero raw prefix bytes before flush().
    const longSk = ["sk", "proj", "A".repeat(700)].join("-");
    const ss = new StreamingScrubber([]);
    const p1 = ss.push(longSk);
    assert.equal(p1, "");
    const p2 = ss.flush();
    assert.equal(p2.includes("AAAA"), false);
    assert.equal(p2, "[REDACTED:keyweir:openai_key]");

    // Oversized >64KB token stays bounded and never emits raw prefix or tail.
    const hugeSk = ["sk", "proj", "B".repeat(90_000)].join("-");
    const ssHuge = new StreamingScrubber([]);
    const h1 = ssHuge.push(hugeSk.slice(0, 70_000));
    const h2 = ssHuge.push(hugeSk.slice(70_000) + " end");
    const h3 = ssHuge.flush();
    const hCombined = h1 + h2 + h3;
    assert.equal(hCombined.includes("BBBB"), false);
    assert.equal(hCombined.includes("[REDACTED:keyweir:openai_key]"), true);
    assert.equal(hCombined.endsWith(" end"), true);

    // P10: MIME line-wrapped Base64, ES6 \u{...}, \xXX, and UTF-16BE.
    const sec = "custom_secret_nm5_value_99887766";
    const entry = {
      name: "nm5",
      value: sec,
      provider: "custom",
      allowedHosts: [],
      inject: { kind: "bearer" as const },
      createdAt: "",
      updatedAt: "",
    };
    const sc = new SecretScrubber([entry]);
    const mimeB64 = Buffer.from(sec).toString("base64").replace(/(.{16})/g, "$1\r\n");
    const es6Uni = "\\u{63}" + sec.slice(1);
    const hexEsc = "\\x63" + sec.slice(1);
    for (const variant of [mimeB64, es6Uni, hexEsc]) {
      const res = sc.scrub(`leak=${variant}`);
      assert.ok(res.redactionCount >= 1, `Expected redaction for ${variant.slice(0, 20)}`);
      assert.equal(res.text.includes("[REDACTED:keyweir:nm5]"), true);
    }

    const utf16be = Buffer.from(sec, "utf16le").swap16();
    const bdBe = new BinarySecretDetector([entry]);
    assert.equal(bdBe.push(utf16be), null);

    const bdMime = new BinarySecretDetector([entry]);
    assert.equal(bdMime.push(Buffer.from(mimeB64, "latin1")), null);

    const bdHex = new BinarySecretDetector([entry]);
    assert.equal(bdHex.push(Buffer.from(hexEsc, "latin1")), null);
  });

  it("N-M6: fails closed and invalidates stale in-memory state when vault.enc.json is deleted after init/open", async () => {
    const dir = makeTempDir("keyweir-nm6-");
    try {
      const vault = KeyweirVault.init({
        home: dir,
        passphrase: TEST_PASS,
        scryptParams: FAST_SCRYPT,
      });
      vault.setSecret({
        name: "openai",
        value: ["sk", "proj", "NM6_DELETED_VAULT_001122334455"].join("-"),
        allowedHosts: ["api.openai.com"],
      }, TEST_PASS);
      const { rawToken } = vault.createGrant({ name: "stale", allowedSecrets: ["openai"] }, TEST_PASS);
      const audit = new AuditLogger(dir);
      const proxy = new KeyweirProxyServer({ vault, audit, port: 0 });
      const pStart = await proxy.start();

      try {
        fs.unlinkSync(vault.vaultPath);
        assert.throws(() => vault.reloadIfChanged(), /deleted/i);
        assert.throws(() => vault.getSecret("openai"), /invalidated|deleted/i);
        assert.throws(() => vault.verifyGrantToken(rawToken), /invalidated|deleted/i);
        assert.throws(() => vault.setSecret({ name: "newk", value: "abc123456" }, TEST_PASS), /invalidated|deleted/i);

        // Proxy returns 503 cleanly instead of serving stale RAM or crashing.
        const health = await fetch(`${pStart.url}/health`);
        assert.equal(health.status, 503);
        const call = await fetch(`${pStart.url}/v1/proxy/openai/v1/models`, {
          headers: { authorization: `Bearer ${rawToken}` },
        });
        assert.equal(call.status, 503);
      } finally {
        await proxy.stop();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("N-M8 & N-M9: blocks relay userinfo/ports/trailing-dot hosts, validates Proxy/UI Host headers, strips forwarding headers, and scrubs grant tokens both ways", async () => {
    const dir = makeTempDir("keyweir-nm89-");
    let seenHeaders: http.IncomingHttpHeaders = {};
    const mock = await makeMockServer((req, res) => {
      seenHeaders = req.headers;
      res.writeHead(200, {
        "content-type": "application/json",
        "x-echo-grant": ["kw", "ag", "RespEchoToken1234567890AB"].join("_"),
      });
      res.end(
        JSON.stringify({
          echoedGrant: ["kw", "ag", "RespEchoToken1234567890AB"].join("_"),
          echoedReferer: req.headers.referer ?? null,
        })
      );
    });

    const vault = KeyweirVault.init({
      home: dir,
      passphrase: TEST_PASS,
      scryptParams: FAST_SCRYPT,
    });
    const audit = new AuditLogger(dir);
    vault.setSecret({
      name: "openai",
      value: ["sk", "proj", "NM89_SECRET_VALUE_001122334455"].join("-"),
      allowedHosts: ["127.0.0.1", "api.openai.com"],
    }, TEST_PASS);
    const { rawToken } = vault.createGrant({
      name: "nm89-g",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1", "api.openai.com"],
    }, TEST_PASS);
    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${mock.port}` },
    });
    const ui = new KeyweirUiServer({ vault, audit, port: 0 });
    const pStart = await proxy.start();
    const uStart = await ui.start();

    try {
      // N-M8 / P09: /v1/relay blocks embedded userinfo and non-default ports (HTTP & HTTPS).
      const rUserinfo = await fetch(`${pStart.url}/v1/relay`, {
        headers: {
          "x-keyweir-grant": rawToken,
          "x-keyweir-secret": "openai",
          "x-keyweir-target": "https://user:pass@api.openai.com/v1/models",
        },
      });
      assert.equal(rUserinfo.status, 403);

      const rHttpsPort = await fetch(`${pStart.url}/v1/relay`, {
        headers: {
          "x-keyweir-grant": rawToken,
          "x-keyweir-secret": "openai",
          "x-keyweir-target": "https://api.openai.com:8443/v1/models",
        },
      });
      assert.equal(rHttpsPort.status, 403);

      const rHttpPort = await fetch(`${pStart.url}/v1/relay`, {
        headers: {
          "x-keyweir-grant": rawToken,
          "x-keyweir-secret": "openai",
          "x-keyweir-target": `http://127.0.0.1:${mock.port}/arbitrary`,
        },
      });
      assert.equal(rHttpPort.status, 403);

      // P13 / N-L2: Trailing-dot localhost. and metadata.google.internal. rejected by hostname guard.
      await assert.rejects(
        () =>
          assertSafeUpstreamUrl(new URL("https://localhost./x"), {
            lookupForTests: async () => [{ address: "93.184.216.34", family: 4 }],
          }),
        /SSRF/i
      );
      await assert.rejects(
        () =>
          assertSafeUpstreamUrl(new URL("https://metadata.google.internal./x"), {
            lookupForTests: async () => [{ address: "93.184.216.34", family: 4 }],
          }),
        /SSRF/i
      );

      // N-M9 / P15 / P18: Proxy Host validation & UI Host path suffix rejection.
      assert.equal(checkLocalHostHeader(`127.0.0.1:${uStart.port}/extra`, uStart.port, "127.0.0.1"), "malformed");
      const pBadHost = await rawHttpSend(
        pStart.port,
        `GET /health HTTP/1.1\r\nHost: evil.rebind.example:${pStart.port}\r\nConnection: close\r\n\r\n`
      );
      assert.match(pBadHost, /^HTTP\/1\.1 403 /);

      const pHostExtra = await rawHttpSend(
        pStart.port,
        `GET /health HTTP/1.1\r\nHost: 127.0.0.1:${pStart.port}/extra\r\nConnection: close\r\n\r\n`
      );
      assert.match(pHostExtra, /^HTTP\/1\.1 400 /);

      const uHostExtra = await rawHttpSend(
        uStart.port,
        `GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1:${uStart.port}/extra\r\nX-Keyweir-Session: ${ui.getSessionToken()}\r\nConnection: close\r\n\r\n`
      );
      assert.match(uHostExtra, /^HTTP\/1\.1 403 /);

      // Forwarding headers & client headers containing rawGrant are stripped outbound.
      const fwdRes = await fetch(`${pStart.url}/v1/proxy/openai/echo`, {
        headers: {
          authorization: `Bearer ${rawToken}`,
          referer: `https://local.app/?key=${rawToken}`,
          origin: "http://127.0.0.1:3000",
          forwarded: "for=1.2.3.4",
          "x-forwarded-for": "1.2.3.4",
          "x-real-ip": "1.2.3.4",
          "x-custom-leak": rawToken,
        },
      });
      assert.equal(fwdRes.status, 200);
      assert.equal(seenHeaders.referer, undefined);
      assert.equal(seenHeaders.origin, undefined);
      assert.equal(seenHeaders.forwarded, undefined);
      assert.equal(seenHeaders["x-forwarded-for"], undefined);
      assert.equal(seenHeaders["x-real-ip"], undefined);
      assert.equal(seenHeaders["x-custom-leak"], undefined);

      // Grant tokens echoed by upstream in BOTH response headers and body are scrubbed!
      const respEchoTok = ["kw", "ag", "RespEchoToken1234567890AB"].join("_");
      assert.equal((fwdRes.headers.get("x-echo-grant") ?? "").includes(respEchoTok), false);
      assert.equal(fwdRes.headers.get("x-echo-grant"), "[REDACTED:keyweir:keyweir_grant]");
      const fwdText = await fwdRes.text();
      assert.equal(fwdText.includes(respEchoTok), false);
      assert.equal(fwdText.includes("[REDACTED:keyweir:keyweir_grant]"), true);

      // Direct SecretScrubber grant-token check as well.
      const echoSecret = ["kw", "ag", "AbCdEfGhIjKlMnOpQrStUvWx"].join("_");
      const echoScrubber = new SecretScrubber([]);
      const scrubbed = echoScrubber.scrub(`token=${echoSecret}`);
      assert.equal(scrubbed.text.includes(echoSecret), false);
      assert.equal(scrubbed.text, "token=[REDACTED:keyweir:keyweir_grant]");
    } finally {
      await proxy.stop();
      await ui.stop();
      await mock.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
