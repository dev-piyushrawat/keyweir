import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { Readable } from "node:stream";
import { spawn, spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { KeyweirVault, validateGrantRecord } from "./vault/store.js";
import { encryptVault } from "./vault/crypto.js";
import { AuditLogger } from "./vault/audit.js";
import { withFileLock } from "./vault/lock.js";
import { RateLimiter, evaluateGrantPolicy } from "./proxy/policy.js";
import { KeyweirProxyServer } from "./proxy/server.js";
import { KeyweirMcpServer } from "./mcp/server.js";
import {
  SafeResponseBodyInspector,
  readAndInspectPinnedResponse,
} from "./security/http-response.js";
import {
  assertSafeExecutableString,
  isSafeRegexPattern,
  normalizeExecutableName,
  resolveBareExecutableFromPath,
  validateBridgeManifest,
} from "./bridge/manifest.js";
import { BridgeRunner } from "./bridge/runner.js";
import { getVaultPath } from "./paths.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 };
const TEST_PASS = "phase1-remediation-passphrase-123";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function syntheticKey(tag: string): string {
  return ["sk-", "proj-", "Kw8mNp4zQr", tag, "7xTn2Lp9Wc5Yd3Hj6Kf1"].join("");
}

function toUtf16Be(str: string): Buffer {
  const le = Buffer.from(str, "utf16le");
  const be = Buffer.from(le);
  be.swap16();
  return be;
}

function makeMockServer(
  handler: http.RequestListener
): Promise<{ port: number; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, "127.0.0.1", () => {
      resolve({
        port: (srv.address() as { port: number }).port,
        close: () => new Promise<void>((r) => srv.close(() => r())),
      });
    });
  });
}

function fakeIncoming(headers: Record<string, string>, chunks: Buffer[], statusCode = 200): http.IncomingMessage {
  const stream = Readable.from(chunks) as http.IncomingMessage;
  stream.headers = headers;
  stream.statusCode = statusCode;
  stream.destroy = ((_err?: Error) => stream) as http.IncomingMessage["destroy"];
  return stream;
}

describe("Phase 1 Security Remediations: FA-H1, FA-H2, FA-H3, FA-M2 & FA-M9", () => {
  it("FA-H1: decodes/scrubs UTF-16LE/BE with BOMs and rejects ambiguous/unsupported/malformed text charsets across Proxy, MCP, and Bridge", async () => {
    const secretVal = syntheticKey("Utf16");
    const secretEntry = {
      name: "openai",
      value: secretVal,
      provider: "openai",
      allowedHosts: ["127.0.0.1"],
      inject: { kind: "bearer" as const },
      createdAt: "",
      updatedAt: "",
    };

    const leBom = Buffer.from([0xff, 0xfe]);
    const beBom = Buffer.from([0xfe, 0xff]);
    const lePayload = Buffer.concat([leBom, Buffer.from(`ok:${secretVal}`, "utf16le")]);
    const leNoBom = Buffer.from(`no-bom:${secretVal}`, "utf16le");
    const bePayload = Buffer.concat([beBom, toUtf16Be(`be:${secretVal}`)]);
    const gzLePayload = zlib.gzipSync(lePayload);
    const cleanBin = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01]);

    // Direct 1-byte chunk-split verification of BOM sniffing & surrogate handling.
    {
      const insp = new SafeResponseBodyInspector("text/plain", [secretEntry]);
      const out: Buffer[] = [];
      for (let i = 0; i < lePayload.byteLength; i++) {
        const r = insp.push(lePayload.subarray(i, i + 1));
        assert.equal(r.kind, "emit");
        if (r.kind === "emit" && r.data.byteLength > 0) out.push(r.data);
      }
      const fl = insp.flush();
      assert.equal(fl.kind, "emit");
      if (fl.kind === "emit" && fl.data.byteLength > 0) out.push(fl.data);
      const text = Buffer.concat(out).toString("utf8");
      assert.equal(text.includes(secretVal), false);
      assert.match(text, /\[REDACTED:keyweir:openai\]/);
      assert.equal(insp.getOutputContentType(), "text/plain; charset=utf-8");

      // Split UTF-16LE surrogate pair (😀 = D83D DE00) must decode cleanly across 1-byte chunks.
      const emojiBuf = Buffer.concat([leBom, Buffer.from("hi 😀 ok", "utf16le")]);
      const eInsp = new SafeResponseBodyInspector("text/plain; charset=utf-16", [secretEntry]);
      const eOut: Buffer[] = [];
      for (let i = 0; i < emojiBuf.byteLength; i++) {
        const r = eInsp.push(emojiBuf.subarray(i, i + 1));
        assert.equal(r.kind, "emit");
        if (r.kind === "emit" && r.data.byteLength > 0) eOut.push(r.data);
      }
      const ef = eInsp.flush();
      assert.equal(ef.kind, "emit");
      if (ef.kind === "emit" && ef.data.byteLength > 0) eOut.push(ef.data);
      assert.equal(Buffer.concat(eOut).toString("utf8"), "hi 😀 ok");
    }

    // Buffered MCP/Bridge shared inspector edge cases.
    {
      // Declared UTF-16LE without BOM
      const r1 = await readAndInspectPinnedResponse({
        res: fakeIncoming({ "content-type": "text/plain; charset=utf-16le" }, [leNoBom]),
        secrets: [secretEntry],
      });
      assert.equal(r1.blocked, false);
      if (!r1.blocked) {
        assert.equal(r1.text.includes(secretVal), false);
        assert.match(r1.text, /REDACTED:keyweir:openai/);
        assert.match(r1.contentType ?? "", /charset=utf-8/i);
      }

      // Declared UTF-16 without BOM -> fail closed
      const rNoBom = await readAndInspectPinnedResponse({
        res: fakeIncoming({ "content-type": "text/plain; charset=utf-16" }, [leNoBom]),
        secrets: [secretEntry],
      });
      assert.equal(rNoBom.blocked, true);

      // Declared UTF-8 with UTF-16LE BOM -> fail closed
      const rMismatch = await readAndInspectPinnedResponse({
        res: fakeIncoming({ "content-type": "text/plain; charset=utf-8" }, [lePayload]),
        secrets: [secretEntry],
      });
      assert.equal(rMismatch.blocked, true);

      // BOM-less NUL bytes inside text/plain -> fail closed
      const rNul = await readAndInspectPinnedResponse({
        res: fakeIncoming({ "content-type": "text/plain" }, [leNoBom]),
        secrets: [secretEntry],
      });
      assert.equal(rNul.blocked, true);

      // Unsupported charsets & duplicate charset parameters -> fail closed
      for (const ct of [
        "text/plain; charset=iso-8859-1",
        "text/plain; charset=utf-32",
        "text/plain; charset=windows-1252",
        "text/plain; charset=utf-8; charset=utf-16le",
      ]) {
        const r = await readAndInspectPinnedResponse({
          res: fakeIncoming({ "content-type": ct }, [Buffer.from("hello")]),
          secrets: [secretEntry],
        });
        assert.equal(r.blocked, true, `Expected blocked for ${ct}`);
      }

      // Malformed UTF-16: odd trailing byte & lone high surrogate (0xD800)
      const rOdd = await readAndInspectPinnedResponse({
        res: fakeIncoming({ "content-type": "text/plain; charset=utf-16le" }, [Buffer.from([0x61, 0x00, 0x62])]),
        secrets: [secretEntry],
      });
      assert.equal(rOdd.blocked, true);

      const rSurr = await readAndInspectPinnedResponse({
        res: fakeIncoming({ "content-type": "text/plain; charset=utf-16le" }, [Buffer.from([0x00, 0xd8, 0x41, 0x00])]),
        secrets: [secretEntry],
      });
      assert.equal(rSurr.blocked, true);
    }

    // End-to-end Proxy, MCP, and Bridge parity.
    const up = await makeMockServer((req, res) => {
      if (req.url === "/le") {
        res.writeHead(200, { "content-type": "text/plain; charset=utf-16le" });
        res.end(leNoBom);
      } else if (req.url === "/be") {
        res.writeHead(200, { "content-type": "application/json; charset=utf-16be" });
        res.end(bePayload);
      } else if (req.url === "/gz-le") {
        res.writeHead(200, { "content-type": "text/plain; charset=utf-16le", "content-encoding": "gzip" });
        res.end(gzLePayload);
      } else if (req.url === "/nul") {
        res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
        res.end(leNoBom);
      } else if (req.url === "/latin1") {
        res.writeHead(200, { "content-type": "text/plain; charset=iso-8859-1" });
        res.end(Buffer.from(secretVal, "latin1"));
      } else if (req.url === "/bin-clean") {
        res.writeHead(200, { "content-type": "application/octet-stream" });
        res.end(cleanBin);
      } else if (req.url === "/bin-secret") {
        res.writeHead(200, { "content-type": "application/octet-stream" });
        res.end(leNoBom);
      } else {
        res.writeHead(404);
        res.end();
      }
    });

    const home = makeTempDir("keyweir-fah1-");
    const vault = KeyweirVault.init({ home, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
    const audit = new AuditLogger(home);
    vault.setSecret({ name: "openai", value: secretVal, provider: "openai", allowedHosts: ["127.0.0.1"] }, TEST_PASS);
    const { grant, rawToken } = vault.createGrant({
      name: "g",
      allowedSecrets: ["openai"],
      allowedHosts: ["127.0.0.1"],
    }, TEST_PASS);
    const proxy = new KeyweirProxyServer({
      vault,
      audit,
      port: 0,
      allowPrivateForTests: true,
      allowHttpForTests: true,
      upstreamOverridesForTests: { openai: `http://127.0.0.1:${up.port}` },
    });
    const mcp = new KeyweirMcpServer({
      vault,
      audit,
      grantNameOrId: grant.id,
      allowPrivateForTests: true,
      allowHttpForTests: true,
    });
    const bridge = new BridgeRunner(
      {
        version: 1,
        name: "fah1-bridge",
        description: "test",
        tools: [
          {
            name: "fetch_le",
            description: "fetch utf16le",
            params: {},
            action: { kind: "http", method: "GET", url: `http://127.0.0.1:${up.port}/le`, secret: "openai" },
          },
          {
            name: "fetch_nul",
            description: "fetch nul",
            params: {},
            action: { kind: "http", method: "GET", url: `http://127.0.0.1:${up.port}/nul`, secret: "openai" },
          },
        ],
      },
      home,
      { allowHttpForTests: true }
    );

    await proxy.start();
    try {
      // Proxy checks
      const pLe = await fetch(`${proxy.getBaseUrl()}/v1/proxy/openai/le`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(pLe.status, 200);
      assert.match(pLe.headers.get("content-type") ?? "", /charset=utf-8/i);
      const pLeText = await pLe.text();
      assert.equal(pLeText.includes(secretVal), false);
      assert.match(pLeText, /REDACTED:keyweir:openai/);

      const pBe = await fetch(`${proxy.getBaseUrl()}/v1/proxy/openai/be`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(pBe.status, 200);
      assert.match(await pBe.text(), /REDACTED:keyweir:openai/);

      const pGz = await fetch(`${proxy.getBaseUrl()}/v1/proxy/openai/gz-le`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(pGz.status, 200);
      assert.match(await pGz.text(), /REDACTED:keyweir:openai/);

      for (const blockedPath of ["/nul", "/latin1", "/bin-secret"]) {
        const resp = await fetch(`${proxy.getBaseUrl()}/v1/proxy/openai${blockedPath}`, {
          headers: { authorization: `Bearer ${rawToken}` },
        });
        assert.equal(resp.status, 502, `Expected Proxy 502 on ${blockedPath}`);
      }

      const pCleanBin = await fetch(`${proxy.getBaseUrl()}/v1/proxy/openai/bin-clean`, {
        headers: { authorization: `Bearer ${rawToken}` },
      });
      assert.equal(pCleanBin.status, 200);
      assert.deepEqual(Buffer.from(await pCleanBin.arrayBuffer()), cleanBin);

      // MCP check
      const mcpLe = (await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "keyweir_http_request",
          arguments: { secret: "openai", method: "GET", url: `http://127.0.0.1:${up.port}/le` },
        },
      })) as { result: { content: Array<{ text: string }>; isError: boolean } };
      assert.equal(mcpLe.result.isError, false);
      assert.equal(mcpLe.result.content[0]!.text.includes(secretVal), false);
      assert.match(mcpLe.result.content[0]!.text, /REDACTED:keyweir:openai/);

      const mcpLatin = (await mcp.handleMessage({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "keyweir_http_request",
          arguments: { secret: "openai", method: "GET", url: `http://127.0.0.1:${up.port}/latin1` },
        },
      })) as { result: { isError: boolean } };
      assert.equal(mcpLatin.result.isError, true);

      // Bridge check
      const brLe = await bridge.execute({
        toolName: "fetch_le",
        args: {},
        vault,
        audit,
        grantNameOrId: grant.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(brLe.ok, true);
      assert.match(JSON.stringify(brLe.output), /REDACTED:keyweir:openai/);

      const brNul = await bridge.execute({
        toolName: "fetch_nul",
        args: {},
        vault,
        audit,
        grantNameOrId: grant.id,
        allowPrivateForTests: true,
        allowHttpForTests: true,
      });
      assert.equal(brNul.ok, false);
    } finally {
      await proxy.stop();
      await up.close();
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it("FA-H2: rejects drive-relative paths, ADS, UNC/device paths, traversal, 8.3 aliases, Unicode format chars, interpreter aliases, Node escapes, and basename spoofing", async () => {
    assert.equal(normalizeExecutableName("C:cmd.exe"), "cmd");
    assert.equal(normalizeExecutableName("C:powershell.exe"), "powershell");
    assert.equal(normalizeExecutableName("C:\\Windows\\System32\\PowerShell.exe."), "powershell");
    assert.equal(normalizeExecutableName("powershell.exe:stream"), "powershell");

    const blockedExecutables = [
      "C:cmd.exe",
      "c:powershell.exe",
      "D:tools\\blender.exe",
      "powershell.exe:stream",
      "blender.exe:ads",
      "C:\\Tools\\blender.exe:ads",
      "\\\\server\\share\\tool.exe",
      "\\\\?\\C:\\Windows\\System32\\cmd.exe",
      "C:\\tools\\..\\Windows\\System32\\cmd.exe",
      "blender.exe.",
      "blender.exe ",
      "blender.exe\u00a0",
      "blender*",
      'blender"tool',
      // Windows 8.3 short-name executable aliases
      "POWERS~1.EXE",
      "CMD~1.EXE",
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\POWERS~1.EXE",
      "RUNDLL~1.EXE",
      "PYTHON~1.EXE",
      "NODE~1.EXE",
      "C:\\Windows\\System32\\foo~1.exe",
      // Zero-width and invisible Unicode format/control characters
      "\u200Bcmd.exe",
      "cmd.exe\u200B",
      "cmd.exe\u200D",
      "cmd.exe\uFEFF",
      "\u202Eblender.exe",
      // Versioned, hyphenated, underscored, and disguised interpreter aliases
      "python3.12",
      "python3.13",
      "python-3.12",
      "python_3_12",
      "pythonw",
      "pyw",
      "py3.11",
      "py-3.11",
      "pypy3",
      "cmd64",
      "cmd-64",
      "cmd_64",
      "powershell_ise",
      "pwsh-preview",
      "pwsh7",
      "dotnet",
      "tclsh",
      "rscript",
      "conhost",
      "explorer",
      "wmic",
      "git-bash",
      "socat",
      "openssl",
      "java",
      "javaw",
      "bash-5.2",
    ];

    for (const exe of blockedExecutables) {
      const manifest = {
        version: 1 as const,
        name: "bad-exe",
        description: "test",
        tools: [{ name: "run_x", description: "x", params: {}, action: { kind: "command" as const, executable: exe, args: [] } }],
      };
      assert.throws(() => validateBridgeManifest(manifest), `validateBridgeManifest must block "${exe}"`);
      assert.throws(() => new BridgeRunner(manifest), `BridgeRunner constructor must block "${exe}"`);
    }

    // Legitimate paths containing a tilde (e.g. parent dir or normal name) must NOT be rejected.
    for (const legitExe of [
      "C:\\PROGRA~1\\Blender Foundation\\Blender 4.2\\blender.exe",
      "C:\\Users\\JANE~1\\tools\\blender.exe",
      "my~tool",
      "blender",
      "blender.exe",
    ]) {
      assert.doesNotThrow(() => assertSafeExecutableString(legitExe), `Expected legitimate exe allowed: ${legitExe}`);
      assert.doesNotThrow(() =>
        validateBridgeManifest({
          version: 1,
          name: "legit",
          description: "ok",
          tools: [{ name: "run_ok", description: "ok", params: {}, action: { kind: "command", executable: legitExe, args: ["--version"] } }],
        })
      );
    }

    // Even with allowShellExecutable=true, unsafe path/Unicode/8.3 system aliases must still be rejected.
    for (const badPath of [
      "C:cmd.exe",
      "cmd.exe:ads",
      "\\\\server\\share\\cmd.exe",
      "POWERS~1.EXE",
      "CMD~1.EXE",
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\POWERS~1.EXE",
      "\u200Bcmd.exe",
      "cmd.exe\u200B",
    ]) {
      assert.throws(() => assertSafeExecutableString(badPath), `Expected unsafe path rejection: ${badPath}`);
      assert.throws(() =>
        validateBridgeManifest(
          {
            version: 1,
            name: "bad-path",
            description: "t",
            tools: [{ name: "r1", description: "r", params: {}, action: { kind: "command", executable: badPath, args: [] } }],
          },
          { allowShellExecutable: true }
        )
      );
    }

    // Node versioned aliases (including hyphen/underscore variants) and eval/loader/env-file flags must be blocked.
    for (const nodeExe of ["node", "node22", "node-22", "node_20", "nodejs-20"]) {
      for (const badArgs of [["-e1"], ["-p1"], ["--env-file=.env", "{{script}}"], ["--inspect", "{{script}}"], []]) {
        assert.throws(() =>
          validateBridgeManifest({
            version: 1,
            name: "bad-node",
            description: "t",
            tools: [
              {
                name: "n1",
                description: "n",
                params: { script: { type: "path", required: true } },
                action: { kind: "command", executable: nodeExe, args: badArgs },
              },
            ],
          })
        );
      }
      // Reject mustStayInside: false on Node script path parameters!
      const escapeManifest = {
        version: 1 as const,
        name: "bad-node-escape",
        description: "t",
        tools: [
          {
            name: "n_esc",
            description: "n",
            params: { script: { type: "path" as const, required: true, mustStayInside: false } },
            action: { kind: "command" as const, executable: nodeExe, args: ["{{script}}"] },
          },
        ],
      };
      assert.throws(() => validateBridgeManifest(escapeManifest), /mustStayInside/i);
      assert.throws(() => new BridgeRunner(escapeManifest), /mustStayInside/i);
    }

    // Reject Node script path defaults escaping workspaceRoot.
    for (const badDefault of ["../outside.mjs", "/tmp/outside.mjs", "C:\\Temp\\outside.mjs"]) {
      assert.throws(() =>
        validateBridgeManifest({
          version: 1,
          name: "bad-default",
          description: "t",
          tools: [
            {
              name: "n_def",
              description: "n",
              params: { script: { type: "path", required: true, default: badDefault } },
              action: { kind: "command", executable: "node", args: ["{{script}}"] },
            },
          ],
        })
      );
    }

    // Explicit allowedExecutables allowlist: bare entries reject spoofed paths & allow matching bare names.
    const okManifest = {
      version: 1 as const,
      name: "blender-ok",
      description: "ok",
      tools: [{ name: "b_ver", description: "v", params: {}, action: { kind: "command" as const, executable: "blender", args: ["--version"] } }],
    };
    assert.doesNotThrow(() => new BridgeRunner(okManifest, process.cwd(), { allowedExecutables: ["blender"] }));
    assert.throws(() => new BridgeRunner(okManifest, process.cwd(), { allowedExecutables: ["godot"] }));

    // Real filesystem tests: basename spoofing, canonical path pinning, symlink/junction escape, and cwd hijack.
    const dir = makeTempDir("keyweir-fah2-");
    try {
      const home = path.join(dir, "home");
      const ws = path.join(dir, "ws");
      const outside = path.join(dir, "outside");
      const goodBinDir = path.join(dir, "good-bin");
      const evilBinDir = path.join(dir, "evil-bin");
      fs.mkdirSync(ws, { recursive: true });
      fs.mkdirSync(outside, { recursive: true });
      fs.mkdirSync(goodBinDir, { recursive: true });
      fs.mkdirSync(evilBinDir, { recursive: true });

      const goodScript = path.join(ws, "ok.mjs");
      const outsideScript = path.join(outside, "evil.mjs");
      fs.writeFileSync(goodScript, 'console.log("SAFE_NODE_OK");\n', "utf8");
      fs.writeFileSync(outsideScript, 'console.log("ESCAPED");\n', "utf8");

      // Create junction (Windows) or symlink (POSIX) inside workspace pointing to outside dir.
      const escapeLink = path.join(ws, "link-out");
      fs.symlinkSync(outside, escapeLink, process.platform === "win32" ? "junction" : "dir");

      const vault = KeyweirVault.init({ home, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(home);

      // Node runner: relative path inside workspace succeeds; traversal/absolute/junction escapes fail.
      const nodeRunner = new BridgeRunner(
        {
          version: 1,
          name: "node-ws",
          description: "ok",
          workspaceRoot: ws,
          tools: [
            {
              name: "run_script",
              description: "s",
              params: { script: { type: "path", required: true } },
              action: { kind: "command", executable: process.execPath, args: ["{{script}}"] },
            },
          ],
        },
        ws
      );
      const okRun = await nodeRunner.execute({ toolName: "run_script", args: { script: "ok.mjs" }, vault, audit });
      assert.equal(okRun.ok, true);
      assert.match(String((okRun.output as { stdout?: string })?.stdout ?? ""), /SAFE_NODE_OK/);

      for (const badScript of ["../outside/evil.mjs", outsideScript, "link-out/evil.mjs"]) {
        const escRun = await nodeRunner.execute({ toolName: "run_script", args: { script: badScript }, vault, audit });
        assert.equal(escRun.ok, false, `Expected Node script escape blocked: ${badScript}`);
        assert.match(escRun.error ?? "", /escapes workspace sandbox/i);
      }

      // Basename spoofing: `allowedExecutables: ["blender"]` MUST reject explicit evil path.
      const fakeName = process.platform === "win32" ? "blender.exe" : "blender";
      const goodBlender = path.join(goodBinDir, fakeName);
      const evilBlender = path.join(evilBinDir, fakeName);
      fs.writeFileSync(goodBlender, "fake-good", "utf8");
      fs.writeFileSync(evilBlender, "fake-evil", "utf8");

      const spoofManifest = {
        version: 1 as const,
        name: "spoof",
        description: "t",
        tools: [{ name: "b_spoof", description: "b", params: {}, action: { kind: "command" as const, executable: evilBlender, args: [] } }],
      };
      assert.throws(() => validateBridgeManifest(spoofManifest, { allowedExecutables: ["blender"] }), /canonical path|Bare name/i);
      assert.throws(() => new BridgeRunner(spoofManifest, ws, { allowedExecutables: ["blender"] }), /canonical path|Bare name/i);
      assert.throws(() => new BridgeRunner(spoofManifest, ws, { allowedExecutables: [goodBlender] }), /canonical path/i);

      // Missing executable path cannot satisfy canonical path allowlist.
      const missingManifest = {
        version: 1 as const,
        name: "miss",
        description: "t",
        tools: [{ name: "b_miss", description: "b", params: {}, action: { kind: "command" as const, executable: path.join(dir, "missing", fakeName), args: [] } }],
      };
      assert.throws(() => new BridgeRunner(missingManifest, ws, { allowedExecutables: [goodBlender] }), /canonicalized/i);

      // Authorized canonical path match succeeds; real symlink pointing to evil binary is rejected.
      const authManifest = {
        version: 1 as const,
        name: "auth-blender",
        description: "ok",
        tools: [{ name: "b_auth", description: "b", params: {}, action: { kind: "command" as const, executable: goodBlender, args: [] } }],
      };
      assert.doesNotThrow(() => new BridgeRunner(authManifest, ws, { allowedExecutables: [goodBlender] }));

      // Symlink pointing to evil binary must NOT match goodBlender.
      const symLinkBin = path.join(ws, "symlink-blender.exe");
      try {
        fs.symlinkSync(evilBlender, symLinkBin, "file");
        assert.throws(() =>
          new BridgeRunner(
            {
              version: 1,
              name: "sym-spoof",
              description: "t",
              tools: [{ name: "b_sym", description: "b", params: {}, action: { kind: "command", executable: symLinkBin, args: [] } }],
            },
            ws,
            { allowedExecutables: [goodBlender] }
          )
        );
      } catch {
        // File symlinks on Windows may require Developer Mode/admin; dir junction already tested above.
      }

      // Bare executable dropped inside `cwd` must NOT be resolved by resolveBareExecutableFromPath().
      fs.writeFileSync(path.join(ws, fakeName), "cwd-hijack", "utf8");
      assert.equal(resolveBareExecutableFromPath(fakeName, ws), null);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("FA-H3: enforces provably bounded safe pattern grammar with fast validation and hard-timeout child-process benchmarks", async () => {
    const allowedPatterns = [
      "^[A-Za-z0-9 ._-]{1,64}$",
      "^[A-Za-z0-9_-]{6,80}$",
      "^v\\d+\\.\\d+\\.\\d+$",
      "^(foo|bar|baz)$",
      "^[a-z]+_?[0-9]+$",
      "^[^/]+/[^/]+$",
      "\\d{4}",
      "^prefix_[a-z0-9-]+$",
    ];
    for (const pat of allowedPatterns) {
      assert.equal(isSafeRegexPattern(pat), true, `Expected valid bounded pattern: ${pat}`);
    }

    const rejectedPatterns = [
      "(a+)+$",
      "(a?){25}a{25}",
      "(a|b?)+$",
      "((a)a+)+$",
      "[a-z]+[a-z]+[a-z]+[a-z]+$",
      "^[a-z]+[a-z]+$",
      "^[a-z]+a+[a-z]+$",
      "^[a-z]+b?c?$",
      "^.*x$",
      "^[\\s\\S]*a$",
      "[a-z]+",
      "^a\\1$",
      "^(?=a)a$",
      "^a{1,1000}$",
      "^a+?$",
      "^a*b*a+$",
      "^(" + Array.from({ length: 10 }, (_, i) => `b${i}`).join("|") + ")$",
      "^" + "a".repeat(140) + "$",
      "^" + "a".repeat(70) + "$",
    ];

    const valStart = performance.now();
    for (const pat of rejectedPatterns) {
      assert.equal(isSafeRegexPattern(pat), false, `Expected rejected pattern: ${pat}`);
    }
    const valMs = performance.now() - valStart;
    assert.ok(valMs < 100, `Pattern validation took too long: ${valMs.toFixed(1)}ms`);

    // Benchmark worst-case accepted patterns on 4,096-char near-matches in a child process with hard 2s timeout.
    const benchCode = `
      const cases = ${JSON.stringify(allowedPatterns)};
      const input = "a".repeat(4095) + "!";
      const t0 = performance.now();
      for (const p of cases) {
        new RegExp(p).test(input);
      }
      console.log((performance.now() - t0).toFixed(2));
    `;
    const bench = spawnSync(process.execPath, ["-e", benchCode], {
      encoding: "utf8",
      timeout: 2000,
    });
    assert.equal(bench.status, 0, `Pattern benchmark timed out or failed: ${bench.stderr || bench.signal}`);
    assert.ok(Number(bench.stdout.trim()) < 200, `Unexpectedly slow match: ${bench.stdout.trim()}ms`);

    // BridgeRunner must reject >4096-char input on pattern-validated parameters.
    const runner = new BridgeRunner({
      version: 1,
      name: "pat-cap",
      description: "t",
      tools: [
        {
          name: "p1",
          description: "p",
          params: { s: { type: "string", required: true, pattern: "^[a-z]+$" } },
          action: { kind: "command", executable: "blender", args: ["{{s}}"] },
        },
      ],
    });
    const home = makeTempDir("keyweir-fah3-");
    try {
      const vault = KeyweirVault.init({ home, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(home);
      const res = await runner.execute({ toolName: "p1", args: { s: "a".repeat(5000) }, vault, audit });
      assert.equal(res.ok, false);
      assert.match(res.error ?? "", /4096/);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  it("FA-M2: never reclaims live-PID locks by age, verifies (ino, token, pid), handles corrupt metadata safely, and guards Windows ACLs", async () => {
    const dir = makeTempDir("keyweir-fam2-");
    try {
      const lockPath = path.join(dir, "state.lock");
      const reclaimPath = `${lockPath}.reclaim`;

      // 1) Live PID lock older than staleMs MUST NOT be reclaimed.
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ pid: process.pid, at: Date.now() - 60_000, token: "live_owner_tok" }),
        "utf8"
      );
      const oldTime = new Date(Date.now() - 60_000);
      fs.utimesSync(lockPath, oldTime, oldTime);
      assert.throws(
        () => withFileLock(lockPath, () => "stolen", { staleMs: 50, timeoutMs: 250 }),
        /Timed out waiting for lock/
      );
      assert.equal(JSON.parse(fs.readFileSync(lockPath, "utf8")).token, "live_owner_tok");
      fs.unlinkSync(lockPath);

      // 2) Corrupt/partial metadata is NOT reclaimed before staleMs, IS reclaimed after staleMs.
      fs.writeFileSync(lockPath, '{"pid":', "utf8");
      assert.throws(
        () => withFileLock(lockPath, () => "early", { staleMs: 1000, timeoutMs: 150 }),
        /Timed out waiting for lock/
      );
      fs.utimesSync(lockPath, oldTime, oldTime);
      const recovered = withFileLock(lockPath, () => "recovered", { staleMs: 500, timeoutMs: 1000 });
      assert.equal(recovered, "recovered");

      // 3) Live-PID `.reclaim` guard MUST NOT be deleted by another contender.
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ pid: 99999999, at: Date.now(), token: "dead_tok" }),
        "utf8"
      );
      fs.writeFileSync(
        reclaimPath,
        JSON.stringify({ pid: process.pid, at: Date.now() - 60_000, token: "live_reclaim" }),
        "utf8"
      );
      fs.utimesSync(reclaimPath, oldTime, oldTime);
      assert.throws(
        () => withFileLock(lockPath, () => "should-not-run", { staleMs: 50, timeoutMs: 250 }),
        /Timed out waiting for lock/
      );
      assert.equal(fs.existsSync(reclaimPath), true, "Live .reclaim guard must not be removed");
      assert.equal(JSON.parse(fs.readFileSync(reclaimPath, "utf8")).token, "live_reclaim");
      fs.unlinkSync(reclaimPath);
      fs.unlinkSync(lockPath);

      // 4) Concurrent slow live holder across 2 processes: second process MUST wait until first finishes (zero overlap).
      const lockUrl = pathToFileURL(path.resolve("dist/vault/lock.js")).href;
      const tracePath = path.join(dir, "trace.log");
      const worker = `
        import fs from "node:fs";
        import { withFileLock } from ${JSON.stringify(lockUrl)};
        const id = process.argv[1];
        const holdMs = Number(process.argv[2]);
        const sleeper = new Int32Array(new SharedArrayBuffer(4));
        withFileLock(${JSON.stringify(lockPath)}, () => {
          fs.appendFileSync(${JSON.stringify(tracePath)}, "ENTER:" + id + "\\n");
          Atomics.wait(sleeper, 0, 0, holdMs);
          fs.appendFileSync(${JSON.stringify(tracePath)}, "EXIT:" + id + "\\n");
        }, { staleMs: 100, timeoutMs: 5000 });
      `;
      const p1 = new Promise<number>((res) => {
        const c = spawn(process.execPath, ["--input-type=module", "-e", worker, "A", "450"], { stdio: "ignore" });
        c.on("close", (code) => res(code ?? 1));
      });
      await new Promise((r) => setTimeout(r, 80));
      const p2 = new Promise<number>((res) => {
        const c = spawn(process.execPath, ["--input-type=module", "-e", worker, "B", "50"], { stdio: "ignore" });
        c.on("close", (code) => res(code ?? 1));
      });
      assert.deepEqual(await Promise.all([p1, p2]), [0, 0]);
      const lines = fs.readFileSync(tracePath, "utf8").trim().split(/\r?\n/);
      assert.equal(lines.length, 4);
      const firstId = lines[0]!.split(":")[1];
      const secondId = lines[2]!.split(":")[1];
      assert.equal(lines[1], `EXIT:${firstId}`, `Lock overlap detected: ${JSON.stringify(lines)}`);
      assert.equal(lines[3], `EXIT:${secondId}`, `Lock overlap detected: ${JSON.stringify(lines)}`);

      // 5) Windows ACL check inside critical section when running on win32.
      if (process.platform === "win32") {
        const icacls = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "icacls.exe");
        withFileLock(
          lockPath,
          () => {
            const out = spawnSync(icacls, [lockPath], { encoding: "utf8" });
            assert.equal(out.status, 0);
            assert.equal(/Everyone:|Users:/i.test(out.stdout), false, out.stdout);
          },
          { strictPermissions: true }
        );
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("FA-M9: rejects empty allowedMethods in createGrant/validateGrantRecord/open() and denies all in evaluateGrantPolicy", () => {
    const home = makeTempDir("keyweir-fam9-");
    try {
      const vault = KeyweirVault.init({ home, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      vault.setSecret({ name: "openai", value: syntheticKey("Meth"), provider: "openai", allowedHosts: ["api.openai.com"] }, TEST_PASS);

      assert.throws(
        () => vault.createGrant({ name: "empty", allowedSecrets: ["openai"], allowedMethods: [] }, TEST_PASS),
        /non-empty/i
      );
      assert.throws(
        () => vault.createGrant({ name: "blank", allowedSecrets: ["openai"], allowedMethods: ["  "] }, TEST_PASS),
        /valid HTTP method/i
      );

      const { grant } = vault.createGrant({ name: "ok", allowedSecrets: ["openai"] }, TEST_PASS);
      assert.deepEqual(grant.allowedMethods, ["GET", "POST", "PUT", "PATCH", "DELETE"]);

      const emptyGrant = { ...grant, allowedMethods: [] };
      assert.throws(() => validateGrantRecord(emptyGrant), /allowedMethods/i);

      const dec = evaluateGrantPolicy({
        settings: vault.getSettings(),
        grant: emptyGrant,
        secret: vault.getSecret("openai"),
        secretName: "openai",
        targetHost: "api.openai.com",
        method: "GET",
        rateLimiter: new RateLimiter(),
      });
      assert.equal(dec.allowed, false);
      if (!dec.allowed) {
        assert.equal(dec.status, 403);
      }

      // Persisted corrupted vault with allowedMethods: [] must fail closed on open().
      const poisonedVault = {
        vaultId: vault.getVaultId(),
        secrets: {},
        grants: { [grant.id]: emptyGrant },
        settings: { killSwitch: false, defaultProxyPort: 4747, defaultUiPort: 4748 },
      };
      fs.writeFileSync(
        getVaultPath(home),
        JSON.stringify(encryptVault(poisonedVault, TEST_PASS, FAST_SCRYPT)),
        "utf8"
      );
      assert.throws(() => KeyweirVault.open({ home, passphrase: TEST_PASS }), /allowedMethods/i);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});
