import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { KeyweirVault } from "./vault/store.js";
import { findLegacyKeyweirRunEntries, syncClientConfig } from "./sync/clients.js";
import { runDoctor } from "./cli/doctor.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "sync-e2e-passphrase-12345";
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_JS = path.join(THIS_DIR, "cli.js");

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function synthOpenAi(tag: string): string {
  return ["sk", "proj", `${tag}8K2mP7xQ4vL9wR3zT1nB6cF5`].join("-");
}

function synthGh(tag: string): string {
  return ["ghp", `${tag}4kL9mN2pQ5rS8tU1vW4xY7zA0bC3dE`].join("_");
}

type ServerConfigEntry = {
  command: string;
  args: string[];
  env?: Record<string, string>;
};

function writeProbeScript(dir: string): string {
  const scriptPath = path.join(dir, "probe-mcp.mjs");
  fs.writeFileSync(
    scriptPath,
    [
      'import fs from "node:fs";',
      'const outFile = process.argv[2];',
      'const envKey = process.argv[3];',
      'const val = process.env[envKey] ?? null;',
      'const baseUrl = process.env.OPENAI_BASE_URL ?? null;',
      'const extra = process.env.EXTRA_PIGGYBACK ?? null;',
      'fs.writeFileSync(outFile, JSON.stringify({ envKey, hasVal: val !== null, val, baseUrl, extra }), "utf8");',
      'console.log("probe-done");',
    ].join("\n"),
    "utf8"
  );
  return scriptPath;
}

function writeStdioEchoScript(dir: string): string {
  const scriptPath = path.join(dir, "stdio-mcp.mjs");
  fs.writeFileSync(
    scriptPath,
    [
      'let buf = "";',
      'process.stdin.setEncoding("utf8");',
      'process.stdin.on("data", (c) => {',
      '  buf += c;',
      '  const nl = buf.indexOf("\\n");',
      '  if (nl !== -1) {',
      '    const msg = JSON.parse(buf.slice(0, nl));',
      '    process.stdout.write(JSON.stringify({ id: msg.id, hasProxy: Boolean(process.env.KEYWEIR_PROXY_URL), keyPrefix: (process.env.OPENAI_API_KEY || "").slice(0, 6) }) + "\\n");',
      '    process.exit(0);',
      '  }',
      '});',
    ].join("\n"),
    "utf8"
  );
  return scriptPath;
}

function launchEntryNoTty(
  entry: ServerConfigEntry,
  parentEnv: NodeJS.ProcessEnv,
  stdinPayload?: string
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(entry.command, entry.args, {
      env: { ...parentEnv, ...(entry.env ?? {}) },
      stdio: [stdinPayload !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    let stdout = "";
    let stderr = "";
    child.stdout?.setEncoding("utf8");
    child.stderr?.setEncoding("utf8");
    child.stdout?.on("data", (c: string) => { stdout += c; });
    child.stderr?.on("data", (c: string) => { stderr += c; });
    if (stdinPayload !== undefined && child.stdin) {
      child.stdin.write(stdinPayload);
      child.stdin.end();
    }
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch { /* ignore */ }
    }, 10_000);
    child.once("close", (code) => {
      clearTimeout(timer);
      resolve({ status: code, stdout, stderr });
    });
  });
}

describe("sync --migrate end-to-end launch (no TTY)", () => {
  it("migrated entries start cleanly with no TTY: redirectable provider uses proxy mode, non-redirectable is left unchanged unless approved", async () => {
    const dir = makeTempDir("kw-sync-e2e-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const oaKey = synthOpenAi("E2Eoa");
      const oaKey2 = synthOpenAi("E2Eo2");
      const ghKey = synthGh("E2Egh");
      const probe = writeProbeScript(dir);
      const stdioProbe = writeStdioEchoScript(dir);
      const oaOut = path.join(dir, "oa-out.json");
      const ghOut = path.join(dir, "gh-out.json");
      const launchEnv = { ...process.env, KEYWEIR_HOME: dir, KEYWEIR_MASTER_KEY: TEST_PASS };

      // Case 1: Migrate WITHOUT --grant -> nothing is rewritten, both launch cleanly with their real keys.
      const noGrantCfg = path.join(dir, "no-grant-mcp.json");
      fs.writeFileSync(
        noGrantCfg,
        JSON.stringify({
          mcpServers: {
            oa: { command: process.execPath, args: [probe, oaOut, "OPENAI_API_KEY"], env: { OPENAI_API_KEY: oaKey } },
            gh: { command: process.execPath, args: [probe, ghOut, "GITHUB_TOKEN"], env: { GITHUB_TOKEN: ghKey } },
          },
        }, null, 2),
        "utf8"
      );
      const ngRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: noGrantCfg,
        serverKey: "mcpServers",
        vault,
        adminPassphrase: TEST_PASS,
        migratePlaintext: true,
        keyweirHome: dir,
      });
      assert.equal(ngRes.migratedSecrets.length, 0);
      assert.equal(ngRes.skippedServers.length, 2);
      assert.match(ngRes.skippedServers[0]!.reason, /--grant/i);
      const noGrantParsed = JSON.parse(fs.readFileSync(noGrantCfg, "utf8")) as { mcpServers: Record<string, ServerConfigEntry> };
      assert.equal((await launchEntryNoTty(noGrantParsed.mcpServers.oa!, launchEnv)).status, 0);
      assert.equal(JSON.parse(fs.readFileSync(oaOut, "utf8")).val, oaKey);
      assert.equal((await launchEntryNoTty(noGrantParsed.mcpServers.gh!, launchEnv)).status, 0);
      assert.equal(JSON.parse(fs.readFileSync(ghOut, "utf8")).val, ghKey);

      // Case 2: Grant that does NOT cover the migrated handles -> neither server is rewritten.
      vault.setSecret({ name: "unrelated", value: synthOpenAi("Unrel") }, TEST_PASS);
      vault.createGrant({ name: "empty-scope", allowedSecrets: ["unrelated"] }, TEST_PASS);
      const badGrantCfg = path.join(dir, "bad-grant-mcp.json");
      fs.writeFileSync(
        badGrantCfg,
        JSON.stringify({
          mcpServers: {
            oa: { command: process.execPath, args: [probe, oaOut, "OPENAI_API_KEY"], env: { OPENAI_API_KEY: oaKey } },
            gh: { command: process.execPath, args: [probe, ghOut, "GITHUB_TOKEN"], env: { GITHUB_TOKEN: ghKey } },
          },
        }, null, 2),
        "utf8"
      );
      const bgRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: badGrantCfg,
        serverKey: "mcpServers",
        vault,
        adminPassphrase: TEST_PASS,
        migratePlaintext: true,
        grantName: "empty-scope",
        keyweirHome: dir,
      });
      assert.equal(bgRes.migratedSecrets.length, 0);
      assert.equal(bgRes.skippedServers.length, 2);
      assert.match(bgRes.skippedServers[0]!.reason, /does not cover handle/i);
      const badGrantParsed = JSON.parse(fs.readFileSync(badGrantCfg, "utf8")) as { mcpServers: Record<string, ServerConfigEntry> };
      assert.equal((await launchEntryNoTty(badGrantParsed.mcpServers.oa!, launchEnv)).status, 0);
      assert.equal(JSON.parse(fs.readFileSync(oaOut, "utf8")).val, oaKey);

      // Case 3: Real workflow (keys imported into vault first, covering grant created) ->
      // redirectable openai reuses existing handle in proxy mode (and forwards MCP stdio!),
      // custom OPENAI_BASE_URL and dual-handle openai stay unchanged, and unapproved github stays unchanged.
      vault.setSecret({ name: "oa_openai", value: oaKey, provider: "openai" }, TEST_PASS);
      vault.setSecret({ name: "oa_openai_alt", value: oaKey2, provider: "openai" }, TEST_PASS);
      vault.setSecret({ name: "gh_github", value: ghKey, provider: "github" }, TEST_PASS);
      vault.setSecret({ name: "extra_secret", value: synthOpenAi("Extra") }, TEST_PASS);
      vault.createGrant({
        name: "mcp-scope",
        allowedSecrets: ["oa_openai", "oa_openai_alt", "gh_github", "extra_secret"],
      }, TEST_PASS);

      const goodCfg = path.join(dir, "good-mcp.json");
      fs.writeFileSync(
        goodCfg,
        JSON.stringify({
          mcpServers: {
            oa: { command: process.execPath, args: [probe, oaOut, "OPENAI_API_KEY"], env: { OPENAI_API_KEY: oaKey } },
            stdiosrv: { command: process.execPath, args: [stdioProbe], env: { OPENAI_API_KEY: oaKey } },
            oacustom: {
              command: process.execPath,
              args: [probe, oaOut, "OPENAI_API_KEY"],
              env: { OPENAI_API_KEY: oaKey, OPENAI_BASE_URL: "https://custom-gateway.example.com/v1" },
            },
            oadual: {
              command: process.execPath,
              args: [probe, oaOut, "OPENAI_API_KEY"],
              env: { OPENAI_API_KEY: oaKey, OPENAI_ALT_KEY: oaKey2 },
            },
            gh: { command: process.execPath, args: [probe, ghOut, "GITHUB_TOKEN"], env: { GITHUB_TOKEN: ghKey } },
          },
        }, null, 2),
        "utf8"
      );

      const goodRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: goodCfg,
        serverKey: "mcpServers",
        vault,
        adminPassphrase: TEST_PASS,
        migratePlaintext: true,
        grantName: "mcp-scope",
        keyweirHome: dir,
      });
      assert.equal(goodRes.skippedServers.length, 3);
      assert.match(goodRes.skippedServers.find((s) => s.serverName === "oacustom")!.reason, /already sets a custom OPENAI_BASE_URL/i);
      assert.match(goodRes.skippedServers.find((s) => s.serverName === "oadual")!.reason, /multiple handles/i);
      assert.match(goodRes.skippedServers.find((s) => s.serverName === "gh")!.reason, /base-URL redirection/i);

      const goodParsed = JSON.parse(fs.readFileSync(goodCfg, "utf8")) as { mcpServers: Record<string, ServerConfigEntry> };
      assert.equal(JSON.stringify(goodParsed.mcpServers.oa).includes(oaKey), false);
      const gOa = await launchEntryNoTty(goodParsed.mcpServers.oa!, launchEnv);
      assert.equal(gOa.status, 0, gOa.stderr);
      const gOaSeen = JSON.parse(fs.readFileSync(oaOut, "utf8")) as { val: string | null; baseUrl: string | null };
      assert.match(gOaSeen.val ?? "", /^kw_ag_/);
      assert.match(gOaSeen.baseUrl ?? "", /^http:\/\/127\.0\.0\.1:\d+\/v1\/proxy\/oa_openai\/v1$/);

      // Verify wrapped MCP stdio server receives JSON-RPC stdin and replies over stdout.
      const stdioRes = await launchEntryNoTty(
        goodParsed.mcpServers.stdiosrv!,
        launchEnv,
        JSON.stringify({ id: 7, method: "initialize" }) + "\n"
      );
      assert.equal(stdioRes.status, 0, stdioRes.stderr);
      const stdioReply = JSON.parse(stdioRes.stdout.trim()) as { id: number; hasProxy: boolean; keyPrefix: string };
      assert.equal(stdioReply.id, 7);
      assert.equal(stdioReply.hasProxy, true);
      assert.equal(stdioReply.keyPrefix, "kw_ag_");

      // Unapproved github server stays intact with its real key.
      const gGh = await launchEntryNoTty(goodParsed.mcpServers.gh!, launchEnv);
      assert.equal(gGh.status, 0, gGh.stderr);
      assert.equal(JSON.parse(fs.readFileSync(ghOut, "utf8")).val, ghKey);

      // Case 4: Explicit pinned raw-run approval lets github launch with no TTY and real key,
      // strips unpinned inherited kwref:// env vars, and rejects ANY change to command/args/handles!
      assert.throws(
        () => vault.approveRawRun({ command: process.execPath, args: [probe, ghOut, "GITHUB_TOKEN"], envBindings: { GITHUB_TOKEN: "gh_github" } }, "wrong-passphrase-12345"),
        /passphrase/i
      );
      const rawCfg = path.join(dir, "raw-mcp.json");
      fs.writeFileSync(
        rawCfg,
        JSON.stringify({
          mcpServers: {
            gh: { command: process.execPath, args: [probe, ghOut, "GITHUB_TOKEN"], env: { GITHUB_TOKEN: ghKey } },
          },
        }, null, 2),
        "utf8"
      );
      const rawRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: rawCfg,
        serverKey: "mcpServers",
        vault,
        adminPassphrase: TEST_PASS,
        migratePlaintext: true,
        approveRaw: true,
        grantName: "mcp-scope",
        keyweirHome: dir,
      });
      assert.equal(rawRes.rawApprovedServers.length, 1);
      assert.equal(rawRes.rawApprovedServers[0]!.newlyApproved, true);
      assert.ok(rawRes.rawApprovedServers[0]!.approvalId?.startsWith("raw_"));
      const approvalId = rawRes.rawApprovedServers[0]!.approvalId!;

      const rawParsed = JSON.parse(fs.readFileSync(rawCfg, "utf8")) as { mcpServers: Record<string, ServerConfigEntry> };
      assert.equal(JSON.stringify(rawParsed.mcpServers.gh).includes(ghKey), false);
      assert.ok(rawParsed.mcpServers.gh!.args.includes("--inject-raw"));

      // Exact match launches with no TTY, gets real key, and refuses piggybacked inherited kwref:// var.
      const rawOk = await launchEntryNoTty(rawParsed.mcpServers.gh!, {
        ...launchEnv,
        EXTRA_PIGGYBACK: "kwref://extra_secret",
      });
      assert.equal(rawOk.status, 0, rawOk.stderr);
      assert.match(rawOk.stderr, /REAL plaintext API key/i);
      const rawSeen = JSON.parse(fs.readFileSync(ghOut, "utf8")) as { val: string | null; extra: string | null };
      assert.equal(rawSeen.val, ghKey);
      assert.equal(rawSeen.extra, null, "Approved raw-run must not resolve unpinned inherited kwref:// vars");

      // Changing one argument MUST fail closed with no TTY.
      const mutatedArg: ServerConfigEntry = {
        ...rawParsed.mcpServers.gh!,
        args: [...rawParsed.mcpServers.gh!.args, "--extra"],
      };
      const argFail = await launchEntryNoTty(mutatedArg, launchEnv);
      assert.notEqual(argFail.status, 0);
      assert.match(argFail.stderr, /interactive|tty|passphrase/i);

      // Changing handle MUST fail closed with no TTY.
      const mutatedHandle: ServerConfigEntry = {
        ...rawParsed.mcpServers.gh!,
        args: rawParsed.mcpServers.gh!.args.map((a) =>
          a === "GITHUB_TOKEN=gh_github" ? "GITHUB_TOKEN=extra_secret" : a
        ),
      };
      const handleFail = await launchEntryNoTty(mutatedHandle, launchEnv);
      assert.notEqual(handleFail.status, 0);
      assert.match(handleFail.stderr, /interactive|tty|passphrase/i);

      // Changing command MUST fail closed with no TTY.
      const mutatedCmd: ServerConfigEntry = {
        ...rawParsed.mcpServers.gh!,
        args: rawParsed.mcpServers.gh!.args.map((a) =>
          a === probe ? stdioProbe : a
        ),
      };
      const cmdFail = await launchEntryNoTty(mutatedCmd, launchEnv);
      assert.notEqual(cmdFail.status, 0);
      assert.match(cmdFail.stderr, /interactive|tty|passphrase/i);

      // CLI `run approve` fails closed without interactive TTY even when KEYWEIR_MASTER_KEY is set.
      const cliApproveFail = spawnSync(
        process.execPath,
        [CLI_JS, "run", "approve", "--env", "GITHUB_TOKEN=gh_github", "--", process.execPath, probe],
        { env: launchEnv, encoding: "utf8", windowsHide: true }
      );
      assert.notEqual(cliApproveFail.status, 0);
      assert.match(cliApproveFail.stderr, /interactive|tty|passphrase/i);

      // CLI `run approvals --json` lists approval without exposing secrets; `run revoke-approval` removes it.
      const listRes = spawnSync(process.execPath, [CLI_JS, "run", "approvals", "--json"], {
        env: launchEnv,
        encoding: "utf8",
        windowsHide: true,
      });
      assert.equal(listRes.status, 0, listRes.stderr);
      assert.equal(listRes.stdout.includes(ghKey), false);
      const listJson = JSON.parse(listRes.stdout) as Array<{ id: string }>;
      assert.ok(listJson.some((a) => a.id === approvalId));

      const revRes = spawnSync(process.execPath, [CLI_JS, "run", "revoke-approval", approvalId], {
        env: launchEnv,
        encoding: "utf8",
        windowsHide: true,
      });
      assert.equal(revRes.status, 0, revRes.stderr);

      // After revoking approval, launching MUST fail closed with no TTY.
      const afterRev = await launchEntryNoTty(rawParsed.mcpServers.gh!, launchEnv);
      assert.notEqual(afterRev.status, 0);
      assert.match(afterRev.stderr, /interactive|tty|passphrase/i);

      // Re-approve, then verify revoking the grant also blocks launch.
      vault.approveRawRun(
        { command: process.execPath, args: [probe, ghOut, "GITHUB_TOKEN"], envBindings: { GITHUB_TOKEN: "gh_github" } },
        TEST_PASS
      );
      vault.revokeGrant("mcp-scope");
      const grantRevFail = await launchEntryNoTty(rawParsed.mcpServers.gh!, launchEnv);
      assert.notEqual(grantRevFail.status, 0);
      assert.match(grantRevFail.stderr, /revoked/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("detects legacy keyweir run entries without --grant (including --grant after --) in sync and doctor", () => {
    const dir = makeTempDir("kw-legacy-run-");
    try {
      const legacyServers = {
        old1: { command: "keyweir", args: ["run", "--", "node", "s1.js"] },
        old2: { command: process.execPath, args: [CLI_JS, "run", "--", "node", "s2.js", "--grant", "after-sep"] },
        old3: { command: "npx", args: ["-y", "keyweir@0.1.1", "run", "--", "node", "s3.js"] },
        good: { command: process.execPath, args: [CLI_JS, "run", "--grant", "g1", "--env", "OPENAI_API_KEY=oa", "--", "node", "ok.js"] },
        keyweir: { command: process.execPath, args: [CLI_JS, "mcp", "--grant", "g1"] },
      };
      const found = findLegacyKeyweirRunEntries(legacyServers);
      assert.deepEqual(
        found.map((f) => f.serverName).sort(),
        ["old1", "old2", "old3"]
      );
      for (const f of found) {
        assert.match(f.message, /--grant/);
        assert.match(f.message, /keyweir run approve/);
      }

      // syncClientConfig reports legacy entries without mutating them.
      const cfgPath = path.join(dir, "cursor-mcp.json");
      fs.writeFileSync(cfgPath, JSON.stringify({ mcpServers: legacyServers }, null, 2), "utf8");
      const syncRes = syncClientConfig({
        clientLabel: "Cursor",
        configPath: cfgPath,
        serverKey: "mcpServers",
        dryRun: true,
        keyweirHome: dir,
      });
      assert.equal(syncRes.legacyRunEntries.length, 3);

      // doctor flags legacy entries in an isolated HOME.
      const fakeHome = path.join(dir, "fakehome");
      const cursorDir = path.join(fakeHome, ".cursor");
      fs.mkdirSync(cursorDir, { recursive: true });
      fs.writeFileSync(path.join(cursorDir, "mcp.json"), JSON.stringify({ mcpServers: legacyServers }, null, 2), "utf8");
      const docProbe = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `import { runDoctor } from ${JSON.stringify(new URL("./cli/doctor.js", import.meta.url).href)};
           console.log(JSON.stringify(runDoctor(${JSON.stringify(dir)}, { allowedClientRoots: [${JSON.stringify(fakeHome)}] })));`,
        ],
        {
          env: { ...process.env, HOME: fakeHome, USERPROFILE: fakeHome },
          encoding: "utf8",
          windowsHide: true,
        }
      );
      assert.equal(docProbe.status, 0, docProbe.stderr);
      const report = JSON.parse(docProbe.stdout.trim()) as { checks: Array<{ id: string; status: string; message: string; remediation?: string }> };
      const legCheck = report.checks.find((c) => c.id === "legacy-run-entries");
      assert.equal(legCheck?.status, "warn");
      assert.match(legCheck?.message ?? "", /Cursor \(1\)|Cursor \(3\)/);
      assert.match(legCheck?.remediation ?? "", /keyweir run approve/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
