import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { KeyweirVault } from "./vault/store.js";
import { AuditLogger } from "./vault/audit.js";
import { getBridgeTemplate } from "./bridge/manifest.js";
import { BridgeRunner, loadBridgeManifest } from "./bridge/runner.js";

const FAST_SCRYPT = { N: 16384, r: 8, p: 1, keyLen: 32 } as const;
const TEST_PASS = "task4-bridge-passphrase-12345";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Task 4: Bridge manifest & Blender script SHA-256 approvals and safe flags", () => {
  it("puts --factory-startup and --disable-autoexec before .blend and describes Blender/Godot as trusted code (not sandboxed)", () => {
    const blender = getBridgeTemplate("blender-headless");
    const runScript = blender.tools.find((t) => t.name === "blender_run_script")!;
    assert.equal(runScript.action.kind, "command");
    if (runScript.action.kind === "command") {
      const iFactory = runScript.action.args.indexOf("--factory-startup");
      const iDisable = runScript.action.args.indexOf("--disable-autoexec");
      const iBlend = runScript.action.args.indexOf("{{blendFile}}");
      assert.ok(iFactory >= 0 && iFactory < iBlend, "Expected --factory-startup before {{blendFile}}");
      assert.ok(iDisable >= 0 && iDisable < iBlend, "Expected --disable-autoexec before {{blendFile}}");
    }
    assert.match(blender.description, /trusted code/i);
    assert.match(blender.description, /not sandboxed/i);

    const godot = getBridgeTemplate("godot-cli");
    assert.match(godot.description, /trusted code/i);
    assert.match(godot.description, /not sandboxed/i);

    const examplePath = path.resolve("examples/blender.bridge.json");
    const example = JSON.parse(fs.readFileSync(examplePath, "utf8")) as {
      description: string;
      tools: Array<{ name: string; action: { args: string[] } }>;
    };
    const exRun = example.tools.find((t) => t.name === "blender_run_script")!;
    assert.ok(exRun.action.args.indexOf("--factory-startup") >= 0);
    assert.ok(exRun.action.args.indexOf("--factory-startup") < exRun.action.args.indexOf("{{blendFile}}"));
    assert.ok(exRun.action.args.indexOf("--disable-autoexec") >= 0);
    assert.ok(exRun.action.args.indexOf("--disable-autoexec") < exRun.action.args.indexOf("{{blendFile}}"));
    assert.match(example.description, /not sandboxed/i);
  });

  it("refuses unapproved or modified bridge manifests by default", async () => {
    const dir = makeTempDir("kw-t4-man-");
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const mPath = path.join(dir, "agent.bridge.json");
      const manifestObj = {
        version: 1,
        name: "test-bridge",
        description: "Test manifest",
        tools: [
          {
            name: "b_ver",
            description: "version",
            params: {},
            action: { kind: "command", executable: "blender", args: ["--version"] },
          },
        ],
      };
      fs.writeFileSync(mPath, JSON.stringify(manifestObj, null, 2), "utf8");

      // Unapproved manifest MUST be rejected by loadBridgeManifest().
      assert.throws(() => loadBridgeManifest(mPath, { home: dir }), /approved|approval/i);

      // Approving requires valid admin passphrase.
      const { approveBridgeFile, revokeBridgeApproval } = await import("./bridge/approvals.js");
      assert.throws(
        () => approveBridgeFile({ filePath: mPath, kind: "manifest", vault, adminPassphrase: "wrong-passphrase-value", home: dir }),
        /passphrase/i
      );

      approveBridgeFile({ filePath: mPath, kind: "manifest", vault, adminPassphrase: TEST_PASS, home: dir });
      const loaded = loadBridgeManifest(mPath, { home: dir });
      assert.equal(loaded.manifest.name, "test-bridge");

      // Modifying even 1 byte invalidates the approval!
      fs.writeFileSync(mPath, JSON.stringify(manifestObj, null, 2) + "\n", "utf8");
      assert.throws(() => loadBridgeManifest(mPath, { home: dir }), /hash|modified|re-approv|approval/i);

      // Re-approving works, and revoking blocks again.
      approveBridgeFile({ filePath: mPath, kind: "manifest", vault, adminPassphrase: TEST_PASS, home: dir });
      assert.equal(loadBridgeManifest(mPath, { home: dir }).manifest.name, "test-bridge");
      assert.equal(revokeBridgeApproval(mPath, dir), true);
      assert.throws(() => loadBridgeManifest(mPath, { home: dir }), /approved|approval/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses unapproved or modified Blender Python scripts and invocations missing --factory-startup/--disable-autoexec", async () => {
    const dir = makeTempDir("kw-t4-bpy-");
    const ws = path.join(dir, "ws");
    const binDir = path.join(dir, "bin");
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });
    try {
      const vault = KeyweirVault.init({ home: dir, passphrase: TEST_PASS, scryptParams: FAST_SCRYPT });
      const audit = new AuditLogger(dir);

      // Harmless fake blender binary (prints args and exits 0).
      let fakeBlender: string;
      if (process.platform === "win32") {
        const sysRoot = process.env.SystemRoot || process.env.WINDIR || "C:\\Windows";
        fakeBlender = path.join(binDir, "blender.exe");
        fs.copyFileSync(path.join(sysRoot, "System32", "whoami.exe"), fakeBlender);
      } else {
        fakeBlender = path.join(binDir, "blender");
        fs.writeFileSync(fakeBlender, "#!/bin/sh\necho ok\n", { mode: 0o755 });
      }

      const blendPath = path.join(ws, "scene.blend");
      const scriptPath = path.join(ws, "export.py");
      fs.writeFileSync(blendPath, "BLENDER-MOCK", "utf8");
      fs.writeFileSync(scriptPath, "print('hello')\n", "utf8");

      // Missing --factory-startup / --disable-autoexec before .blend must be rejected.
      const unsafeRunner = new BridgeRunner(
        {
          version: 1,
          name: "unsafe-blender",
          description: "Runs trusted code (not sandboxed).",
          workspaceRoot: ws,
          tools: [
            {
              name: "blender_unsafe",
              description: "unsafe",
              params: {
                blendFile: { type: "path", required: true, mustStayInside: true },
                scriptFile: { type: "path", required: true, mustStayInside: true },
              },
              action: { kind: "command", executable: fakeBlender, args: ["--background", "{{blendFile}}", "--python", "{{scriptFile}}"] },
            },
          ],
        },
        ws,
        { allowedExecutables: [fakeBlender] }
      );
      const unsafeRes = await unsafeRunner.execute({
        toolName: "blender_unsafe",
        args: { blendFile: "scene.blend", scriptFile: "export.py" },
        vault,
        audit,
      });
      assert.equal(unsafeRes.ok, false);
      assert.match(unsafeRes.error ?? "", /factory-startup|disable-autoexec/i);

      // Safe flags present, but script not yet approved -> rejected!
      const safeRunner = new BridgeRunner(
        {
          version: 1,
          name: "safe-blender",
          description: "Runs trusted code (not sandboxed).",
          workspaceRoot: ws,
          tools: [
            {
              name: "blender_run",
              description: "Runs trusted code (not sandboxed).",
              params: {
                blendFile: { type: "path", required: true, mustStayInside: true },
                scriptFile: { type: "path", required: true, mustStayInside: true },
              },
              action: {
                kind: "command",
                executable: fakeBlender,
                args: ["--background", "--factory-startup", "--disable-autoexec", "{{blendFile}}", "--python", "{{scriptFile}}"],
              },
            },
          ],
        },
        ws,
        { allowedExecutables: [fakeBlender] }
      );
      const unapproved = await safeRunner.execute({
        toolName: "blender_run",
        args: { blendFile: "scene.blend", scriptFile: "export.py" },
        vault,
        audit,
      });
      assert.equal(unapproved.ok, false);
      assert.match(unapproved.error ?? "", /approved|approval/i);

      // Approve script by SHA-256 -> passes approval & flag guards and executes fakeBlender!
      // (Note: on Windows fakeBlender is whoami.exe, which returns exitCode 1 for unknown args,
      //  so verify `output` is populated and no guard error occurred.)
      const { approveBridgeFile } = await import("./bridge/approvals.js");
      approveBridgeFile({ filePath: scriptPath, kind: "script", vault, adminPassphrase: TEST_PASS, home: dir });
      const approved = await safeRunner.execute({
        toolName: "blender_run",
        args: { blendFile: "scene.blend", scriptFile: "export.py" },
        vault,
        audit,
      });
      assert.equal(approved.error, undefined, approved.error);
      assert.ok(approved.output, "Expected approved Blender command to execute past approval guards");

      // Modify script -> rejected until re-approved!
      fs.writeFileSync(scriptPath, "print('modified')\n", "utf8");
      const modified = await safeRunner.execute({
        toolName: "blender_run",
        args: { blendFile: "scene.blend", scriptFile: "export.py" },
        vault,
        audit,
      });
      assert.equal(modified.ok, false);
      assert.match(modified.error ?? "", /hash|modified|re-approv|approval/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
