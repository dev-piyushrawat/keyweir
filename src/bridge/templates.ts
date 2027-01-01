import type { BridgeManifest } from "./manifest.js";

export type BridgeTemplateName =
  | "blender-headless"
  | "godot-cli"
  | "rest-api"
  | "script-runner";

export function getBridgeTemplate(name: BridgeTemplateName): BridgeManifest {
  switch (name) {
    case "blender-headless":
      return {
        version: 1,
        name: "blender-studio-bridge",
        description:
          "Headless Blender CLI bridge for inspecting and converting 3D assets. Runs trusted code with the current OS user's permissions (not sandboxed); scripts and manifests require SHA-256 approval via `keyweir bridge approve`.",
        category: "3d",
        workspaceRoot: ".",
        tools: [
          {
            name: "blender_run_script",
            description:
              "Runs an approved Python script (pinned by SHA-256) inside Blender in background mode with --factory-startup and --disable-autoexec. Executes trusted code as the current OS user (not sandboxed).",
            requireConfirm: true,
            params: {
              blendFile: {
                type: "path",
                description: "Relative path to the .blend file inside the workspace.",
                required: true,
                mustStayInside: true,
              },
              scriptFile: {
                type: "path",
                description: "Relative path to the approved bpy Python script inside the workspace.",
                required: true,
                mustStayInside: true,
              },
            },
            action: {
              kind: "command",
              executable: "blender",
              args: [
                "--background",
                "--factory-startup",
                "--disable-autoexec",
                "{{blendFile}}",
                "--python",
                "{{scriptFile}}",
              ],
              timeoutMs: 120_000,
            },
            maxPerMinute: 12,
          },
          {
            name: "blender_version",
            description: "Checks the installed Blender version available on PATH.",
            params: {},
            action: {
              kind: "command",
              executable: "blender",
              args: ["--version"],
              timeoutMs: 10_000,
            },
          },
        ],
      };

    case "godot-cli":
      return {
        version: 1,
        name: "godot-gamedev-bridge",
        description:
          "Godot headless CLI bridge for validating scenes and exporting builds. Runs trusted code with the current OS user's permissions (not sandboxed).",
        category: "gamedev",
        workspaceRoot: ".",
        tools: [
          {
            name: "godot_check_project",
            description: "Runs Godot headless editor import/check on the workspace project (trusted code, not sandboxed; confirmation required).",
            requireConfirm: true,
            params: {
              projectDir: {
                type: "path",
                description: "Relative path to the Godot project directory.",
                required: true,
                mustStayInside: true,
                default: ".",
              },
            },
            action: {
              kind: "command",
              executable: "godot",
              args: ["--headless", "--path", "{{projectDir}}", "--quit"],
              timeoutMs: 60_000,
            },
          },
          {
            name: "godot_export_release",
            description: "Exports a Godot preset build (confirmation required).",
            requireConfirm: true,
            params: {
              projectDir: {
                type: "path",
                required: true,
                mustStayInside: true,
                description: "Godot project directory.",
              },
              preset: {
                type: "string",
                required: true,
                pattern: "^[A-Za-z0-9 ._-]{1,64}$",
                description: "Export preset name defined in export_presets.cfg.",
              },
              outputPath: {
                type: "path",
                required: true,
                mustStayInside: true,
                description: "Output binary/pack path inside workspace.",
              },
            },
            action: {
              kind: "command",
              executable: "godot",
              args: [
                "--headless",
                "--path",
                "{{projectDir}}",
                "--export-release",
                "{{preset}}",
                "{{outputPath}}",
              ],
              timeoutMs: 300_000,
            },
          },
        ],
      };

    case "rest-api":
      return {
        version: 1,
        name: "meshy-3d-api-bridge",
        description:
          "Scoped REST automation bridge injecting a Keyweir vault handle (`meshy`) on the proxy side with response scrubbing for accidental leaks.",
        category: "api",
        tools: [
          {
            name: "meshy_get_task",
            description: "Fetches status of a Meshy text-to-3D generation task.",
            params: {
              taskId: {
                type: "string",
                required: true,
                pattern: "^[A-Za-z0-9_-]{6,80}$",
                description: "Meshy task ID.",
              },
            },
            action: {
              kind: "http",
              method: "GET",
              url: "https://api.meshy.ai/v2/text-to-3d/{{taskId}}",
              secret: "meshy",
            },
            maxPerMinute: 30,
          },
          {
            name: "meshy_create_preview",
            description: "Starts a new Meshy text-to-3D preview job (confirmation required).",
            requireConfirm: true,
            params: {
              prompt: {
                type: "string",
                required: true,
                description: "3D asset description prompt.",
              },
              artStyle: {
                type: "string",
                enum: ["realistic", "sculpture"],
                default: "realistic",
                description: "Generation art style.",
              },
            },
            action: {
              kind: "http",
              method: "POST",
              url: "https://api.meshy.ai/v2/text-to-3d",
              secret: "meshy",
              bodyTemplate: {
                mode: "preview",
                prompt: "{{prompt}}",
                art_style: "{{artStyle}}",
              },
            },
          },
        ],
      };

    case "script-runner":
    default:
      return {
        version: 1,
        name: "local-automation-bridge",
        description:
          "Wrap a local Node automation script as a schema-validated MCP tool. Runs trusted code as the current OS user (not sandboxed); bind `secretEnv` explicitly only when needed (proxy-token mode by default).",
        category: "automation",
        workspaceRoot: ".",
        tools: [
          {
            name: "run_node_task",
            description: "Runs an approved workspace Node.js script as trusted code (not sandboxed).",
            requireConfirm: true,
            params: {
              script: {
                type: "path",
                required: true,
                mustStayInside: true,
                description: "Relative path to the .mjs/.js script.",
              },
              inputArg: {
                type: "string",
                description: "Optional literal argument passed to the script.",
                default: "",
              },
            },
            action: {
              kind: "command",
              executable: "node",
              args: ["{{script}}", "{{inputArg}}"],
              timeoutMs: 60_000,
            },
          },
        ],
      };
  }
}
