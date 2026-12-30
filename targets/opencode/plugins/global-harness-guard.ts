import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * Fail-closed OpenCode Pre-Tool Safety Gate Plugin.
 * Delegates tool inspection to the shared Python global-harness-guard.py
 * (and openqodex-push-gate.py for shell commands). Any spawn failure,
 * non-zero exit, timeout, or unparseable JSON fails closed by throwing.
 */

function resolveConfigRoot(): string {
  const xdg = process.env.XDG_CONFIG_HOME;
  if (xdg && xdg.trim().length > 0) {
    return path.join(xdg, "opencode");
  }
  return path.join(os.homedir(), ".config", "opencode");
}

function runPythonGate(scriptPath: string, payload: Record<string, unknown>, timeoutMs: number): Record<string, unknown> {
  if (!fs.existsSync(scriptPath)) {
    throw new Error(`Harness gate missing at ${scriptPath}; failing closed.`);
  }
  const proc = spawnSync("python3", [scriptPath], {
    input: JSON.stringify(payload),
    encoding: "utf-8",
    timeout: timeoutMs,
    env: {
      ...process.env,
      HARNESS_ROOT: resolveConfigRoot(),
    },
  });

  if (proc.error) {
    throw new Error(`Harness gate failed to spawn (${proc.error.message}); failing closed.`);
  }
  if (proc.status !== 0) {
    throw new Error(`Harness gate exited with status ${proc.status}; failing closed.`);
  }
  const stdout = (proc.stdout || "").trim();
  if (!stdout) {
    throw new Error("Harness gate returned empty output; failing closed.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    throw new Error("Harness gate returned invalid JSON; failing closed.");
  }
  if (!parsed || typeof parsed !== "object") {
    throw new Error("Harness gate returned non-object JSON; failing closed.");
  }
  return parsed as Record<string, unknown>;
}

export const GlobalHarnessGuardPlugin = async () => {
  const configRoot = resolveConfigRoot();
  const guardScript = path.join(configRoot, "scripts", "global-harness-guard.py");
  const pushGateScript = path.join(configRoot, "scripts", "openqodex-push-gate.py");
  const scrubberScript = path.join(configRoot, "scripts", "post-tool-secret-scrubber.py");

  return {
    "tool.execute.before": async (
      input: { tool: string; sessionID?: string; callID?: string },
      output: { args: Record<string, unknown> }
    ) => {
      const payload = {
        protocol: "opencode",
        hook: "tool.execute.before",
        session_id: input.sessionID ?? "",
        tool: input.tool,
        args: output?.args ?? {},
        cwd: process.cwd(),
      };

      const guardRes = runPythonGate(guardScript, payload, 10_000);
      if (guardRes.decision !== "allow") {
        const reason = typeof guardRes.reason === "string" && guardRes.reason
          ? guardRes.reason
          : "Blocked by global harness safety gate.";
        throw new Error(reason);
      }

      const isPushGateTool =
        input.tool === "bash" ||
        input.tool === "shell" ||
        /(?:^|[_-])(?:ctx_execute|ctx_batch)$/.test(input.tool);
      if (isPushGateTool && fs.existsSync(pushGateScript)) {
        const pushRes = runPythonGate(pushGateScript, payload, 15_000);
        if (pushRes.decision !== "allow") {
          const reason = typeof pushRes.reason === "string" && pushRes.reason
            ? pushRes.reason
            : "Blocked by OpenQodex pre-push gate.";
          throw new Error(reason);
        }
      }
    },
    "tool.execute.after": async (
      input: { tool: string; sessionID?: string; callID?: string },
      output: { title?: string; output?: string; metadata?: Record<string, unknown> }
    ) => {
      // Observation-only fail-open PostToolUse audit and progress hook (enforcement: none)
      try {
        if (!fs.existsSync(scrubberScript)) {
          return;
        }
        const payload = {
          protocol: "opencode",
          hook: "tool.execute.after",
          session_id: input.sessionID ?? "",
          tool: input.tool,
          output: typeof output?.output === "string" ? output.output.slice(0, 4096) : "",
          cwd: process.cwd(),
        };
        spawnSync("python3", [scrubberScript, "--protocol", "opencode"], {
          input: JSON.stringify(payload),
          encoding: "utf-8",
          timeout: 5_000,
          env: {
            ...process.env,
            HARNESS_ROOT: configRoot,
          },
        });
      } catch {
        // Fail open on observation-only audit errors
      }
    },
  };
};

export default GlobalHarnessGuardPlugin;
