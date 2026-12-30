import { release } from "node:os";
import type { TargetKind } from "../core/types.ts";

export interface AfterOptions {
  json?: boolean;
  failing?: boolean;
  offline?: boolean;
  baseline?: string;
  "new-only"?: boolean;
  "scan-only"?: boolean;
  "no-llm"?: boolean;
}

/** Whether a person is watching. A pipe, a script or a CI job must never wait on a dashboard or send code to a model. */
export const interactive = () => !!process.stdin.isTTY && !!process.stdout.isTTY && !process.env.CI;

/** What `saber scan` goes on to do once the results are stored. */
export function afterScan(opt: AfterOptions, kind: TargetKind, watched: boolean): { triage: boolean; dashboard: boolean } {
  // With a baseline, the scan is a gate: its caller is waiting for the exit code.
  const follow = watched && !opt.json && !opt.failing && !opt["scan-only"] && !opt["new-only"] && !opt.baseline;
  // Triage reads the code around a finding, which only a source target has.
  return { triage: follow && kind === "source" && !opt["no-llm"] && !opt.offline, dashboard: follow };
}

/** The command that opens a URL in this person's browser, if there is one to open. */
export function browserCommand(env: NodeJS.ProcessEnv = process.env, kernel = release()): string[] | undefined {
  // Under WSL the browser is on the Windows side. This hands it the URL without a shell.
  if (/microsoft/i.test(kernel)) return ["rundll32.exe", "url.dll,FileProtocolHandler"];
  // Without a display, xdg-open can start a text browser in this terminal.
  if (env.DISPLAY || env.WAYLAND_DISPLAY) return ["xdg-open"];
}
