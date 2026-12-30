import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, readdirSync, realpathSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { ROOT } from "../core/lock.ts";

const APP = join(ROOT, "apps/dashboard");

const modified = (path: string): number => {
  const s = statSync(path);
  return s.isDirectory() ? Math.max(s.mtimeMs, ...readdirSync(path).map((n) => modified(join(path, n)))) : s.mtimeMs;
};

function stale(): boolean {
  const built = join(APP, ".next/BUILD_ID");
  if (!existsSync(built)) return true;
  const sources = ["app", "lib", "next.config.mjs", "package-lock.json"].map((p) => join(APP, p));
  return Math.max(...[...sources, join(ROOT, "packages/core")].map(modified)) > statSync(built).mtimeMs;
}

/** The directory and its parents up to the repository root, nearest first: the scans that describe where you are. */
export function scopeOf(dir: string): string[] {
  const start = realpathSync(dir);
  const chain = [start];
  while (!existsSync(join(chain.at(-1)!, ".git"))) {
    const parent = dirname(chain.at(-1)!);
    // Not in a repository, so a parent's scan is somebody else's.
    if (parent === chain.at(-1)) return [start];
    chain.push(parent);
  }
  return chain;
}

/** Serves the read-only dashboard on 127.0.0.1 until interrupted. It opens on the latest scan of `dir`. */
export async function dashboard(port: number, dir = "."): Promise<number> {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`invalid port: ${port}`);
  const scope = scopeOf(dir);
  const next = join(APP, "node_modules/next/dist/bin/next");
  if (!existsSync(next)) {
    console.error(`The dashboard's dependencies are not installed. Run:\n\n  npm ci --prefix ${APP}\n`);
    return 1;
  }
  const env = { ...process.env, NODE_ENV: "production" as const, NEXT_TELEMETRY_DISABLED: "1" };
  if (stale()) {
    console.error("Building the dashboard...");
    const build = spawnSync(process.execPath, [next, "build"], { cwd: APP, env, stdio: ["ignore", 2, 2] });
    if (build.status !== 0) return 1;
  }

  const token = randomBytes(32).toString("base64url");
  const server = spawn(process.execPath, [join(APP, "server.mjs")], {
    cwd: APP,
    env: { ...env, PORT: String(port), SABER_DASHBOARD_TOKEN: token, SABER_DASHBOARD_SCOPE: JSON.stringify(scope) },
    stdio: ["ignore", "inherit", "inherit", "ipc"],
  });
  let stopped = false;
  const stop = () => {
    stopped = true;
    server.kill();
  };
  process.once("SIGINT", stop).once("SIGTERM", stop);
  server.once("message", () => console.log(`Dashboard: http://127.0.0.1:${port}/?token=${token}\nPress Ctrl+C to stop.`));
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.once("exit", (code) => {
      process.off("SIGINT", stop).off("SIGTERM", stop);
      resolve(stopped ? 0 : (code ?? 1));
    });
  });
}
