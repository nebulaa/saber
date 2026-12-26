/**
 * Docker Desktop runs containers in a VM, so a "host" network container cannot reach
 * a server on the machine's own loopback. A relay inside the VM forwards the same
 * port, which keeps the URL, the Host header and the scope check unchanged.
 */
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { imageProblem, type Lock } from "./lock.ts";
import { isLoopback } from "./target.ts";
import type { Target } from "./types.ts";

/** Returns a function that removes the relay. */
export async function startRelay(target: Target, lock: Lock): Promise<() => void> {
  const none = () => {};
  if ((target.kind !== "web" && target.kind !== "llm") || !isLoopback(target.ref)) return none;
  const docker = (...args: string[]) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  try {
    if (!docker("info", "--format", "{{.OperatingSystem}}").startsWith("Docker Desktop")) return none;
  } catch {
    return none; // Each tool reports that Docker is unavailable.
  }
  const url = new URL(target.ref);
  const port = url.port || (url.protocol === "https:" ? "443" : "80");
  const image = lock.images.relay;
  if (imageProblem(image)) return none;
  const name = `saber-relay-${randomUUID().slice(0, 8)}`;
  // A container that publishes the port is the target itself and is already reachable.
  if (docker("ps", "-q", "--filter", `publish=${port}`)) return none;
  docker(
    "run", "-d", "--rm", "--name", name, "--pull", "never", "--network", "host",
    "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--security-opt", "no-new-privileges", "--read-only",
    image, `TCP-LISTEN:${port},bind=127.0.0.1,fork,reuseaddr`, `TCP:host.docker.internal:${port}`,
  );
  await new Promise((resolve) => setTimeout(resolve, 1000));
  let running = false;
  try {
    running = docker("inspect", "-f", "{{.State.Running}}", name) === "true";
  } catch {} // Exited and removed.
  // Otherwise the scanners would test whatever else holds that port in the VM.
  if (!running) throw new Error(`cannot relay to port ${port}: something else in the Docker VM is using it`);
  return () => {
    try {
      docker("rm", "-f", name);
    } catch {} // It already exited.
  };
}
