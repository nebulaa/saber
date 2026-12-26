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
export function startRelay(target: Target, lock: Lock): () => void {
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
  // If something in the VM already holds the port, socat exits and the target is reached directly.
  docker(
    "run", "-d", "--rm", "--name", name, "--pull", "never", "--network", "host",
    "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--security-opt", "no-new-privileges", "--read-only",
    image, `TCP-LISTEN:${port},bind=127.0.0.1,fork,reuseaddr`, `TCP:host.docker.internal:${port}`,
  );
  return () => {
    try {
      docker("rm", "-f", name);
    } catch {} // It already exited.
  };
}
