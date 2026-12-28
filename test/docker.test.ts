import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const tmp = (name: string) => mkdtempSync(join(tmpdir(), `saber-${name}-`));

/** Run the CLI with `docker` replaced by a script, or missing when there is none. */
function saber(docker: string | undefined, ...args: string[]) {
  const bin = tmp("bin");
  const home = tmp("home");
  if (docker !== undefined) writeFileSync(join(bin, "docker"), `#!/bin/sh\n${docker}\n`, { mode: 0o755 });
  const r = spawnSync(process.execPath, ["packages/cli/saber.ts", ...args], { encoding: "utf8", env: { PATH: bin, HOME: home, SABER_HOME: home } });
  return { ...r, home };
}

const source = () => {
  const dir = tmp("src");
  writeFileSync(join(dir, "app.py"), "print(1)\n");
  return dir;
};

const WSL = `echo "The command 'docker' could not be found in this WSL 2 distro."
echo "We recommend to activate the WSL integration in Docker Desktop settings."
exit 1`;

test("a stopped Docker is named, and never reported as missing images", () => {
  for (const [docker, want] of [
    [WSL, /Docker Desktop is not running/],
    [undefined, /Docker is not installed/],
    ["echo 'Cannot connect to the Docker daemon' >&2; exit 1", /not reachable.*Cannot connect/],
  ] as const)
    for (const args of [["scan", source()], ["tools", "pull", "core"]]) {
      const r = saber(docker, ...args);
      assert.equal(r.status, 1);
      assert.match(r.stderr, want);
      assert.doesNotMatch(r.stdout + r.stderr, /not pulled|finding\(s\)|Command failed/);
      assert.ok(!existsSync(join(r.home, "runs")), "no run may be started");
    }
});

test("doctor names a stopped Docker once instead of failing every image", () => {
  const r = saber(WSL, "doctor");
  assert.equal(r.status, 1);
  assert.match(r.stdout, /FAIL docker: Docker Desktop is not running/);
  assert.match(r.stdout, /images not checked/);
  assert.doesNotMatch(r.stdout, /not pulled/);
});

test("an image that is missing while Docker runs is still reported as not pulled", () => {
  const r = saber(`[ "$1" = version ] && exit 0; exit 1`, "scan", source());
  assert.equal(r.status, 4);
  assert.match(r.stdout, /image not pulled; run: saber tools pull/);
});

test("an unknown command does not bury the error under the usage text", () => {
  const r = saber(undefined, "run");
  assert.equal(r.status, 1);
  assert.equal(r.stderr.trim(), "error: unknown command: run; run `saber help` for the list");
});
