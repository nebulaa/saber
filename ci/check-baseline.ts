/**
 * Same rule as `loadBaselineFile`: a baseline hides findings, so it must not resolve
 * inside the tree about to be scanned. Also refuse an empty file when the base scan
 * itself reported findings.
 */
import { loadBaselineFile } from "../packages/core/gate.ts";

const [file, head, baseCode] = process.argv.slice(2);
if (!file || !head) {
  console.error("error: usage: check-baseline.ts <file> <head-dir> <base-exit>");
  process.exit(1);
}
const b = loadBaselineFile(file, head);
if (baseCode === "2" && b.fingerprints.length === 0) {
  console.error("error: base scan reported findings but the baseline is empty; refusing to use it");
  process.exit(1);
}
console.error(`baseline: ${b.fingerprints.length} finding(s) from the base commit`);
