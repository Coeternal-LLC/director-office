import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

// Runs step.sh outside a container: STEP_WORKSPACE points it at a temporary directory, and
// STEP_NO_SWEEP skips the leftover-process sweep, which inside a container kills everything but
// the runner's own ancestry.
const step = join(import.meta.dirname, "..", "step.sh");

function run(ws: string, env: Record<string, string>) {
  const out = execFileSync("bash", [step], { env: { ...process.env, STEP_WORKSPACE: ws, STEP_NO_SWEEP: "1", ...env } });
  return JSON.parse(out.toString());
}

test("a step reports what it changed and chains by workspace hash", () => {
  const ws = mkdtempSync(join(tmpdir(), "ws-"));
  writeFileSync(join(ws, "a.txt"), "hi\n");
  const r1 = run(ws, { STEP_KEY: "k1", STEP_COMMAND: 'echo new > b.txt; rm a.txt; mkdir -p node_modules; echo x > node_modules/y; echo z > "with space.txt"' });
  assert.equal(r1.exit_code, 0);
  assert.equal(r1.workspace.continuity, true);
  assert.deepEqual(r1.changed, ["A ./b.txt", "A ./with space.txt", "D ./a.txt"]);
  const r2 = run(ws, { STEP_KEY: "k2", STEP_EXPECT: r1.workspace.after, STEP_COMMAND: "echo more >> b.txt; exit 3" });
  assert.equal(r2.exit_code, 3);
  assert.equal(r2.workspace.continuity, true);
  assert.equal(r2.workspace.before, r1.workspace.after);
  assert.deepEqual(r2.changed, ["M ./b.txt"]);
});

test("a change between steps breaks continuity", () => {
  const ws = mkdtempSync(join(tmpdir(), "ws-"));
  const r1 = run(ws, { STEP_KEY: "k1", STEP_COMMAND: "echo a > a.txt" });
  writeFileSync(join(ws, "outside.txt"), "not logged\n");
  const r2 = run(ws, { STEP_KEY: "k2", STEP_EXPECT: r1.workspace.after, STEP_COMMAND: "true" });
  assert.equal(r2.workspace.continuity, false);
  assert.equal(r2.workspace.expected, r1.workspace.after);
});

test("a step that runs too long is stopped", () => {
  const ws = mkdtempSync(join(tmpdir(), "ws-"));
  const r = run(ws, { STEP_KEY: "k", STEP_COMMAND: "sleep 30", STEP_TIMEOUT_S: "1" });
  assert.equal(r.timed_out, true);
});
