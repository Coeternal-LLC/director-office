import assert from "node:assert/strict";
import { test } from "node:test";

import { changes, cut, decide, matches, parseAllow, shellQuote, validStepKey, workspacePath } from "../src/rules.ts";

const allow = ["registry.npmjs.org", "*.npmjs.org", "github.com"];

test("allowlisted hosts are fetched, others refused", () => {
  assert.equal(decide(allow, new URL("https://registry.npmjs.org/wrangler"), "GET").action, "fetch");
  assert.equal(decide(allow, new URL("https://x.npmjs.org/"), "GET").action, "fetch");
  assert.equal(decide(allow, new URL("https://github.com/"), "POST").action, "deny");
  assert.equal(decide(allow, new URL("https://github.com:9999/"), "GET").action, "deny");
  assert.equal(decide(allow, new URL("https://npmjs.org/"), "GET").action, "deny");
  assert.equal(decide(allow, new URL("https://evil.example/"), "POST").action, "deny");
  assert.equal(decide(allow, new URL("https://github.com.evil.example/"), "GET").action, "deny");
});

test("the Cloudflare API stays closed even if mistakenly on the allowlist", () => {
  assert.equal(decide(["*"], new URL("https://api.cloudflare.com/client/v4/accounts/a/workers/scripts"), "GET").action, "deny");
  for (const p of ["/client/v4/accounts/a/tokens", "/client/v4/user/tokens/x", "/client/v4/accounts/a/members", "/client/v4/memberships"]) {
    assert.equal(decide([], new URL("https://api.cloudflare.com" + p), "GET").action, "deny", p);
  }
  assert.equal(decide([], new URL("http://api.cloudflare.com/client/v4/zones"), "GET").action, "deny");
});

test("Cloudflare calls that change something are listed", () => {
  assert.equal(changes("POST", "/client/v4/accounts/a/registrar/registrations"), true);
  assert.equal(changes("DELETE", "/client/v4/zones/z/dns_records/r"), true);
  assert.equal(changes("GET", "/client/v4/accounts/a/billing/profile"), false);
  assert.equal(changes("POST", "/client/v4/graphql"), false);
});

test("patterns escape regex characters", () => {
  assert.equal(matches("a.b", "axb"), false);
  assert.equal(matches("*.workers.dev", "x.workers.dev"), true);
});

test("EGRESS_ALLOW is validated", () => {
  assert.deepEqual(parseAllow('["a.com","*.b.org"]'), ["a.com", "*.b.org"]);
  assert.deepEqual(parseAllow(""), []);
  assert.throws(() => parseAllow('["A.com"]'));
  assert.throws(() => parseAllow('"a.com"'));
});

test("paths stay inside /workspace and out of .record", () => {
  assert.equal(workspacePath("site/index.html"), "/workspace/site/index.html");
  assert.equal(workspacePath("/workspace/site/./a"), "/workspace/site/a");
  assert.equal(workspacePath("/workspace"), "/workspace");
  assert.throws(() => workspacePath("../etc/passwd"));
  assert.throws(() => workspacePath("/etc/passwd"));
  assert.throws(() => workspacePath("/workspaces/x"));
  assert.throws(() => workspacePath(".record/manifest"));
  assert.throws(() => workspacePath("a\0b"));
});

test("shell quoting survives quotes", () => {
  assert.equal(shellQuote("it's"), "'it'\\''s'");
});

test("cut keeps whole UTF-8 characters", () => {
  const bytes = new TextEncoder().encode("aé");
  assert.deepEqual(cut(bytes, 2), { text: "a", truncated: true });
  assert.deepEqual(cut(bytes, 3), { text: "aé", truncated: false });
});

test("step keys are intent hashes", () => {
  assert.equal(validStepKey("a".repeat(64)), true);
  assert.equal(validStepKey("A".repeat(64)), false);
  assert.equal(validStepKey("a".repeat(63)), false);
});

test("cancelled, stalled and unarchived responses cannot count as complete",async()=>{
  const {finishRecord}=await import("../src/rules.ts");
  const completed: boolean[]=[];
  const save=async (_:unknown,ok:boolean)=>{completed.push(ok)};
  await finishRecord(Promise.resolve("test"),save,10);
  await finishRecord(Promise.reject(new Error("cancelled")),save,10);
  await finishRecord(new Promise(()=>{}),save,10);
  await finishRecord(Promise.resolve("lost"),async()=>{throw new Error("archive failed")},10);
  assert.deepEqual(completed,[true,false,false]);
});
