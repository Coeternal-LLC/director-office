import assert from "node:assert/strict";
import { test } from "node:test";

import { applyChange, emptyState, validRecord } from "../src/state.ts";

const now = new Date("2026-12-08T12:00:00Z");

test("sites are disabled and enabled one at a time", () => {
  let s = applyChange(emptyState(), { site: "shop--example--com", disabled: true }, now);
  assert.deepEqual(s.sites, ["shop--example--com"]);
  s = applyChange(s, { site: "a--com", disabled: true }, now);
  assert.deepEqual(s.sites, ["a--com", "shop--example--com"]);
  s = applyChange(s, { site: "shop--example--com", disabled: false }, now);
  assert.deepEqual(s.sites, ["a--com"]);
  assert.equal(s.updated_at, now.toISOString());
});

test("a freeze covers all sites and lifts separately", () => {
  let s = applyChange(emptyState(), { all: true, disabled: true }, now);
  assert.equal(s.all, true);
  s = applyChange(s, { all: true, disabled: false }, now);
  assert.equal(s.all, false);
});

test("malformed changes are refused", () => {
  for (const c of [{}, { site: "Bad Name", disabled: true }, { site: "a", all: true, disabled: true }, { site: "a", disabled: "yes" }]) {
    assert.throws(() => applyChange(emptyState(), c, now), JSON.stringify(c));
  }
});

test("egress records", () => {
  assert.equal(validRecord({ site: "a--com", time: now.toISOString(), host: "x" }), true);
  assert.equal(validRecord({ site: "a--com", time: now.toISOString(), host: "x", headers: {} }), false);
  assert.equal(validRecord({ site: "A", time: now.toISOString(), host: "x" }), false);
});
