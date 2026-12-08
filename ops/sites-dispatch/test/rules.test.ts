import assert from "node:assert/strict";
import { test } from "node:test";

import { isDisabled, matches, parseAllow, siteName } from "../src/rules.ts";

test("hostnames map to Worker names", () => {
  assert.equal(siteName("shop.example.com"), "shop--example--com");
  assert.equal(siteName("WWW.Example.com."), "example--com");
  assert.equal(siteName("a--b.example.com"), null);
  assert.equal(siteName("bad_host.example.com"), null);
  assert.equal(siteName("x".repeat(70) + ".com"), null);
});

test("disabled sites and freezes", () => {
  assert.equal(isDisabled({ all: false, sites: ["a--com"] }, "a--com"), true);
  assert.equal(isDisabled({ all: false, sites: ["a--com"] }, "b--com"), false);
  assert.equal(isDisabled({ all: true, sites: [] }, "b--com"), true);
});

test("egress patterns", () => {
  assert.equal(matches("*", "anything.example"), true);
  assert.equal(matches("api.stripe.com", "api.stripe.com."), true);
  assert.equal(matches("*.stripe.com", "stripe.com"), false);
  assert.deepEqual(parseAllow('["*"]'), ["*"]);
  assert.throws(() => parseAllow('["A"]'));
});
