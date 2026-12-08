#!/usr/bin/env node
// Build the manager's authored index.html into a module Worker for the Sites dispatcher.
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const [command, hostname] = process.argv.slice(2);
if (command === "init") {
  writeFileSync("index.html", '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Company shop</title><main><h1>Company shop</h1></main>\n', { flag: "wx" });
} else if (command === "preview") {
  createServer((_request, res) => {
    try {
      const html = readFileSync("index.html");
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(html);
    } catch { res.writeHead(404).end(); }
  }).listen(8787, "127.0.0.1");
} else if (command === "publish") {
  const host = (hostname || "").toLowerCase().replace(/^www\./, "");
  const name = host.replaceAll(".", "--");
  if (!host.includes(".") || host.includes("--") || name.length > 63 ||
      !host.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) {
    throw new Error("Supply the routed company hostname.");
  }
  const html = readFileSync("index.html", "utf8");
  if (!html.trim() || Buffer.byteLength(html) > 256 * 1024) throw new Error("index.html must be 1 to 262144 bytes");
  const dir = mkdtempSync(join(tmpdir(), "webfront-"));
  try {
    writeFileSync(join(dir, "index.mjs"), 'export default {fetch() {return new Response(' + JSON.stringify(html) +
      ', {headers:{"Content-Type":"text/html; charset=utf-8"}})}}');
    writeFileSync(join(dir, "wrangler.json"), JSON.stringify({ name, main:"index.mjs", compatibility_date:"2026-11-15" }));
    const result = spawnSync("wrangler", ["deploy", "--dispatch-namespace", "sites"], { cwd:dir, stdio:"inherit" });
    if (result.error) throw result.error;
    process.exitCode = result.status ?? 1;
    if (!process.exitCode) console.log("Published https://" + host + "/");
  } finally { rmSync(dir, { recursive:true, force:true }); }
} else { throw new Error("Usage: webfront init | preview | publish <routed-hostname>"); }
