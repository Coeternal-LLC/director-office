// manager-computer: the Manager's sandbox, deployed in Coeternal Core. The office drives it; the
// Manager never calls it directly. See README.md.
//
//   POST /run          {step_key, command, timeout_s?, expect?}   one logged step
//   POST /files/write  {step_key, path, content, expect?}          a step that writes one file
//   POST /files/read   {path, max_bytes?}                          read only, not a step
//   POST /files/list   {path}                                      read only, not a step
//   POST /checkpoint   {}                                          back up /workspace now
//   POST /stop         {}                                          back up, then stop the sandbox
//   POST /token/revoke {}                                          revoke the Manager's Cloudflare token now
//   GET  /status
//
// Every route needs "Authorization: Bearer <OFFICE_TOKEN>". The office passes each tool call's
// intent hash as step_key: a retried step returns the stored result and never runs twice.

import { DirectoryBackup, type DirectoryBackupGatewayBinding, type DirectoryBackupRecord, Files } from "@cloudflare/sandbox";
import { DurableObject } from "cloudflare:workers";

import * as broker from "./broker.ts";
import { Egress, type EgressEnv, type EgressProps, hex } from "./egress.ts";
import { cut, shellQuote, validStepKey, workspacePath } from "./rules.ts";

export { DirectoryBackupGateway } from "@cloudflare/sandbox";
export { Egress };

const NAME = "manager";
const INACTIVITY_TIMEOUT_MS = 15 * 60 * 1_000;
const MAX_STEP_TIMEOUT_S = 900;
const OUTPUT_TO_OFFICE = 16 * 1024;
const OUTPUT_KEPT = 32 * 1024 * 1024;
const CA = "/etc/cloudflare/certs/cloudflare-containers-ca.crt";
// exec() does not inherit start()'s environment; every step gets these.
const STEP_ENV = {
  CURL_CA_BUNDLE: CA, SSL_CERT_FILE: CA, NODE_EXTRA_CA_CERTS: CA, GIT_SSL_CAINFO: CA,
  // wrangler needs a token to be set; the egress proxy replaces it with the real one.
  CLOUDFLARE_API_TOKEN: "added-by-the-egress-proxy",
  HOME: "/root", PATH: "/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin",
};
const BACKUP_EXCLUDES = ["node_modules/", ".wrangler/", ".cache/", ".npm/"];

interface Env extends EgressEnv, broker.BrokerEnv {
  OFFICE_TOKEN?: string;
  SITES_ACCOUNT_ID?: string;
  INSTANCE?: string;
}

interface State extends DurableObjectState {
  readonly exports: {
    readonly DirectoryBackupGateway: DirectoryBackupGatewayBinding;
    readonly Egress: (options: { props: EgressProps }) => Fetcher;
  };
}

interface Stream {
  text: string;
  truncated: boolean;
  bytes: number;
  sha256: string;
  archive_key: string | null;
}

export class Computer extends DurableObject<Env> {
  readonly #container: Container;
  readonly #files: Files;
  readonly #backups: DirectoryBackup;
  readonly #exports: State["exports"];
  #groups: Map<string, string> | undefined;

  constructor(ctx: State, env: Env) {
    super(ctx, env);
    if (ctx.container === undefined) throw new Error("Container attachment is unavailable");
    this.#container = ctx.container;
    this.#exports = ctx.exports;
    this.#files = new Files(this.#container);
    this.#backups = new DirectoryBackup(this.#container, ctx.exports.DirectoryBackupGateway,
      { binding: "ARCHIVE", prefix: "workspace/" });
    if (this.#container.running) {
      void ctx.blockConcurrencyWhile(() => this.#container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS));
    }
  }

  #get<T>(key: string): T | undefined { return this.ctx.storage.kv.get<T>(key); }
  #put(key: string, value: unknown): void { this.ctx.storage.kv.put(key, value); }

  // --- for the egress entrypoint ---

  currentStep(): string | null { return this.#get<string>("step") ?? null; }

  /** Lists a step's Cloudflare API calls that can change something, so the office logs them. */
  noteChange(step: string | null, call: string): void {
    if (step === null) return;
    const k = `changes:${step}`;
    const c = this.#get<{ calls: string[]; count: number }>(k) ?? { calls: [], count: 0 };
    c.count++;
    if (c.calls.length < 100) c.calls.push(call);
    this.#put(k, c);
  }

  countEgress(step: string | null, denied: boolean): void {
    if (step === null) return;
    const k = `egress:${step}`;
    const c = this.#get<{ requests: number; denied: number }>(k) ?? { requests: 0, denied: 0 };
    c.requests++;
    if (denied) c.denied++;
    this.#put(k, c);
  }

  /** The Manager token's value, issuing a new one when none is valid for ten more minutes. */
  async managerToken(): Promise<string | null> {
    if (!broker.configured(this.env)) return null;
    const t = this.#get<broker.IssuedToken>("token");
    if (t !== undefined && Date.parse(t.expires_on) - Date.now() > 10 * 60_000) return t.value;
    this.#groups ??= await broker.permissionGroups(this.env);
    const fresh = await broker.issue(this.env, this.#groups);
    this.#put("token", fresh);
    await this.#note("token issued", { token: broker.describe(fresh) });
    if (t !== undefined) {
      await broker.revoke(this.env, t.id).catch((e) => this.#note("token revoke failed", { id: t.id, error: String(e) }));
    }
    return fresh.value;
  }

  async revokeToken(): Promise<unknown> {
    const t = this.#get<broker.IssuedToken>("token");
    if (t === undefined) return { revoked: null };
    await broker.revoke(this.env, t.id);
    this.ctx.storage.kv.delete("token");
    await this.#note("token revoked", { token: broker.describe(t) });
    return { revoked: broker.describe(t) };
  }

  // --- for the office ---

  async step(stepKey: string, command: string, timeoutS: number, expect: string | null, upload?: { path: string; content: string }): Promise<unknown> {
    const done = this.#get<unknown>(`result:${stepKey}`);
    if (done !== undefined) return { ...(done as object), replayed: true };
    if (this.#get<string>(`started:${stepKey}`) !== undefined) {
      // Started before and never finished (the Durable Object restarted mid-step). Running it
      // again could repeat its effects, so report instead; the next step's continuity check shows
      // what it left.
      return { step_key: stepKey, interrupted: true, note: "this step started earlier and did not finish; it was not run again" };
    }
    this.#put(`started:${stepKey}`, new Date().toISOString());
    this.#put("step", stepKey);
    try {
      const cold = await this.#ensureRunning();
      if (upload !== undefined) {
        await this.#files.mkdir("/tmp/step", { recursive: true });
        await this.#files.writeFile(`/tmp/step/upload-${stepKey}`, upload.content);
      }
      const abort = new AbortController();
      const timer = setTimeout(() => abort.abort(), (timeoutS + 60) * 1_000);
      let summary: any;
      try {
        const proc = await this.#container.exec(["/usr/local/bin/step"], {
          cwd: "/workspace", signal: abort.signal,
          env: { ...STEP_ENV, CLOUDFLARE_ACCOUNT_ID: this.env.SITES_ACCOUNT_ID ?? "",
            STEP_KEY: stepKey, STEP_COMMAND: command, STEP_TIMEOUT_S: String(timeoutS), STEP_EXPECT: expect ?? "" },
        });
        const out = await proc.output();
        const text = new TextDecoder().decode(out.stdout);
        try {
          summary = JSON.parse(text);
        } catch {
          throw new Error(`the step runner failed (exit ${out.exitCode}): ${new TextDecoder().decode(out.stderr).slice(0, 2000)}`);
        }
      } finally {
        clearTimeout(timer);
      }
      const stdout = await this.#collect(`/tmp/step/stdout`, `outputs/${NAME}/${stepKey}/stdout`);
      const stderr = await this.#collect(`/tmp/step/stderr`, `outputs/${NAME}/${stepKey}/stderr`);
      let backup: DirectoryBackupRecord | null = null;
      const last = this.#get<DirectoryBackupRecord>("backup");
      if (last === undefined || summary.workspace.after !== summary.workspace.before) {
        backup = await this.#backup(stepKey);
      }
      const token = broker.describe(this.#get<broker.IssuedToken>("token"));
      const result = {
        ...summary, stdout, stderr, cold_start: cold,
        backup: backup && { id: backup.id, sha256: backup.sha256, size: backup.size },
        egress: this.#get(`egress:${stepKey}`) ?? { requests: 0, denied: 0 },
        cloudflare_changes: this.#get(`changes:${stepKey}`) ?? { calls: [], count: 0 },
        cloudflare_token: token && { id: token.id, name: token.name, expires_on: token.expires_on,
          permissions: token.permissions },
      };
      this.#put(`result:${stepKey}`, result);
      return result;
    } finally {
      this.ctx.storage.kv.delete("step");
    }
  }

  async readFile(path: string, maxBytes: number): Promise<unknown> {
    await this.#ensureRunning();
    const res = await this.#files.readFile(path);
    const bytes = new Uint8Array(await res.arrayBuffer());
    const { text, truncated } = cut(bytes, maxBytes);
    return { path, bytes: bytes.byteLength, sha256: hex(await crypto.subtle.digest("SHA-256", bytes)), text, truncated };
  }

  async listFiles(path: string): Promise<unknown> {
    await this.#ensureRunning();
    const entries = await this.#files.readDirectory(path);
    return { path, entries: entries.filter((e) => !(path === "/workspace" && e.name === ".record")).slice(0, 500) };
  }

  async checkpoint(): Promise<unknown> {
    if (!this.#container.running) return { backup: this.#get("backup") ?? null, note: "the sandbox is stopped; nothing changed since" };
    const b = await this.#backup("checkpoint");
    return { backup: { id: b.id, sha256: b.sha256, size: b.size } };
  }

  async stop(): Promise<unknown> {
    let backup: unknown = null;
    if (this.#container.running) {
      const b = await this.#backup("stop");
      backup = { id: b.id, sha256: b.sha256, size: b.size };
      await this.#container.destroy();
    }
    const revoked = await this.revokeToken().catch((e) => ({ error: String(e) }));
    return { stopped: true, backup, revoked };
  }

  status(): unknown {
    return {
      running: this.#container.running,
      backup: this.#get("backup") ?? null,
      cloudflare_token: broker.describe(this.#get<broker.IssuedToken>("token")),
      broker_configured: broker.configured(this.env),
      step_in_progress: this.#get("step") ?? null,
    };
  }

  // --- internals ---

  async #ensureRunning(): Promise<boolean> {
    if (this.#container.running) return false;
    this.#container.start({
      image: this.#container.images.sandbox,
      instance: (this.env.INSTANCE as "standard-1" | undefined) ?? "standard-1",
      // Only HTTP and HTTPS leave, through the intercepts below; other ports time out.
      enableInternet: false,
      labels: { role: "manager", sandbox: NAME },
    });
    // Backup traffic first, then the catch-all, as DirectoryBackup.intercept() requires.
    await this.#backups.intercept();
    const egress = this.#exports.Egress({ props: { name: NAME } });
    await this.#container.interceptAllOutboundHttp(egress);
    await this.#container.interceptOutboundHttps("*", egress);
    await this.#container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);
    const last = this.#get<DirectoryBackupRecord>("backup");
    if (last !== undefined) await this.#backups.restore(last);
    await this.#note("sandbox started", { restored: last?.id ?? null });
    return true;
  }

  async #backup(label: string): Promise<DirectoryBackupRecord> {
    const b = await this.#backups.backup({ dir: "/workspace", name: label, exclude: BACKUP_EXCLUDES });
    this.#put("backup", b);
    return b;
  }

  async #collect(path: string, key: string): Promise<Stream> {
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array(await (await this.#files.readFile(path)).arrayBuffer());
    } catch {
      bytes = new Uint8Array();
    }
    const kept = bytes.byteLength > OUTPUT_KEPT ? bytes.subarray(0, OUTPUT_KEPT) : bytes;
    const sha = hex(await crypto.subtle.digest("SHA-256", bytes));
    let archive: string | null = null;
    if (bytes.byteLength > 0) {
      await this.env.ARCHIVE.put(key, kept, { customMetadata: { sha256: sha, bytes: String(bytes.byteLength) } });
      archive = key;
    }
    const { text, truncated } = cut(bytes, OUTPUT_TO_OFFICE);
    return { text, truncated, bytes: bytes.byteLength, sha256: sha, archive_key: archive };
  }

  async #note(event: string, detail: Record<string, unknown>): Promise<void> {
    const time = new Date().toISOString();
    console.log({ event, ...detail });
    await this.env.ARCHIVE.put(`events/${NAME}/${time.slice(0, 10)}/${time}-${crypto.randomUUID()}.json`,
      JSON.stringify({ time, event, ...detail }));
  }
}

// --- the office's API ---

function timingSafeEqual(a: string, b: string): boolean {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  if (x.byteLength !== y.byteLength) return false;
  return crypto.subtle.timingSafeEqual(x, y);
}

function bad(message: string, status = 400): Response {
  return Response.json({ error: message }, { status });
}

export default {
  async fetch(request, env): Promise<Response> {
    const url = new URL(request.url);
    const auth = request.headers.get("Authorization") ?? "";
    if (!env.OFFICE_TOKEN || !timingSafeEqual(auth, `Bearer ${env.OFFICE_TOKEN}`)) return bad("unauthorized", 401);
    const computer = env.COMPUTER.getByName(NAME);
    try {
      if (request.method === "GET" && url.pathname === "/status") return Response.json(await computer.status());
      if (request.method !== "POST") return bad("method not allowed", 405);
      const body: any = await request.json().catch(() => ({}));
      const expect = typeof body.expect === "string" && /^[0-9a-f]{64}$/.test(body.expect) ? body.expect : null;
      switch (url.pathname) {
        case "/run": {
          if (!validStepKey(body.step_key)) return bad("step_key must be 64 lowercase hex characters");
          if (typeof body.command !== "string" || body.command.length === 0 || body.command.length > 20_000) {
            return bad("command must be 1 to 20000 characters");
          }
          const t = Math.min(Math.max(Number(body.timeout_s ?? 300) || 300, 1), MAX_STEP_TIMEOUT_S);
          return Response.json(await computer.step(body.step_key, body.command, t, expect));
        }
        case "/files/write": {
          if (!validStepKey(body.step_key)) return bad("step_key must be 64 lowercase hex characters");
          const path = workspacePath(body.path);
          if (typeof body.content !== "string" || body.content.length > 2 * 1024 * 1024) {
            return bad("content must be text of at most 2 MiB");
          }
          const command = `install -D -m 0644 /tmp/step/upload-${body.step_key} ${shellQuote(path)} && rm -f /tmp/step/upload-${body.step_key}`;
          return Response.json(await computer.step(body.step_key, command, 60, expect, { path, content: body.content }));
        }
        case "/files/read": {
          const max = Math.min(Math.max(Number(body.max_bytes ?? 65536) || 65536, 1), 1024 * 1024);
          return Response.json(await computer.readFile(workspacePath(body.path), max));
        }
        case "/files/list":
          return Response.json(await computer.listFiles(workspacePath(body.path ?? "/workspace")));
        case "/checkpoint":
          return Response.json(await computer.checkpoint());
        case "/stop":
          return Response.json(await computer.stop());
        case "/token/revoke":
          return Response.json(await computer.revokeToken());
      }
      return bad("not found", 404);
    } catch (e) {
      console.error({ event: "request failed", path: url.pathname, error: e instanceof Error ? e.stack : String(e) });
      return bad(e instanceof Error ? e.message : String(e), 500);
    }
  },
} satisfies ExportedHandler<Env>;
