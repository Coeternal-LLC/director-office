// manager-computer: the Manager's sandbox, deployed in Coeternal Core. The office drives it; the
// Manager never calls it directly. See README.md.
//
//   POST /run          {step_key, command, timeout_s?, expect?}   one logged step
//   POST /files/write  {step_key, path, content, expect?}          a step that writes one file
//   POST /result       {step_key}                                    stored result only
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
import { Egress, type EgressEnv, type EgressProps, hex, sha256 } from "./egress.ts";
import { cut, validStepKey, workspacePath } from "./rules.ts";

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
  HOME: "/home/node", PATH: "/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin",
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
  #busy = false;

  constructor(ctx: State, env: Env) {
    super(ctx, env);
    if (ctx.container === undefined) throw new Error("Container attachment is unavailable");
    this.#container = ctx.container;
    this.#exports = ctx.exports;
    this.#files = new Files(this.#container);
    this.#backups = new DirectoryBackup(this.#container, ctx.exports.DirectoryBackupGateway,
      { binding: "ARCHIVE", prefix: "workspace/" });
    // Quarantine an interrupted step before accepting more work.
    void ctx.blockConcurrencyWhile(async () => {
      if (this.currentStep() !== null) {
        if (this.#container.running) await this.#container.destroy();
        this.ctx.storage.kv.delete("step");
      }
      if (this.#container.running) await this.#container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);
    });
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

  #egress(step: string) {
    return this.#get<{ requests: number; denied: number; completed: number }>(`egress:${step}`) ??
      { requests: 0, denied: 0, completed: 0 };
  }

  countEgress(step: string, event: "fetch" | "deny" | "completed"): boolean {
    const c = this.#egress(step);
    if (event === "completed") c.completed++;
    else {
      if (this.currentStep() !== step) return false;
      c.requests++;
      if (event === "deny") c.denied++;
    }
    this.#put(`egress:${step}`, c);
    return true;
  }

  // Preserve withdrawal for old tokens. No new tokens are issued here.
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
    if (this.#busy) throw new Error("workspace busy");
    this.#busy = true;
    try {
      const digest = await sha256(JSON.stringify([command, timeoutS, upload ?? null]));
      const started = this.#get<string>(`started:${stepKey}`);
      if (started !== undefined && started !== digest) throw new Error("step key conflict");
      const done = this.#get<unknown>(`result:${stepKey}`);
      if (done !== undefined) return { ...(done as object), replayed: true };
      if (started !== undefined) return { step_key: stepKey, interrupted: true };
      this.#put(`started:${stepKey}`, digest);
      this.#put("step", stepKey);
      const cold = await this.#ensureRunning();
      if (upload !== undefined) await this.#files.writeFile("/run/office-step/upload", upload.content);
      const abort = new AbortController();
      const timer = setTimeout(() => abort.abort(), (timeoutS + 60) * 1_000);
      let summary: any;
      try {
        const proc = await this.#container.exec(["/usr/local/bin/step"], {
          cwd: "/workspace", signal: abort.signal,
          env: { ...STEP_ENV, CLOUDFLARE_ACCOUNT_ID: this.env.SITES_ACCOUNT_ID ?? "",
            STEP_KEY: stepKey, STEP_UPLOAD: upload?.path ?? "", STEP_COMMAND: command, STEP_TIMEOUT_S: String(timeoutS), STEP_EXPECT: expect ?? "" },
        });
        const out = await proc.output();
        const text = new TextDecoder().decode(out.stdout);
        try {
          summary = JSON.parse(text);
          if (out.exitCode !== 0 || summary.step_key !== stepKey || summary.command_uid !== 1000) throw new Error("invalid step report");
        } catch {
          throw new Error("step report unavailable");
        }
      } finally {
        clearTimeout(timer);
      }
      const stdout = await this.#collect("/run/office-step/stdout", `outputs/${NAME}/${stepKey}/stdout`);
      const stderr = await this.#collect("/run/office-step/stderr", `outputs/${NAME}/${stepKey}/stderr`);
      let backup: DirectoryBackupRecord | null = null;
      const last = this.#get<DirectoryBackupRecord>("backup");
      if (summary.workspace.continuity === true && (last === undefined || summary.workspace.after !== summary.workspace.before)) {
        backup = await this.#backup(stepKey);
      }
      const egress = this.#egress(stepKey);
      const result = {
        ...summary, stdout, stderr, cold_start: cold,
        backup: backup && { id: backup.id, sha256: backup.sha256, size: backup.size },
        egress, egress_incomplete: egress.requests !== egress.completed,
        cloudflare_changes: this.#get(`changes:${stepKey}`) ?? { calls: [], count: 0 },
        cloudflare_token: null,
      };
      this.#put(`result:${stepKey}`, result);
      return result;
    } catch (err) {
      if (this.currentStep() === stepKey && this.#container.running) await this.#container.destroy();
      throw err;
    } finally {
      this.ctx.storage.kv.delete("step");
      this.#busy = false;
    }
  }

  result(stepKey: string): unknown {
    return this.#get(`result:${stepKey}`) ?? null;
  }

  async inspect(mode: "read" | "list", path: string, max = 65536): Promise<unknown> {
    if (this.#busy) throw new Error("workspace busy");
    this.#busy = true;
    try {
      await this.#ensureRunning();
      const proc = await this.#container.exec(["/usr/bin/setpriv", "--reuid=1000", "--regid=1000", "--clear-groups",
        "--no-new-privs", "--bounding-set=-all", "--", "/usr/local/bin/step", mode, path, String(max)], {
        cwd: "/workspace", env: STEP_ENV,
      });
      const result = await proc.output();
      if (result.exitCode !== 0) throw new Error("workspace file unavailable");
      return JSON.parse(new TextDecoder().decode(result.stdout));
    } finally {
      this.#busy = false;
    }
  }

  async checkpoint(): Promise<unknown> {
    if (this.#busy) throw new Error("workspace busy");
    this.#busy = true;
    try {
      if (!this.#container.running) return { backup: this.#get("backup") ?? null, note: "the sandbox is stopped; nothing changed since" };
      const b = await this.#backup("checkpoint");
      return { backup: { id: b.id, sha256: b.sha256, size: b.size } };
    } finally { this.#busy = false; }
  }

  async stop(): Promise<unknown> {
    if (this.#busy) throw new Error("workspace busy");
    this.#busy = true;
    try {
      let backup: unknown = null;
      if (this.#container.running) {
        const b = await this.#backup("stop");
        backup = { id: b.id, sha256: b.sha256, size: b.size };
        await this.#container.destroy();
      }
      const revoked = await this.revokeToken().catch(() => ({ error: "unconfirmed" }));
      return { stopped: true, backup, revoked };
    } finally { this.#busy = false; }
  }

  status(): unknown {
    return {
      running: this.#container.running,
      backup: this.#get("backup") ?? null,
      cloudflare_token: broker.describe(this.#get<broker.IssuedToken>("token")),
      broker_configured: false,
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
    const bytes = new Uint8Array(await (await this.#files.readFile(path)).arrayBuffer());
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
      if (body.expect != null && !validStepKey(body.expect)) return bad("invalid expected hash");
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
          const command = "";
          return Response.json(await computer.step(body.step_key, command, 60, expect, { path, content: body.content }));
        }
        case "/result": {
          if (!validStepKey(body.step_key) || Object.keys(body).length !== 1) return bad("invalid report request");
          const result = await computer.result(body.step_key);
          return result === null ? bad("step report unavailable",404) : Response.json(result);
        }
        case "/files/read": {
          const max = Math.min(Math.max(Number(body.max_bytes ?? 65536) || 65536, 1), 1024 * 1024);
          return Response.json(await computer.inspect("read", workspacePath(body.path), max));
        }
        case "/files/list":
          return Response.json(await computer.inspect("list", workspacePath(body.path ?? "/workspace")));
        case "/checkpoint":
          return Response.json(await computer.checkpoint());
        case "/stop":
          return Response.json(await computer.stop());
        case "/token/revoke":
          return Response.json(await computer.revokeToken());
      }
      return bad("not found", 404);
    } catch (e) {
      return bad("workspace operation failed", 500);
    }
  },
} satisfies ExportedHandler<Env>;
