// Every HTTP request on port 80 and HTTPS request on port 443 that leaves the sandbox reaches this
// entrypoint (TLS is intercepted with a per-container CA). It decides, adds credentials for the
// Cloudflare API, and records the request in the archive bucket: method, host, path, a hash of
// the query, status, and the size and SHA-256 of both bodies. Headers are not recorded, so no
// credential reaches the record.

import { WorkerEntrypoint } from "cloudflare:workers";

import type { Computer } from "./index.ts";
import { changes, decide, parseAllow } from "./rules.ts";

export interface EgressEnv {
  COMPUTER: DurableObjectNamespace<Computer>;
  ARCHIVE: R2Bucket;
  EGRESS_ALLOW?: string;
}

export interface EgressProps {
  name: string;
}

/** Counts bytes and hashes a stream as it passes through. */
function measure(): { stream: TransformStream<Uint8Array, Uint8Array>; done: Promise<{ bytes: number; sha256: string }> } {
  const digest = new crypto.DigestStream("SHA-256");
  const writer = digest.getWriter();
  let bytes = 0;
  const stream = new TransformStream<Uint8Array, Uint8Array>({
    async transform(chunk, controller) {
      bytes += chunk.byteLength;
      await writer.write(chunk);
      controller.enqueue(chunk);
    },
    async flush() {
      await writer.close();
    },
  });
  const done = digest.digest.then((d) => ({ bytes, sha256: hex(d) }));
  return { stream, done };
}

export function hex(buf: ArrayBuffer): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256(text: string): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

export class Egress extends WorkerEntrypoint<EgressEnv, EgressProps> {
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const computer = this.env.COMPUTER.getByName(this.ctx.props.name);
    const step = await computer.currentStep();
    const time = new Date().toISOString();
    const decision = decide(parseAllow(this.env.EGRESS_ALLOW), url, request.method);
    const record: Record<string, unknown> = {
      time, sandbox: this.ctx.props.name, step_key: step, method: request.method, scheme: url.protocol.replace(":", ""),
      host: url.hostname, path: url.pathname, query_sha256: url.search ? await sha256(url.search) : null,
      decision: decision.action,
    };

    let response: Response;
    let reqDone: Promise<{ bytes: number; sha256: string }> | null = null;
    if (decision.action === "deny") {
      record.reason = decision.reason;
      response = new Response(`refused by the office's egress proxy: ${decision.reason}\n`, { status: 403 });
    } else {
      const headers = new Headers(request.headers);
      if (decision.action === "cloudflare") {
        const token = await computer.managerToken();
        if (token === null) {
          record.reason = "no Manager token: the broker is not configured or issuance failed";
          response = new Response(`${record.reason}\n`, { status: 503 });
          return this.#finish(record, response, null, step);
        }
        // Whatever the sandbox sent is replaced; it never holds a real credential.
        headers.delete("X-Auth-Key");
        headers.delete("X-Auth-Email");
        headers.set("Authorization", `Bearer ${token}`);
        if (changes(request.method, url.pathname)) {
          await computer.noteChange(step, `${request.method} ${url.pathname.replace(/^\/client\/v4/, "")}`);
        }
      }
      let body: ReadableStream | null = null;
      if (request.body !== null) {
        const m = measure();
        body = request.body.pipeThrough(m.stream);
        reqDone = m.done;
      }
      try {
        response = await fetch(new Request(request.url, { method: request.method, headers, body, redirect: "manual" }));
      } catch (e) {
        record.error = String(e);
        response = new Response("upstream fetch failed\n", { status: 502 });
      }
    }
    return this.#finish(record, response, reqDone, step);
  }

  #finish(record: Record<string, unknown>, response: Response, reqDone: Promise<{ bytes: number; sha256: string }> | null,
    step: string | null): Response {
    record.status = response.status;
    let out = response;
    let resDone: Promise<{ bytes: number; sha256: string }> | null = null;
    if (response.body !== null) {
      const m = measure();
      out = new Response(response.body.pipeThrough(m.stream), response);
      resDone = m.done;
    }
    const computer = this.env.COMPUTER.getByName(this.ctx.props.name);
    this.ctx.waitUntil((async () => {
      record.request_body = reqDone ? await reqDone.catch((e) => ({ error: String(e) })) : null;
      record.response_body = resDone ? await resDone.catch((e) => ({ error: String(e) })) : null;
      const key = `egress/${record.sandbox}/${String(record.time).slice(0, 10)}/${record.time}-${crypto.randomUUID()}.json`;
      await this.env.ARCHIVE.put(key, JSON.stringify(record), { httpMetadata: { contentType: "application/json" } });
      await computer.countEgress(step, record.decision === "deny");
    })());
    return out;
  }
}
