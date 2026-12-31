// Every HTTP request on port 80 and HTTPS request on port 443 that leaves the sandbox reaches this
// entrypoint (TLS is intercepted with a per-container CA). It refuses provider API requests and records the request in the archive bucket: method, host, path, a hash of
// the query, status, and the size and SHA-256 of both bodies. Headers are not recorded, so no
// credential reaches the record.

import { WorkerEntrypoint } from "cloudflare:workers";

import type { Computer } from "./index.ts";
import { decide, parseAllow, finishRecord } from "./rules.ts";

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

    // An outgoing request needs both a durable count and a start record.
    // Archive failure, lost completion or interrupted streams leave the
    // step explicitly incomplete. Denied and read-only requests send no body.
    if (step === null || !await computer.countEgress(step, decision.action))
      return new Response("no active step", { status: 403 });
    const key = `egress/${record.sandbox}/${time.slice(0, 10)}/${time}-${crypto.randomUUID()}`;
    const save = async (part: string) => {
      if (!await this.env.ARCHIVE.put(key+part, JSON.stringify(record),
          { httpMetadata: { contentType: "application/json" } })) throw new Error("archive unavailable");
    };
    try {
      await save(".start.json");
      if (await computer.currentStep() !== step) return new Response(null, { status: 403 });
    } catch { return new Response(null, { status: 503 }); }
    let response: Response;
    if (decision.action === "deny") {
      record.reason = decision.reason;
      response = new Response("refused by the office's egress proxy", { status: 403 });
    } else {
      const headers = new Headers();
      for (const h of ["Accept", "Range", "User-Agent"]) if (request.headers.has(h)) headers.set(h, request.headers.get(h)!);
      try {
        response = await fetch(new Request(request.url, { method: request.method, headers, redirect: "manual" }));
      } catch {
        record.error = "upstream fetch failed";
        response = new Response("upstream fetch failed", { status: 502 });
      }
    }
    record.status = response.status;
    record.request_body = null;
    const m = response.body ? measure() : null;
    const out = m ? new Response(response.body!.pipeThrough(m.stream), response) : response;
    this.ctx.waitUntil(finishRecord(m?.done ?? Promise.resolve(null), async (result, complete) => {
      record.response_body = result;
      await save(".json");
      if (complete) await computer.countEgress(step, "completed");
    }));
    return out;
  }
}
