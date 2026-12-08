// sites-outbound: every fetch() a company site makes passes here. It refuses hosts not on
// EGRESS_ALLOW and sends one record per request to sites-control in Coeternal Core: site, method,
// host, path, a hash of the query, status, and the size and SHA-256 of both bodies. No headers.
//
// Not covered by Cloudflare's outbound Workers: fetches from Durable Objects and mTLS bindings.
// connect() (raw TCP) is unavailable to sites while this Worker is set.

import { matches, parseAllow } from "./rules.ts";

interface Env {
  site: string; // passed by the dispatcher
  EGRESS_ALLOW?: string;
  CONTROL_URL: string;
  SITES_LOG_TOKEN: string;
}

function hex(buf: ArrayBuffer): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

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
  return { stream, done: digest.digest.then((d) => ({ bytes, sha256: hex(d) })) };
}

export default {
  async fetch(request, env, ctx): Promise<Response> {
    const url = new URL(request.url);
    const record: Record<string, unknown> = {
      time: new Date().toISOString(), site: env.site, method: request.method, host: url.hostname, path: url.pathname,
      query_sha256: url.search ? hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(url.search))) : null,
    };
    let reqDone: Promise<unknown> | null = null;
    let response: Response;
    if (!parseAllow(env.EGRESS_ALLOW).some((p) => matches(p, url.hostname))) {
      record.decision = "deny";
      response = new Response(`refused by the company's egress rules: ${url.hostname}\n`, { status: 403 });
    } else {
      record.decision = "fetch";
      let body: ReadableStream | null = null;
      if (request.body !== null) {
        const m = measure();
        body = request.body.pipeThrough(m.stream);
        reqDone = m.done;
      }
      try {
        response = await fetch(new Request(request.url, { method: request.method, headers: request.headers, body, redirect: "manual" }));
      } catch (e) {
        record.error = String(e);
        response = new Response("upstream fetch failed\n", { status: 502 });
      }
    }
    record.status = response.status;
    let resDone: Promise<unknown> | null = null;
    if (response.body !== null) {
      const m = measure();
      response = new Response(response.body.pipeThrough(m.stream), response);
      resDone = m.done;
    }
    ctx.waitUntil((async () => {
      record.request_body = reqDone ? await reqDone.catch((e) => ({ error: String(e) })) : null;
      record.response_body = resDone ? await resDone.catch((e) => ({ error: String(e) })) : null;
      const res = await fetch(new URL("/egress", env.CONTROL_URL), {
        method: "POST", body: JSON.stringify(record),
        headers: { Authorization: `Bearer ${env.SITES_LOG_TOKEN}`, "Content-Type": "application/json" },
      }).catch((e) => ({ ok: false, status: String(e) }));
      if (!res.ok) console.error({ event: "egress record not stored", status: res.status, record });
    })());
    return response;
  },
} satisfies ExportedHandler<Env>;
