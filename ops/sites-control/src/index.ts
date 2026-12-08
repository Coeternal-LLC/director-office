// sites-control: the Director's switches for the company's sites, and the archive for what those
// sites send out. Deployed to Coeternal Core, so the Manager (whose token reaches only Sites)
// cannot change either.
//
//   GET  /disabled   public: {all, sites, updated_at}; the dispatcher reads it
//   POST /disabled   office only: {site, disabled} or {all, disabled}
//   POST /egress     sites-outbound only: one request record, stored in the archive
//
// The office carries out the Director's disable_site, enable_site and freeze acts by calling
// POST /disabled; until decision forms land, Rachel or the office's operator can.

import { applyChange, type Change, emptyState, type State, validRecord } from "./state.ts";

interface Env {
  CONTROL: KVNamespace;
  ARCHIVE: R2Bucket;
  OFFICE_TOKEN?: string;
  SITES_LOG_TOKEN?: string;
}

function equal(a: string, b: string): boolean {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  return x.byteLength === y.byteLength && crypto.subtle.timingSafeEqual(x, y);
}

function authorized(request: Request, token: string | undefined): boolean {
  return Boolean(token) && equal(request.headers.get("Authorization") ?? "", `Bearer ${token}`);
}

async function load(env: Env): Promise<State> {
  return (await env.CONTROL.get<State>("disabled", "json")) ?? emptyState();
}

export default {
  async fetch(request, env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/disabled" && request.method === "GET") {
      return Response.json(await load(env), { headers: { "Cache-Control": "no-store" } });
    }
    if (url.pathname === "/disabled" && request.method === "POST") {
      if (!authorized(request, env.OFFICE_TOKEN)) return Response.json({ error: "unauthorized" }, { status: 401 });
      let next: State;
      try {
        next = applyChange(await load(env), (await request.json()) as Change, new Date());
      } catch (e) {
        return Response.json({ error: String(e instanceof Error ? e.message : e) }, { status: 400 });
      }
      await env.CONTROL.put("disabled", JSON.stringify(next));
      await env.ARCHIVE.put(`events/sites/${next.updated_at.slice(0, 10)}/${next.updated_at}-${crypto.randomUUID()}.json`,
        JSON.stringify({ event: "sites switch changed", state: next }));
      return Response.json(next);
    }
    if (url.pathname === "/egress" && request.method === "POST") {
      if (!authorized(request, env.SITES_LOG_TOKEN)) return Response.json({ error: "unauthorized" }, { status: 401 });
      const text = await request.text();
      if (text.length > 16 * 1024) return Response.json({ error: "record too large" }, { status: 413 });
      let record: unknown;
      try {
        record = JSON.parse(text);
      } catch {
        return Response.json({ error: "not JSON" }, { status: 400 });
      }
      if (!validRecord(record)) return Response.json({ error: "not an egress record" }, { status: 400 });
      const r = record as { site: string; time: string };
      await env.ARCHIVE.put(`sites-egress/${r.site}/${r.time.slice(0, 10)}/${r.time}-${crypto.randomUUID()}.json`, text,
        { httpMetadata: { contentType: "application/json" } });
      return new Response(null, { status: 204 });
    }
    return Response.json({ error: "not found" }, { status: 404 });
  },
} satisfies ExportedHandler<Env>;
