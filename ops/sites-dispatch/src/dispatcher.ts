// sites-dispatcher: every request to a company site in Coeternal Sites arrives here (route */* on
// each zone) and is handed to the user Worker for its hostname in the "sites" dispatch namespace.
// The Director's switches live in Coeternal Core (sites-control), out of the Manager's reach:
// a disabled site, or all sites during a freeze, get a maintenance page; nothing is deleted.

import { type Disabled, isDisabled, siteName } from "./rules.ts";

interface Env {
  SITES: DispatchNamespace;
  CONTROL_URL: string;
}

const CACHE_SECONDS = 30;

async function disabled(env: Env, ctx: ExecutionContext): Promise<Disabled> {
  const url = new URL("/disabled", env.CONTROL_URL).toString();
  const cache = caches.default;
  const hit = await cache.match(url);
  if (hit) return hit.json();
  try {
    const res = await fetch(url, { cf: { cacheTtl: 0 } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body: Disabled = await res.json();
    ctx.waitUntil(cache.put(url, new Response(JSON.stringify(body), {
      headers: { "Cache-Control": `max-age=${CACHE_SECONDS}`, "Content-Type": "application/json" } })));
    return body;
  } catch (e) {
    // Fail closed: if the Director's switches can't be read, nothing is served.
    console.error({ event: "control unreachable", error: String(e) });
    return { all: true, sites: [] };
  }
}

function page(status: number, text: string): Response {
  return new Response(`<!doctype html><meta charset="utf-8"><title>${text}</title><p>${text}</p>\n`, {
    status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}

export default {
  async fetch(request, env, ctx): Promise<Response> {
    const host = new URL(request.url).hostname;
    const site = siteName(host);
    if (site === null) return page(404, "No such site");
    if (isDisabled(await disabled(env, ctx), site)) return page(503, "This site is paused");
    let worker: Fetcher;
    try {
      worker = env.SITES.get(site, {}, { outbound: { site } });
    } catch {
      return page(404, "No such site");
    }
    try {
      return await worker.fetch(request);
    } catch (e) {
      if (String(e).includes("Worker not found")) return page(404, "No such site");
      console.error({ event: "site failed", site, error: String(e) });
      return page(502, "This site failed to answer");
    }
  },
} satisfies ExportedHandler<Env>;
