// The Manager token broker. It holds BROKER_TOKEN, an account-owned token on Coeternal Sites
// whose only power is managing account tokens, and with it mints one short-lived Manager token
// per session from token-template.json. The Manager token's value lives only in the Durable
// Object's storage and in the Authorization header the egress proxy adds; it never enters the
// sandbox, the office, or any log.

import template from "../token-template.json";

const API = "https://api.cloudflare.com/client/v4";

export interface BrokerEnv {
  BROKER_TOKEN?: string;
  SITES_ACCOUNT_ID?: string;
  SESSION_TTL_MINUTES?: string;
}

export interface IssuedToken {
  id: string;
  value: string;
  name: string;
  issued_at: string;
  expires_on: string;
  /** What this token may do: the template's permission groups, by name, denials marked "not ". */
  permissions: string[];
}

/** What may be shown about a token: everything but its value. */
export function describe(t: IssuedToken | undefined): Omit<IssuedToken, "value"> | null {
  if (t === undefined) return null;
  const { value: _value, ...rest } = t;
  return rest;
}

interface TemplatePolicy {
  effect: "allow" | "deny";
  permission_groups: string[];
  resources: Record<string, unknown>;
}

/** Builds the token's policies: names resolved to ids, {sites_account_id} filled in. */
export function policies(groups: Map<string, string>, account: string): unknown[] {
  const out: unknown[] = [];
  const unknown: string[] = [];
  for (const p of (template as { policies: TemplatePolicy[] }).policies) {
    const ids = p.permission_groups.map((name) => {
      const id = groups.get(name);
      if (id === undefined) unknown.push(name);
      return { id };
    });
    const resources = JSON.parse(JSON.stringify(p.resources).replaceAll("{sites_account_id}", account));
    out.push({ effect: p.effect, permission_groups: ids, resources });
  }
  if (unknown.length) throw new Error(`token-template.json names unknown permission groups: ${unknown.join(", ")}`);
  return out;
}

/** The permissions the template grants, by name. */
export function permissions(): string[] {
  return (template as { policies: TemplatePolicy[] }).policies
    .flatMap((p) => p.permission_groups.map((g) => (p.effect === "deny" ? `not ${g}` : g)));
}

async function api(env: BrokerEnv, method: string, path: string, body?: unknown): Promise<any> {
  const res = await fetch(API + path, {
    method,
    headers: { Authorization: `Bearer ${env.BROKER_TOKEN}`, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json: any = await res.json().catch(() => ({}));
  if (!res.ok || json.success === false) {
    const msg = (json.errors ?? []).map((e: any) => `${e.code} ${e.message}`).join("; ");
    throw new Error(`Cloudflare API ${method} ${path}: HTTP ${res.status} ${msg}`);
  }
  return json.result;
}

export function configured(env: BrokerEnv): boolean {
  return Boolean(env.BROKER_TOKEN && env.SITES_ACCOUNT_ID);
}

export async function permissionGroups(env: BrokerEnv): Promise<Map<string, string>> {
  const list: { id: string; name: string }[] = await api(
    env, "GET", `/accounts/${env.SITES_ACCOUNT_ID}/tokens/permission_groups?per_page=1000`);
  return new Map(list.map((g) => [g.name, g.id]));
}

export async function issue(env: BrokerEnv, groups: Map<string, string>, now = new Date()): Promise<IssuedToken> {
  const ttl = Math.min(Math.max(Number(env.SESSION_TTL_MINUTES ?? "120") || 120, 10), 24 * 60);
  const expires = new Date(now.getTime() + ttl * 60_000);
  // Cloudflare takes expires_on to the second, in UTC, without milliseconds.
  const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");
  const name = `manager session ${iso(now)}`;
  const result = await api(env, "POST", `/accounts/${env.SITES_ACCOUNT_ID}/tokens`, {
    name,
    policies: policies(groups, env.SITES_ACCOUNT_ID!),
    expires_on: iso(expires),
  });
  return { id: result.id, value: result.value, name, issued_at: iso(now), expires_on: result.expires_on ?? iso(expires),
    permissions: permissions() };
}

export async function revoke(env: BrokerEnv, id: string): Promise<void> {
  try {
    await api(env, "DELETE", `/accounts/${env.SITES_ACCOUNT_ID}/tokens/${id}`);
  } catch (e) {
    // Already gone (expired and cleaned up, or deleted by hand) counts as revoked.
    if (!String(e).includes("HTTP 404")) throw e;
  }
}
