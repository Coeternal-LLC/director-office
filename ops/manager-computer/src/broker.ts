// Withdrawal only, for legacy deployments. No issuance or credential injection.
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

export async function revoke(env: BrokerEnv, id: string): Promise<void> {
  const account = env.SITES_ACCOUNT_ID ?? "";
  if (!env.BROKER_TOKEN || !/^[a-f0-9]{32}$/.test(account) || !/^[a-f0-9]{32}$/.test(id)) throw new Error("check legacy token");
  const res = await fetch(API + `/accounts/${account}/tokens/${id}`, {
    method: "DELETE", redirect: "manual",
    headers: { Authorization: `Bearer ${env.BROKER_TOKEN}` },
  });
  const json: any = await res.json().catch(() => ({}));
  if (!res.ok || json.success !== true || json.result?.id !== id) throw new Error("withdrawal unconfirmed");
}
