// Pure state changes for sites-control, testable with plain Node.

export interface State {
  all: boolean;
  sites: string[];
  updated_at: string;
}

export type Change = { site?: unknown; all?: unknown; disabled?: unknown };

export function emptyState(): State {
  return { all: false, sites: [], updated_at: new Date(0).toISOString() };
}

const SITE = /^[a-z0-9-]{1,63}$/;

/** Applies {site, disabled} or {all, disabled}; anything else throws. */
export function applyChange(state: State, change: Change, now: Date): State {
  if (typeof change !== "object" || change === null || typeof change.disabled !== "boolean") {
    throw new Error("send {site, disabled} or {all: true, disabled}");
  }
  const sites = new Set(state.sites);
  let all = state.all;
  if (change.all === true && change.site === undefined) {
    all = change.disabled;
  } else if (typeof change.site === "string" && SITE.test(change.site) && change.all === undefined) {
    if (change.disabled) sites.add(change.site);
    else sites.delete(change.site);
  } else {
    throw new Error("send {site, disabled} or {all: true, disabled}; site is a Worker name like shop--example--com");
  }
  return { all, sites: [...sites].sort(), updated_at: now.toISOString() };
}

/** A record from sites-outbound: the fields the archive keys on, and nothing that looks like a header dump. */
export function validRecord(r: unknown): boolean {
  if (typeof r !== "object" || r === null) return false;
  const x = r as Record<string, unknown>;
  return typeof x.site === "string" && SITE.test(x.site) && typeof x.time === "string" && !Number.isNaN(Date.parse(x.time))
    && typeof x.host === "string" && !("headers" in x);
}
