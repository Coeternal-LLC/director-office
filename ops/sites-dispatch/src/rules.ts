// Pure rules shared by the dispatcher and the outbound Worker, testable with plain Node.

/**
 * The user Worker that serves a hostname: lowercase, a leading "www." dropped, dots as "--".
 * shop.example.com -> shop--example--com. The Manager names its Workers in the sites namespace
 * this way; no routing table to edit, and none the Manager could rewrite.
 */
export function siteName(hostname: string): string | null {
  let h = hostname.toLowerCase().replace(/\.+$/, "");
  if (h.startsWith("www.")) h = h.slice(4);
  if (!/^[a-z0-9.-]+$/.test(h) || h.includes("--")) return null;
  const name = h.replaceAll(".", "--");
  return name.length >= 1 && name.length <= 63 ? name : null;
}

export interface Disabled {
  all: boolean;
  sites: string[];
}

export function isDisabled(d: Disabled, site: string): boolean {
  return d.all || d.sites.includes(site);
}

/** "*" matches any run of characters. */
export function matches(pattern: string, host: string): boolean {
  const source = pattern
    .toLowerCase()
    .split("*")
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${source}$`).test(host.toLowerCase().replace(/\.+$/, ""));
}

export function parseAllow(raw: string | undefined): string[] {
  if (raw === undefined || raw.trim() === "") return [];
  const list: unknown = JSON.parse(raw);
  if (!Array.isArray(list) || !list.every((p) => typeof p === "string" && /^[a-z0-9*.-]{1,253}$/.test(p))) {
    throw new Error("EGRESS_ALLOW must be a JSON list of lowercase host patterns");
  }
  return list as string[];
}
