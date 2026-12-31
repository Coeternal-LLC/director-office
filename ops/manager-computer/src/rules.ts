// Pure rules for the manager's egress and file paths, kept free of Workers APIs so they can be
// tested with plain Node.

/** Provider control is available only through independent Office actions. */
export const CLOUDFLARE_API = "api.cloudflare.com";

export type Decision =
  | { action: "deny"; reason: string }
  | { action: "fetch" };

/** Decides what happens to one outgoing request from the sandbox. */
export function decide(allow: readonly string[], url: URL, method: string): Decision {
  const host = url.hostname.replace(/\.+$/, "").toLowerCase();
  if (host === CLOUDFLARE_API) return { action: "deny", reason: "use a reviewed Office action" };
  if (url.protocol !== "https:" || url.port || !["GET", "HEAD"].includes(method)) {
    return { action: "deny", reason: "only HTTPS reads on port 443" };
  }
  if (allow.some((pattern) => matches(pattern, host))) return { action: "fetch" };
  return { action: "deny", reason: `${host} is not on the egress allowlist` };
}

/** Whether a Cloudflare API call can change something. GraphQL analytics are reads sent as POST. */
export function changes(method: string, path: string): boolean {
  return !["GET", "HEAD", "OPTIONS"].includes(method.toUpperCase()) && !/\/graphql\/?$/.test(path);
}

/** "*" matches any run of characters: "*.npmjs.org" matches "registry.npmjs.org", not "npmjs.org". */
export function matches(pattern: string, host: string): boolean {
  const source = pattern
    .toLowerCase()
    .split("*")
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${source}$`).test(host);
}

/** Parses the EGRESS_ALLOW setting: a JSON list of lowercase host patterns. */
export function parseAllow(raw: string | undefined): string[] {
  if (raw === undefined || raw.trim() === "") return [];
  const list: unknown = JSON.parse(raw);
  if (!Array.isArray(list) || !list.every((p) => typeof p === "string" && /^[a-z0-9*.-]{1,253}$/.test(p))) {
    throw new Error("EGRESS_ALLOW must be a JSON list of lowercase host patterns");
  }
  return list as string[];
}

/** Resolves a manager path to an absolute path inside /workspace, or throws. */
export function workspacePath(path: string): string {
  if (typeof path !== "string" || path.length === 0 || path.length > 1024 || path.includes("\0")) {
    throw new Error("path must be 1 to 1024 characters with no NUL");
  }
  let raw = path;
  if (raw.startsWith("/")) {
    if (raw !== "/workspace" && !raw.startsWith("/workspace/")) {
      throw new Error("paths are inside /workspace; give a relative path or one under /workspace");
    }
    raw = raw.slice("/workspace".length);
  }
  const parts: string[] = [];
  for (const part of raw.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") throw new Error("paths cannot contain ..");
    parts.push(part);
  }
  if (parts[0] === ".record") throw new Error("/workspace/.record belongs to the office");
  return "/workspace" + (parts.length ? "/" + parts.join("/") : "");
}

/** Quotes a string for bash, single-quote style. */
export function shellQuote(s: string): string {
  return "'" + s.replace(/'/g, "'\\''") + "'";
}

/** Cuts text to at most max bytes of UTF-8, on a character boundary. */
export function cut(bytes: Uint8Array, max: number): { text: string; truncated: boolean } {
  if (bytes.byteLength <= max) return { text: new TextDecoder().decode(bytes), truncated: false };
  let end = max;
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--;
  return { text: new TextDecoder().decode(bytes.subarray(0, end)), truncated: true };
}

/** The step key is the office's intent hash: 64 lowercase hex characters. */
export function validStepKey(key: unknown): key is string {
  return typeof key === "string" && /^[0-9a-f]{64}$/.test(key);
}

// Cancellation can leave a stream digest pending forever. Only a finished
// digest and successful archive write count towards a step's completion.
export async function finishRecord(
  body: Promise<unknown>, save: (result: unknown, complete: boolean) => Promise<void>, timeoutMs=15_000,
): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeout = new Promise<never>((_, reject) => { timer = setTimeout(reject, timeoutMs); });
    const result = await Promise.race([body,timeout]).then(
      data => ({data,complete:true}),
      () => ({data:{error:"incomplete transfer"},complete:false}));
    await save(result.data, result.complete);
  } catch {
    // No completion increment. The step reports an incomplete archive.
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
