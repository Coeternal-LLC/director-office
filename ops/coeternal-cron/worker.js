// coeternal-cron: starts Coeternal's GitHub workflows on a clock, because GitHub's own
// schedules for these repos fire only a few times a day.
//
// It acts as the GitHub App "coeternal-cron" (owned by the Coeternal-LLC org, installed only on
// company-log, permission Actions: read and write). Each run it signs a short JWT with the
// app's private key, swaps it for a one-hour installation token, and uses that to start the
// workflows. The token can only start workflows; it cannot push code or read secrets. Every run
// it starts shows up in that repo's Actions history.
//
// Secret GH_APP_PRIVATE_KEY: the app's .pem exactly as GitHub downloads it (PKCS#1, "BEGIN RSA
// PRIVATE KEY"), or PKCS#8 ("BEGIN PRIVATE KEY"). Never stored in the repo.
const APP_ID = "6088555";
const ORG = "Coeternal-LLC";
const TARGETS = [
  { repo: "Coeternal-LLC/company-log", workflow: "mirror.yml" },
  { repo: "Coeternal-LLC/company-log", workflow: "chain.yml" },
  { repo: "Coeternal-LLC/company-log", workflow: "health.yml" },
];
const GH_HEADERS = {
  Accept: "application/vnd.github+json",
  "X-GitHub-Api-Version": "2022-11-28",
  "User-Agent": "coeternal-cron",
};

const b64url = (bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

// DER length and TLV encoding, enough to wrap a PKCS#1 RSA key as PKCS#8 for WebCrypto.
function derLen(n) {
  if (n < 0x80) return [n];
  const out = [];
  while (n > 0) { out.unshift(n & 0xff); n >>= 8; }
  return [0x80 | out.length, ...out];
}
const tlv = (tag, body) => [tag, ...derLen(body.length), ...body];

export function pemToPkcs8(pem) {
  const pkcs1 = /BEGIN RSA PRIVATE KEY/.test(pem);
  const der = Uint8Array.from(atob(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "")), (c) => c.charCodeAt(0));
  if (!pkcs1) return der;
  const rsaAlg = tlv(0x30, [...tlv(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]), 0x05, 0x00]);
  return new Uint8Array(tlv(0x30, [0x02, 0x01, 0x00, ...rsaAlg, ...tlv(0x04, [...der])]));
}

export async function appJWT(pem, now = Math.floor(Date.now() / 1000)) {
  const key = await crypto.subtle.importKey("pkcs8", pemToPkcs8(pem), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const enc = (o) => b64url(new TextEncoder().encode(JSON.stringify(o)));
  // iat 60s in the past for clock drift; GitHub allows at most 10 minutes.
  const unsigned = enc({ alg: "RS256", typ: "JWT" }) + "." + enc({ iat: now - 60, exp: now + 540, iss: APP_ID });
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  return unsigned + "." + b64url(sig);
}

async function installationToken(pem) {
  const jwt = await appJWT(pem);
  const auth = { ...GH_HEADERS, Authorization: `Bearer ${jwt}` };
  const inst = await fetch(`https://api.github.com/orgs/${ORG}/installation`, { headers: auth });
  if (!inst.ok) throw new Error(`installation lookup: ${inst.status} ${(await inst.text()).slice(0, 300)}`);
  const { id } = await inst.json();
  const tok = await fetch(`https://api.github.com/app/installations/${id}/access_tokens`, { method: "POST", headers: auth });
  if (!tok.ok) throw new Error(`installation token: ${tok.status} ${(await tok.text()).slice(0, 300)}`);
  return (await tok.json()).token;
}

async function dispatch(token, t) {
  const r = await fetch(`https://api.github.com/repos/${t.repo}/actions/workflows/${t.workflow}/dispatches`, {
    method: "POST",
    headers: { ...GH_HEADERS, Authorization: `Bearer ${token}` },
    body: JSON.stringify({ ref: "main" }),
  });
  return { target: `${t.repo}/${t.workflow}`, status: r.status, body: r.status === 204 ? "" : (await r.text()).slice(0, 300) };
}

export default {
  async scheduled(controller, env, ctx) {
    if (!env.GH_APP_PRIVATE_KEY) {
      console.log(JSON.stringify({ error: "GH_APP_PRIVATE_KEY not set" }));
      return;
    }
    const token = await installationToken(env.GH_APP_PRIVATE_KEY);
    const results = await Promise.all(TARGETS.map((t) => dispatch(token, t)));
    console.log(JSON.stringify({ cron: controller.cron, app: APP_ID, results }));
    if (results.some((x) => x.status !== 204)) throw new Error("dispatch failed: " + JSON.stringify(results));
  },
  async fetch() {
    return new Response("coeternal-cron: starts the company-log mirror, chain watcher and health check every 10 minutes\n");
  },
};
