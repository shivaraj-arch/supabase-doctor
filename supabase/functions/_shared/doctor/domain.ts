// Domain scan: fetch a site's HTML + same-origin JS bundles, find Supabase project refs and keys
// shipped to the browser, check security headers, and (only for refs the user owns) measure what
// the public anon key can read. Read-only: HEAD/GET requests only, RPC functions are listed, never called.

import type { DomainReport, Finding, KeyFinding, TableExposure } from "./types.ts";

const MAX_BYTES = 3 * 1024 * 1024;
const TIMEOUT_MS = 10_000;
const MAX_SCRIPTS = 25;
const MAX_TABLES = 40;
const SENSITIVE = /(user|profile|account|customer|email|phone|contact|token|secret|password|payment|order|invoice|address|device|session|message|call)/i;

export interface DomainOptions {
  ownedRefs?: string[];
  /** Table names to probe when the OpenAPI schema isn't readable (publishable keys can't read it). */
  candidateTables?: string[];
  fetchImpl?: typeof fetch;
}

// Hosting fingerprints for a DNS record that points at a provider with no site behind it.
const DANGLING = [
  { provider: "GitHub Pages", re: /There isn't a GitHub Pages site here/i },
  { provider: "Netlify", re: /Not Found - Request ID:/i },
  { provider: "Vercel", re: /DEPLOYMENT_NOT_FOUND/i },
  { provider: "Heroku", re: /no-such-app|There's nothing here, yet/i },
  { provider: "Fastly", re: /Fastly error: unknown domain/i },
];

async function danglingCheck(host: string, f: typeof fetch): Promise<Finding | null> {
  try {
    const { res, text } = await fetchText(`http://${host}/`, f, 0);
    if (res.status !== 404) return null;
    const hit = DANGLING.find((d) => d.re.test(text));
    if (!hit) return null;
    return {
      id: `domain-${host}-dangling`, category: "security", severity: "high",
      title: `${host} points at ${hit.provider} but no site claims it`,
      summary: `The DNS record still routes to ${hit.provider}, but no project there serves this hostname. Someone else may be able to claim it and serve their own content (phishing, cookie theft) under your domain. Either remove the DNS record or attach the domain to your site, and verify the domain with the provider so nobody else can claim it.`,
      evidence: [{ host, provider: hit.provider, status: res.status }],
      fixKind: "steps",
      fix: `Remove the DNS record for ${host}, or set it as the custom domain of the intended ${hit.provider} site.\nVerify the apex domain in the provider's account settings to block takeovers.`,
    };
  } catch {
    return null;
  }
}

/** Reject URLs that point at loopback, private, link-local or metadata addresses (SSRF guard). */
export function assertPublicUrl(raw: string): URL {
  const u = new URL(raw);
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("only http(s) URLs are allowed");
  if (u.username || u.password) throw new Error("credentials in URL are not allowed");
  if (u.port && !["80", "443", ""].includes(u.port)) throw new Error("non-standard ports are not allowed");
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!h.includes(".") || h === "localhost" || /\.(localhost|local|internal|lan|home|arpa)$/.test(h)) throw new Error("private hostname");
  if (h === "metadata.google.internal") throw new Error("metadata host");
  const v4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224) throw new Error("private address");
  }
  if (h.includes(":")) throw new Error("IPv6 literals are not allowed");
  return u;
}

async function fetchText(url: string, f: typeof fetch, hops = 4): Promise<{ res: Response; text: string; finalUrl: string }> {
  let current = assertPublicUrl(url).toString();
  for (let i = 0; i <= hops; i++) {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), TIMEOUT_MS);
    try {
      const res = await f(current, { redirect: "manual", signal: ctl.signal, headers: { "user-agent": "supabase-doctor/0.1 (+https://github.com/shivaraj-arch/supabase-doctor)" } });
      if (res.status >= 300 && res.status < 400 && res.headers.get("location")) {
        current = assertPublicUrl(new URL(res.headers.get("location")!, current).toString()).toString();
        await res.body?.cancel();
        continue;
      }
      const reader = res.body?.getReader();
      let size = 0;
      const chunks: Uint8Array[] = [];
      if (reader) {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > MAX_BYTES) { await reader.cancel(); break; }
          chunks.push(value);
        }
      }
      const buf = new Uint8Array(chunks.reduce((a, c) => a + c.byteLength, 0));
      let o = 0;
      for (const c of chunks) { buf.set(c, o); o += c.byteLength; }
      return { res, text: new TextDecoder().decode(buf), finalUrl: current };
    } finally {
      clearTimeout(t);
    }
  }
  throw new Error("too many redirects");
}

function b64urlJson(part: string): Record<string, unknown> | null {
  try {
    const s = part.replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(s + "=".repeat((4 - (s.length % 4)) % 4)));
  } catch {
    return null;
  }
}

const mask = (k: string) => (k.length <= 16 ? "****" : `${k.slice(0, 10)}…${k.slice(-4)}`);

export function extractSecrets(text: string, where: string): { refs: Set<string>; keys: { key: string; info: KeyFinding }[] } {
  const refs = new Set<string>();
  for (const m of text.matchAll(/\b([a-z0-9]{20})\.supabase\.(co|in)\b/g)) refs.add(m[1]);
  const keys: { key: string; info: KeyFinding }[] = [];
  for (const m of text.matchAll(/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g)) {
    const payload = b64urlJson(m[0].split(".")[1]);
    if (!payload || payload.iss !== "supabase" && !payload.role) continue;
    const ref = typeof payload.ref === "string" ? payload.ref : undefined;
    if (ref) refs.add(ref);
    keys.push({ key: m[0], info: { kind: "jwt", role: String(payload.role ?? "?"), ref, masked: mask(m[0]), foundIn: where } });
  }
  for (const m of text.matchAll(/\bsb_(publishable|secret)_[A-Za-z0-9_-]{16,}/g)) {
    keys.push({ key: m[0], info: { kind: m[1] as "publishable" | "secret", masked: mask(m[0]), foundIn: where } });
  }
  return { refs, keys };
}

export async function scanDomain(input: string, opts: DomainOptions = {}): Promise<DomainReport> {
  const f = opts.fetchImpl ?? fetch;
  const url = /^https?:\/\//i.test(input) ? input : `https://${input}`;
  const report: DomainReport = { url, scriptsScanned: 0, supabaseRefs: [], keys: [], ownedRefs: [], headers: {}, findings: [] };
  const host = (() => { try { return new URL(url).hostname; } catch { return input; } })();

  let page;
  try {
    page = await fetchText(url, f);
  } catch (e) {
    report.error = (e as Error).message;
    const d = await danglingCheck(host, f);
    if (d) report.findings.push(d);
    return report;
  }
  if (page.res.status === 404) {
    const hit = DANGLING.find((d) => d.re.test(page.text));
    if (hit) {
      const d = await danglingCheck(host, f);
      if (d) report.findings.push(d);
      return report;
    }
  }
  report.finalUrl = page.finalUrl;
  report.status = page.res.status;
  const h = page.res.headers;
  report.headers = {
    "strict-transport-security": h.has("strict-transport-security"),
    "content-security-policy": h.has("content-security-policy"),
    "x-frame-options": h.has("x-frame-options") || /frame-ancestors/i.test(h.get("content-security-policy") ?? ""),
    "x-content-type-options": h.has("x-content-type-options"),
    "referrer-policy": h.has("referrer-policy"),
  };

  const refs = new Set<string>();
  const fnRefs = new Set<string>();
  const keyMap = new Map<string, { key: string; info: KeyFinding }>();
  const collect = (text: string, where: string) => {
    for (const m of text.matchAll(/functions\/v1\/([A-Za-z0-9_-]+)/g)) fnRefs.add(m[1]);
    for (const m of text.matchAll(/functions\.invoke\(\s*["'`]([A-Za-z0-9_-]+)/g)) fnRefs.add(m[1]);
    const r = extractSecrets(text, where);
    r.refs.forEach((x) => refs.add(x));
    for (const k of r.keys) if (!keyMap.has(k.key)) keyMap.set(k.key, k);
  };
  collect(page.text, "html");

  const origin = new URL(page.finalUrl).origin;
  const scripts = [...page.text.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)]
    .map((m) => { try { return new URL(m[1], page.finalUrl); } catch { return null; } })
    .filter((u): u is URL => !!u && u.origin === origin)
    .slice(0, MAX_SCRIPTS);
  for (const s of scripts) {
    try {
      const js = await fetchText(s.toString(), f, 2);
      report.scriptsScanned++;
      collect(js.text, s.pathname);
    } catch { /* skip unreachable bundle */ }
  }

  report.supabaseRefs = [...refs];
  report.functionRefs = [...fnRefs];
  report.keys = [...keyMap.values()].map((k) => k.info);
  const owned = new Set(opts.ownedRefs ?? []);
  report.ownedRefs = report.supabaseRefs.filter((r) => owned.has(r));
  const add = (x: Omit<Finding, "id"> & { id: string }) => report.findings.push({ ...x, id: `domain-${host}-${x.id}` });

  const secretKeys = report.keys.filter((k) => k.kind === "secret" || k.role === "service_role");
  if (secretKeys.length) {
    add({
      id: "secret-key", category: "security", severity: "critical",
      title: `${host} ships a secret / service_role key to every visitor`,
      summary: "This key bypasses Row Level Security entirely. Anyone who opens DevTools has full read/write access to your database. Rotate it now in Project Settings → API keys, then move the call server-side.",
      evidence: secretKeys.map((k) => ({ key: k.masked, role: k.role ?? k.kind, foundIn: k.foundIn })),
      fixKind: "steps", fix: "1. Rotate/revoke the key in the dashboard.\n2. Use the publishable (anon) key in the browser and do privileged work in an Edge Function.",
    });
  }
  const missing = Object.entries(report.headers).filter(([, v]) => !v).map(([k]) => k);
  if (missing.length >= 3) {
    add({
      id: "headers", category: "security", severity: "low",
      title: `${host} is missing ${missing.length} common security headers`,
      summary: "Not a Supabase issue directly, but CSP and frame protection limit the damage of an XSS bug that could steal a signed-in user's session token.",
      evidence: [{ missing: missing.join(", ") }],
    });
  }

  // Anon exposure probe: owned refs only, using the key the site itself ships.
  for (const ref of report.ownedRefs) {
    const k = [...keyMap.values()].find((x) => (x.info.kind === "jwt" && x.info.role === "anon" && (!x.info.ref || x.info.ref === ref)) || x.info.kind === "publishable");
    if (!k) continue;
    const base = `https://${ref}.supabase.co/rest/v1/`;
    const hdr = { apikey: k.key, authorization: `Bearer ${k.key}` };
    try {
      // Legacy anon JWTs can read the OpenAPI schema; publishable keys get 401, so fall back to known tables.
      let paths: string[] = [];
      const res = await f(base, { headers: { ...hdr, accept: "application/openapi+json" } });
      if (res.ok) paths = Object.keys(((await res.json()) as { paths?: Record<string, unknown> }).paths ?? {});
      else await res.body?.cancel();
      const fromSpec = paths.filter((p) => p !== "/" && !p.startsWith("/rpc/")).map((p) => p.slice(1));
      const tablesList = (fromSpec.length ? fromSpec : opts.candidateTables ?? []).slice(0, MAX_TABLES);
      const rpcs = paths.filter((p) => p.startsWith("/rpc/")).map((p) => p.slice(5));
      const tables: TableExposure[] = [];
      for (const t of tablesList) {
        const r = await f(`${base}${encodeURIComponent(t)}?select=*`, { method: "HEAD", headers: { ...hdr, prefer: "count=exact", range: "0-0" } });
        const cr = r.headers.get("content-range");
        const total = cr && cr.includes("/") ? Number(cr.split("/")[1]) : null;
        tables.push({ table: t, anonReadableRows: Number.isFinite(total) ? total : null, status: r.status });
      }
      report.exposure = { ref, tables, rpcs };
      const readable = tables.filter((t) => (t.anonReadableRows ?? 0) > 0);
      const sensitive = readable.filter((t) => SENSITIVE.test(t.table));
      if (sensitive.length) {
        add({
          id: `anon-sensitive-${ref}`, category: "security", severity: "high",
          title: `Anonymous visitors can read rows from ${sensitive.length} sensitive-looking table(s)`,
          summary: "Using only the public key from your site, these tables return rows. If that isn't intended, tighten the SELECT policy (e.g. to auth.uid() = user_id).",
          evidence: sensitive.map((t) => ({ table: t.table, rowsVisible: t.anonReadableRows })),
        });
      }
      if (readable.length) {
        add({
          id: `anon-readable-${ref}`, category: "security", severity: "info",
          title: `${readable.length} table(s) are publicly readable with the anon key`,
          summary: "Expected for public content (articles, prices, listings). Listed so you can confirm every one is intentional.",
          evidence: readable.map((t) => ({ table: t.table, rowsVisible: t.anonReadableRows })),
        });
      }
      if (rpcs.length) {
        add({
          id: `anon-rpcs-${ref}`, category: "security", severity: "info",
          title: `${rpcs.length} RPC function(s) are listed in the public API schema`,
          summary: "Each is reachable at /rest/v1/rpc/<name> with the public key, unless EXECUTE is revoked. Cross-check with the SECURITY DEFINER finding.",
          evidence: rpcs.map((r) => ({ rpc: r })),
        });
      }
    } catch (e) {
      report.error = `exposure probe failed: ${(e as Error).message}`;
    }
  }
  return report;
}
