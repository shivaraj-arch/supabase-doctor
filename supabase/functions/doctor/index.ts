// Supabase Doctor edge function: Supabase OAuth ("Connect Supabase") + scan API for the web page.
//
// Routes (all under /functions/v1/doctor):
//   GET  /login?return=<page url>   → redirect to Supabase OAuth (PKCE + state in an encrypted cookie)
//   GET  /callback                  → exchange code, redirect back to <page>#session=<encrypted blob>
//   GET  /api/projects              → projects the user granted
//   POST /api/scan {ref, domains[]} → run the read-only check-up, return report JSON
//
// The browser holds the tokens only as an AES-GCM blob it can't read; nothing is stored server-side.
// Env: DOCTOR_CLIENT_ID, DOCTOR_CLIENT_SECRET, DOCTOR_SESSION_KEY (≥32 random chars),
//      DOCTOR_REDIRECT_URI (this function's /callback URL), DOCTOR_ALLOWED_ORIGINS (comma-separated).

import { runDoctor } from "../_shared/doctor/engine.ts";
import { ApiError, apiRunner, mgmt } from "../_shared/doctor/api-runner.ts";

const env = (k: string) => Deno.env.get(k) ?? "";
const CLIENT_ID = env("DOCTOR_CLIENT_ID");
const CLIENT_SECRET = env("DOCTOR_CLIENT_SECRET");
const REDIRECT_URI = env("DOCTOR_REDIRECT_URI");
const ORIGINS = env("DOCTOR_ALLOWED_ORIGINS").split(",").map((s) => s.trim()).filter(Boolean);
const AUTH_URL = "https://api.supabase.com/v1/oauth/authorize";
const TOKEN_URL = "https://api.supabase.com/v1/oauth/token";

// ---------- crypto helpers ----------
const enc = new TextEncoder();
const b64u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));
const rand = (n = 32) => b64u(crypto.getRandomValues(new Uint8Array(n)));

let keyP: Promise<CryptoKey> | null = null;
function key() {
  if (env("DOCTOR_SESSION_KEY").length < 32) throw new Error("DOCTOR_SESSION_KEY must be at least 32 characters");
  keyP ??= crypto.subtle.digest("SHA-256", enc.encode(env("DOCTOR_SESSION_KEY")))
    .then((raw) => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]));
  return keyP;
}
async function seal(obj: unknown, purpose: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(purpose) }, await key(), enc.encode(JSON.stringify(obj))));
  return `${b64u(iv)}.${b64u(ct)}`;
}
async function open<T>(blob: string, purpose: string): Promise<T | null> {
  try {
    const [iv, ct] = blob.split(".");
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64u(iv), additionalData: enc.encode(purpose) }, await key(), unb64u(ct));
    return JSON.parse(new TextDecoder().decode(pt)) as T;
  } catch {
    return null;
  }
}

interface Session { at: string; rt?: string; exp: number }
interface OAuthState { state: string; verifier: string; ret: string; t: number }

// ---------- http helpers ----------
function cors(req: Request): Record<string, string> {
  const o = req.headers.get("origin") ?? "";
  return ORIGINS.includes(o)
    ? { "access-control-allow-origin": o, "access-control-allow-headers": "authorization, content-type", "access-control-allow-methods": "GET, POST, OPTIONS", "access-control-expose-headers": "x-doctor-session", vary: "origin" }
    : { vary: "origin" };
}
const json = (req: Request, body: unknown, status = 200, extra: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...cors(req), ...extra } });
const redirect = (to: string, headers: Record<string, string> = {}) => new Response(null, { status: 302, headers: { location: to, "cache-control": "no-store", ...headers } });

function allowedReturn(ret: string | null): string | null {
  if (!ret) return null;
  try {
    const u = new URL(ret);
    return ORIGINS.includes(u.origin) ? `${u.origin}${u.pathname}` : null;
  } catch {
    return null;
  }
}

async function tokenRequest(params: Record<string, string>): Promise<Session> {
  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json", authorization: `Basic ${btoa(`${CLIENT_ID}:${CLIENT_SECRET}`)}` },
    body: new URLSearchParams(params),
  });
  if (!res.ok) throw new ApiError(res.status, `token exchange failed (${res.status})`);
  const t = await res.json() as { access_token: string; refresh_token?: string; expires_in?: number };
  return { at: t.access_token, rt: t.refresh_token, exp: Date.now() + (t.expires_in ?? 3600) * 1000 };
}

/** Decrypt the session from the Authorization header, refreshing the access token if it's near expiry. */
async function session(req: Request): Promise<{ s: Session; refreshed?: string } | null> {
  const m = (req.headers.get("authorization") ?? "").match(/^Session\s+([A-Za-z0-9_\-.]+)$/);
  if (!m) return null;
  const s = await open<Session>(m[1], "session");
  if (!s) return null;
  if (s.exp - Date.now() > 60_000) return { s };
  if (!s.rt) return null;
  try {
    const fresh = await tokenRequest({ grant_type: "refresh_token", refresh_token: s.rt });
    fresh.rt ??= s.rt;
    return { s: fresh, refreshed: await seal(fresh, "session") };
  } catch {
    return null;
  }
}

// Simple per-instance throttle so one session can't hammer the shared 120 req/min Management API budget.
const lastScan = new Map<string, number>();

Deno.serve(async (req) => {
  const url = new URL(req.url);
  const path = url.pathname.replace(/^.*?\/doctor/, "") || "/";
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(req) });
  if (!CLIENT_ID || !CLIENT_SECRET || !REDIRECT_URI || !ORIGINS.length || env("DOCTOR_SESSION_KEY").length < 32) {
    return json(req, { error: "Supabase Doctor is not configured yet." }, 503);
  }

  try {
    if (path === "/login" && req.method === "GET") {
      const ret = allowedReturn(url.searchParams.get("return"));
      if (!ret) return json(req, { error: "return URL not allowed" }, 400);
      const st: OAuthState = { state: rand(), verifier: rand(48), ret, t: Date.now() };
      const challenge = b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(st.verifier))));
      const q = new URLSearchParams({ client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, response_type: "code", state: st.state, code_challenge: challenge, code_challenge_method: "S256" });
      return redirect(`${AUTH_URL}?${q}`, {
        "set-cookie": `sbd_oauth=${await seal(st, "oauth")}; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax`,
      });
    }

    if (path === "/callback" && req.method === "GET") {
      const cookie = (req.headers.get("cookie") ?? "").match(/(?:^|;\s*)sbd_oauth=([^;]+)/)?.[1];
      const st = cookie ? await open<OAuthState>(cookie, "oauth") : null;
      const clear = { "set-cookie": "sbd_oauth=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" };
      if (!st || Date.now() - st.t > 600_000) return json(req, { error: "sign-in expired, start again" }, 400, clear);
      if (url.searchParams.get("error")) return redirect(`${st.ret}#error=${encodeURIComponent(url.searchParams.get("error")!)}`, clear);
      if (url.searchParams.get("state") !== st.state) return json(req, { error: "state mismatch" }, 400, clear);
      const code = url.searchParams.get("code");
      if (!code) return json(req, { error: "missing code" }, 400, clear);
      const s = await tokenRequest({ grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: st.verifier });
      return redirect(`${st.ret}#session=${await seal(s, "session")}`, clear);
    }

    if (path.startsWith("/api/")) {
      if (!ORIGINS.includes(req.headers.get("origin") ?? "")) return json(req, { error: "origin not allowed" }, 403);
      const sess = await session(req);
      if (!sess) return json(req, { error: "not signed in" }, 401);
      const extra: Record<string, string> = sess.refreshed ? { "x-doctor-session": sess.refreshed } : {};

      if (path === "/api/projects" && req.method === "GET") {
        const list = await mgmt<Record<string, unknown>[]>(sess.s.at, "/v1/projects");
        return json(req, { projects: list.map((p) => ({ ref: p.ref ?? p.id, name: p.name, region: p.region, status: p.status })) }, 200, extra);
      }

      if (path === "/api/scan" && req.method === "POST") {
        const body = await req.json().catch(() => ({})) as { ref?: string; domains?: unknown };
        const ref = String(body.ref ?? "");
        if (!/^[a-z0-9]{20}$/.test(ref)) return json(req, { error: "invalid project ref" }, 400, extra);
        const domains = (Array.isArray(body.domains) ? body.domains : []).map(String).filter((d) => d.length < 200).slice(0, 5);
        const k = sess.s.at.slice(-16) + ref;
        if (Date.now() - (lastScan.get(k) ?? 0) < 20_000) return json(req, { error: "please wait a few seconds between scans" }, 429, extra);
        lastScan.set(k, Date.now());
        const report = await runDoctor(apiRunner(sess.s.at, ref), { domains, ownedRefs: [ref], mode: "oauth" });
        return json(req, report, 200, extra);
      }
    }
    return json(req, { error: "not found" }, 404);
  } catch (e) {
    const status = e instanceof ApiError ? (e.status === 401 ? 401 : e.status === 403 ? 403 : 502) : 500;
    console.error("doctor error", (e as Error).message);
    const forbidden = path === "/api/scan"
      ? "Supabase refused access to this project. It may not have been selected when you connected, or the app lacks a needed permission. Reconnect and select this project."
      : "Supabase refused this request. Check the app's granted permissions.";
    return json(req, { error: status === 403 ? forbidden : (e as Error).message.slice(0, 200) }, status);
  }
});
