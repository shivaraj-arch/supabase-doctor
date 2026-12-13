// Readiness of the project's Supabase Auth OAuth 2.1 server ("Sign in with <your app>") for third-party
// apps, MCP servers and AI agents. Read-only: public discovery/JWKS endpoints + SELECTs on auth tables.
// Docs: https://supabase.com/docs/guides/auth/oauth-server

import type { Finding, OAuthReadiness, ReadinessCheck } from "./types.ts";

const DOCS = "https://supabase.com/docs/guides/auth/oauth-server";

const Q = {
  clients: `select client_name, client_type, registration_type, redirect_uris::text as redirect_uris, created_at
    from auth.oauth_clients where deleted_at is null order by created_at desc limit 50`,
  policies: `select count(*)::int as n from pg_policies
    where coalesce(qual,'') || ' ' || coalesce(with_check,'') ~ 'client_id'`,
  grants: `select (select count(*) from auth.oauth_consents where revoked_at is null)::int as grants,
    (select count(*) from auth.sessions where oauth_client_id is not null)::int as sessions`,
};

type Q = (name: string, sql: string) => Promise<Record<string, unknown>[]>;

function splitUris(v: unknown): string[] {
  if (Array.isArray(v)) return v.map(String);
  return String(v ?? "").replace(/^[{[]|[}\]]$/g, "").split(/[\s,]+/).map((s) => s.replace(/^"|"$/g, "")).filter(Boolean);
}
const isLocal = (u: string) => /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i.test(u);

export async function checkOAuth(ref: string, q: Q, existing: Finding[], f: typeof fetch = fetch):
  Promise<{ readiness: OAuthReadiness; findings: Finding[] }> {
  const base = `https://${ref}.supabase.co`;
  const issuer = `${base}/auth/v1`;
  const discoveryUrl = `${base}/.well-known/oauth-authorization-server/auth/v1`;
  const findings: Finding[] = [];
  const checks: ReadinessCheck[] = [];
  const get = async (url: string) => {
    try {
      const r = await f(url, { headers: { accept: "application/json" } });
      const body = await r.json().catch(() => null) as Record<string, unknown> | null;
      return { status: r.status, body };
    } catch {
      return { status: 0, body: null };
    }
  };

  // 1. server enabled?
  const disc = await get(discoveryUrl);
  const enabled = disc.status === 200 && !!disc.body?.authorization_endpoint;
  const dcr = enabled ? !!disc.body?.registration_endpoint : null;
  checks.push({
    id: "server", label: "OAuth 2.1 server enabled", status: enabled ? "pass" : "todo",
    detail: enabled ? `Discovery is live at ${discoveryUrl}` : disc.body?.error_code === "feature_disabled" ? "Disabled on this project (Supabase reports feature_disabled)." : `Discovery returned HTTP ${disc.status}.`,
    how: "Dashboard → Authentication → OAuth Server → enable, and set the Authorization Path (e.g. /oauth/consent), which is joined to your Site URL.\n\nOr in supabase/config.toml:\n[auth.oauth_server]\nenabled = true\nauthorization_url_path = \"/oauth/consent\"\nallow_dynamic_registration = false",
  });

  // 2. consent UI (can't be verified remotely)
  checks.push({
    id: "consent", label: "Consent screen built", status: enabled ? "manual" : "todo",
    detail: "Supabase sends users to <Site URL><Authorization Path>?authorization_id=… and your page must ask for approval.",
    how: "On that page: make sure the user is signed in, then call\n  supabase.auth.oauth.getAuthorizationDetails(authorization_id)  // show client name + scopes\n  supabase.auth.oauth.approveAuthorization(authorization_id)     // or denyAuthorization\nand redirect to the returned redirect_url. A ready-made \"OAuth Consent\" block exists in the Supabase UI library.",
  });

  // 3. asymmetric signing keys
  const jwks = await get(`${issuer}/.well-known/jwks.json`);
  const keys = Array.isArray(jwks.body?.keys) ? jwks.body!.keys as Record<string, unknown>[] : [];
  const algs = [...new Set(keys.map((k) => String(k.alg ?? k.kty ?? "?")))];
  const asym = keys.some((k) => /^(RS|ES|PS)\d+$/.test(String(k.alg)) || k.kty === "RSA" || k.kty === "EC");
  checks.push({
    id: "signing", label: "Asymmetric JWT signing keys (RS256/ES256)", status: asym ? "pass" : enabled ? "fail" : "todo",
    detail: asym ? `JWKS publishes ${algs.join(", ")}` : "JWKS is empty, so tokens are signed with the legacy shared HS256 secret. Third parties can't verify tokens without that secret, and ID tokens (openid scope) fail outright under HS256.",
    how: "Dashboard → Project Settings → JWT Keys → create an ES256 (or RS256) signing key, then rotate it in. Existing anon/service keys keep working during the switch. Guide: https://supabase.com/docs/guides/auth/signing-keys",
  });
  if (enabled && !asym) {
    findings.push({
      id: "oauth-hs256", category: "security", severity: "high",
      title: "OAuth server is on but tokens are still signed with the shared HS256 secret",
      summary: "OAuth clients can't verify your tokens via JWKS, and any client that asks for the openid scope gets an error instead of an ID token. Switch to asymmetric signing keys.",
      docs: "https://supabase.com/docs/guides/auth/signing-keys",
    });
  }

  // 4. dynamic client registration
  checks.push({
    id: "dcr", label: "Dynamic client registration deliberately set", status: dcr === null ? "todo" : dcr ? "warn" : "pass",
    detail: dcr === null ? "Decide when you enable the server. Default is off." : dcr ? "ON: anyone can register an OAuth client via the registration endpoint. Needed for MCP clients that self-register, but monitor what gets registered." : "OFF: only clients you register can request access.",
    how: "Dashboard → Authentication → OAuth Server → Dynamic client registration, or allow_dynamic_registration in [auth.oauth_server]. Keep it off unless you're shipping an MCP server for arbitrary AI clients.",
  });
  if (dcr) {
    findings.push({
      id: "oauth-dcr-open", category: "security", severity: "medium",
      title: "Anyone can register an OAuth client on this project",
      summary: "Dynamic client registration is enabled. That's expected for public MCP servers, but every self-registered client can ask your users for consent under a name it chooses. Review auth.oauth_clients regularly and validate redirect URI domains.",
      docs: DOCS,
    });
  }

  // 5. registered clients
  let clients: OAuthReadiness["clients"] = [];
  try {
    clients = (await q("oauth clients", Q.clients)).map((c) => ({
      name: String(c.client_name ?? "(unnamed)"), type: String(c.client_type ?? "?"), registration: String(c.registration_type ?? "?"),
      redirectUris: splitUris(c.redirect_uris), createdAt: String(c.created_at ?? ""),
    }));
  } catch { /* table missing on older projects */ }
  const insecure = clients.filter((c) => c.redirectUris.some((u) => u.startsWith("http://") && !isLocal(u)));
  const localOnly = clients.filter((c) => c.redirectUris.some(isLocal));
  checks.push({
    id: "clients", label: "OAuth clients registered with exact HTTPS redirect URIs",
    status: !clients.length ? "todo" : insecure.length ? "fail" : localOnly.length ? "warn" : "pass",
    detail: !clients.length ? "No OAuth clients registered yet." :
      `${clients.length} client(s)${insecure.length ? `; ${insecure.length} use plain-http redirect URIs` : ""}${localOnly.length ? `; ${localOnly.length} allow localhost redirects (keep those in a separate dev project)` : ""}.`,
    how: "Dashboard → Authentication → OAuth Apps → Add a new client (Public for SPAs/mobile/CLI with PKCE, Confidential for servers). Use one client per environment and exact HTTPS redirect URIs, no wildcards.",
  });
  if (insecure.length) {
    findings.push({
      id: "oauth-http-redirect", category: "security", severity: "high",
      title: `${insecure.length} OAuth client(s) redirect authorization codes over plain HTTP`,
      summary: "Authorization codes sent to an http:// redirect URI can be intercepted on the network. Use HTTPS redirect URIs.",
      evidence: insecure.map((c) => ({ client: c.name, redirectUris: c.redirectUris.join(" ") })),
      docs: DOCS,
    });
  }

  // 6. client-aware RLS
  const [pol] = await q("client-aware policies", Q.policies);
  const clientAware = Number(pol?.n ?? 0);
  checks.push({
    id: "rls-client", label: "RLS policies distinguish OAuth clients",
    status: clientAware > 0 ? "pass" : enabled && clients.length ? "fail" : "todo",
    detail: clientAware > 0 ? `${clientAware} policy(ies) check the client_id claim.` :
      "No policy looks at auth.jwt() ->> 'client_id'. OAuth scopes only shape ID-token claims, not database access, so every third-party app a user approves gets that user's full access to your data.",
    how: "Limit what OAuth clients can do, e.g. keep billing tables off-limits to every third-party app:\n\ncreate policy \"no oauth clients\" on public.payments as restrictive\n  for all using ((auth.jwt() ->> 'client_id') is null);\n\n-- or allow one specific client:\n-- using (auth.uid() = user_id and (auth.jwt() ->> 'client_id') = '<client-id>')",
  });
  if (enabled && clients.length && clientAware === 0) {
    findings.push({
      id: "oauth-no-client-rls", category: "security", severity: "medium",
      title: "Every approved OAuth app gets the user's full database access",
      summary: "The OAuth server has clients, but no RLS policy checks the client_id claim. A third-party app or AI agent a user connects can read and write everything that user can.",
      docs: "https://supabase.com/docs/guides/auth/oauth-server/token-security",
    });
  }

  // 7. blockers: existing exposure must be fixed before inviting third parties in
  const blockers = existing.filter((x) => ["anon-pii", "rls-off-anon", "secdef-anon", "cron-inline-secrets"].includes(x.id) || x.id.endsWith("-secret-key"));
  checks.push({
    id: "blockers", label: "No open data exposure", status: blockers.length ? "fail" : "pass",
    detail: blockers.length ? `Fix first: ${blockers.map((b) => b.title).join("; ")}` : "No critical exposure found by the security checks.",
    how: "See the matching findings above. Each includes the fix SQL.",
  });

  // 8. leaked password protection (users signing in to approve apps)
  const lpp = existing.some((x) => x.id === "lint-auth_leaked_password_protection");
  checks.push({
    id: "passwords", label: "Leaked-password protection on", status: lpp ? "warn" : "pass",
    detail: lpp ? "Off. Users approving third-party apps sign in with passwords that may already be breached." : "On, or the advisor didn't flag it.",
    how: "Dashboard → Authentication → Providers/Policies → enable leaked password protection (HaveIBeenPwned check).",
  });

  // 9. grant management
  let grants: number | null = null, sessions: number | null = null;
  try {
    const [g] = await q("oauth grants", Q.grants);
    grants = Number(g?.grants ?? 0);
    sessions = Number(g?.sessions ?? 0);
  } catch { /* ignore */ }
  checks.push({
    id: "grants", label: "Users can see and revoke connected apps", status: enabled ? "manual" : "todo",
    detail: grants === null ? "Add a \"Connected apps\" settings page." : `${grants} active grant(s), ${sessions} OAuth session(s) right now.`,
    how: "Settings page: supabase.auth.oauth.getUserGrants() lists apps, supabase.auth.oauth.revokeGrant(clientId) revokes one (also deletes its refresh tokens and sessions).",
  });

  // 10. MCP / AI agents
  checks.push({
    id: "mcp", label: "MCP server for AI agents (optional)", status: enabled ? "manual" : "todo",
    detail: `AI clients (Claude, ChatGPT, Cursor…) discover your auth at ${discoveryUrl} and sign users in through your consent screen.`,
    how: "Deploy an Edge Function MCP server wrapped with withOAuthProtectedResource() from npm:@supabase/server, which publishes protected-resource metadata and the WWW-Authenticate challenge. Then pre-register the AI client, or enable dynamic registration. Guide: https://supabase.com/docs/guides/auth/oauth-server/mcp-authentication",
  });

  const scored = checks.filter((c) => c.status !== "manual");
  const score = Math.round((scored.filter((c) => c.status === "pass").length / Math.max(1, scored.length)) * 100);

  return {
    readiness: { enabled, issuer, discoveryUrl, dynamicRegistration: dcr, signingAlgs: algs, clients, clientAwarePolicies: clientAware, activeGrants: grants, oauthSessions: sessions, checklist: checks, score },
    findings,
  };
}
