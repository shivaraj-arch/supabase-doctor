// Synthetic project used for tests and the public sample report. Fictional data only.
import type { EdgeFn, Lint, Runner } from "../supabase/functions/_shared/doctor/types.ts";

export const MOCK_REF = "qxmplsamplerefabcdeq";
const MB = 1024 * 1024;
const daysAgo = (d: number) => Date.now() - d * 86400000;

const tables = [
  ["orders", 412_000, 21_000, 96, 61], ["order_items", 1_240_000, 3_000, 74, 52], ["products", 18_400, 120, 9, 6],
  ["profiles", 6_210, 40, 2.1, 1.4], ["carts", 31_000, 48_000, 6.5, 3.2], ["audit_log", 980_000, 0, 58, 21],
  ["newsletter", 3_900, 12, 0.6, 0.4],
].map(([t, live, dead, tb, ib]) => ({
  schema: "public", table: t, live_rows: live, dead_rows: dead, table_bytes: Number(tb) * MB, index_bytes: Number(ib) * MB,
  total_bytes: (Number(tb) + Number(ib)) * MB, seq_scan: 1200, idx_scan: 90000, last_autovacuum: null, rls_enabled: t !== "audit_log",
}));

const ix = (table: string, index: string, cols: string, bytes: number, scans: number, extra: Partial<{ u: boolean; p: boolean; c: number }> = {}) => ({
  schema: "public", table, index, scans, bytes: bytes * MB, is_unique: !!extra.u, is_primary: !!extra.p, backs_constraint: extra.c ?? 0,
  def: `CREATE ${extra.u ? "UNIQUE " : ""}INDEX ${index} ON public.${table} USING btree (${cols})`,
  sig: `public.${table} USING btree (${cols})`,
});
const indexes = [
  ix("orders", "orders_pkey", "id", 9, 880000, { u: true, p: true, c: 1 }),
  ix("orders", "idx_orders_user", "user_id", 7, 120000),
  ix("orders", "orders_user_id_idx", "user_id", 7, 300),
  ix("orders", "idx_orders_created", "created_at", 6, 54000),
  ix("orders", "idx_orders_coupon", "coupon_code", 5.5, 0),
  ix("order_items", "order_items_pkey", "id", 26, 400000, { u: true, p: true, c: 1 }),
  ix("order_items", "idx_items_order", "order_id", 18, 610000),
  ix("order_items", "idx_items_sku_notes", "sku, notes", 8, 0),
  ix("audit_log", "idx_audit_actor", "actor_id", 12, 0),
  ix("audit_log", "idx_audit_actor_dup", "actor_id", 9, 0),
  ix("profiles", "profiles_pkey", "id", 0.4, 9000, { u: true, p: true, c: 1 }),
  ix("profiles", "profiles_email_key", "email", 0.5, 300, { u: true, c: 1 }),
  ix("profiles", "idx_profiles_email", "email", 0.5, 0),
];

const cronJobs = [
  { jobid: 1, jobname: "sync-inventory", schedule: "* * * * *", active: true, inline_jwt: false, inline_secret_key: false, uses_vault: false, uses_pg_net: true,
    command_preview: "select net.http_post(url:='https://qxmplsamplerefabcdeq.supabase.co/functions/v1/sync-inventory')" },
  { jobid: 2, jobname: "send-digest", schedule: "0 8 * * 1", active: true, inline_jwt: true, inline_secret_key: false, uses_vault: false, uses_pg_net: true,
    command_preview: "select net.http_post(url:='https://qxmplsamplerefabcdeq.supabase.co/functions/v1/send-digest', headers:='{\"Authorization\":\"Bearer <redacted-jwt>\"}')" },
  { jobid: 3, jobname: "expire-carts", schedule: "*/15 * * * *", active: true, inline_jwt: false, inline_secret_key: false, uses_vault: false, uses_pg_net: false,
    command_preview: "delete from public.carts where updated_at < now() - interval '7 days'" },
];

const lints: Lint[] = [
  ...["orders", "order_items", "carts", "profiles"].map((t) => ({
    name: "auth_rls_initplan", title: "Auth RLS Initialization Plan", level: "WARN", categories: ["PERFORMANCE"],
    description: "Detects if calls to `auth.<function>()` in RLS policies are being unnecessarily re-evaluated for each row",
    detail: `Table \`public.${t}\` has a row level security policy that re-evaluates auth.uid() for each row.`,
    remediation: "https://supabase.com/docs/guides/database/database-linter?lint=0003_auth_rls_initplan",
  })),
  ...["apply_coupon", "touch_updated_at"].map((f) => ({
    name: "function_search_path_mutable", title: "Function Search Path Mutable", level: "WARN", categories: ["SECURITY"],
    description: "Detects functions where the search_path parameter is not set.",
    detail: `Function \`public.${f}\` has a role mutable search_path`,
    remediation: "https://supabase.com/docs/guides/database/database-linter?lint=0011_function_search_path_mutable",
  })),
  { name: "auth_leaked_password_protection", title: "Leaked Password Protection Disabled", level: "WARN", categories: ["SECURITY"],
    description: "Leaked password protection is currently disabled.", detail: "Supabase Auth can check passwords against HaveIBeenPwned.org.",
    remediation: "https://supabase.com/docs/guides/auth/password-security" },
];

const fns: EdgeFn[] = [
  { slug: "sync-inventory", verify_jwt: false, updated_at: daysAgo(3), version: 41 },
  { slug: "send-digest", verify_jwt: true, updated_at: daysAgo(40), version: 7 },
  { slug: "stripe-webhook", verify_jwt: false, updated_at: daysAgo(12), version: 19 },
  { slug: "checkout", verify_jwt: true, updated_at: daysAgo(5), version: 63 },
  { slug: "legacy-export", verify_jwt: false, updated_at: daysAgo(410), version: 2 },
  { slug: "hello-world", verify_jwt: true, updated_at: daysAgo(520), version: 1 },
];

function answer(sql: string): Record<string, unknown>[] {
  if (sql.includes("from auth.oauth_clients")) return [
    { client_name: "Acme Analytics Partner", client_type: "confidential", registration_type: "manual", redirect_uris: "{http://partner.example.net/callback}", created_at: new Date(daysAgo(30)).toISOString() },
    { client_name: "Claude (MCP)", client_type: "public", registration_type: "dynamic", redirect_uris: "{https://claude.ai/api/mcp/auth_callback}", created_at: new Date(daysAgo(4)).toISOString() },
  ];
  if (sql.includes("from pg_policies")) return [{ n: 0 }];
  if (sql.includes("auth.oauth_consents")) return [{ grants: 37, sessions: 52 }];
  if (sql.includes("regexp_matches(p.prosrc")) return [];
  if (sql.includes("information_schema.columns")) return [{ table: "profiles", cols: "email, phone" }, { table: "orders", cols: "shipping_address" }];
  if (sql.includes("pg_database_size")) return [{ db_bytes: 7_340_032_00 / 1.95, table_bytes: 248 * MB, index_bytes: 207 * MB, stats_reset: new Date(daysAgo(120)).toISOString(), db_now: new Date().toISOString() }];
  if (sql.includes("limit 12")) return [
    { schema: "public", bytes: 362 * MB }, { schema: "net", bytes: 214 * MB }, { schema: "auth", bytes: 21 * MB }, { schema: "storage", bytes: 4 * MB }, { schema: "cron", bytes: 2 * MB },
  ];
  if (sql.includes("pg_stat_user_tables s")) return tables;
  if (sql.includes("pg_stat_user_indexes s")) return indexes;
  if (sql.includes("from pg_extension")) return [{ extname: "pg_net" }, { extname: "pg_cron" }, { extname: "plpgsql" }];
  if (sql.includes("from net._http_response")) return [{ rows: 1_180_000, bytes: 214 * MB }];
  if (sql.includes("from cron.job order")) return cronJobs;
  if (sql.includes("having count(*) filter")) return [{ jobname: "send-digest", failed: 3, runs: 3, last_run: new Date(daysAgo(0.2)).toISOString() }];
  if (sql.includes("cron.job_run_details")) return [{ rows: 61_000, bytes: 18 * MB, runs_24h: 1537, failed_24h: 1 }];
  if (sql.includes("p.prosecdef")) return [
    { schema: "public", name: "apply_coupon", args: "code text, order_id bigint", is_trigger: false, anon_exec: true, auth_exec: true },
    { schema: "public", name: "admin_refund", args: "order_id bigint", is_trigger: false, anon_exec: false, auth_exec: true },
    { schema: "public", name: "handle_new_user", args: "", is_trigger: true, anon_exec: true, auth_exec: true },
  ];
  if (sql.includes("not c.relrowsecurity")) return [{ schema: "public", table: "audit_log", anon_select: false, auth_select: true }];
  return [];
}

export function mockRunner(): Runner {
  return {
    project: async () => ({ ref: MOCK_REF, name: "Acme Store (sample)", region: "ap-south-1", status: "ACTIVE_HEALTHY" }),
    sql: async (q) => answer(q),
    advisors: async () => lints,
    functions: async () => fns,
  };
}

// A fake storefront that ships the anon key and calls two functions; anon can read profiles + products.
const anonJwt = (() => {
  const b = (o: unknown) => btoa(JSON.stringify(o)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
  return `${b({ alg: "HS256", typ: "JWT" })}.${b({ iss: "supabase", ref: MOCK_REF, role: "anon", iat: 1700000000 })}.c2FtcGxlLXNpZ25hdHVyZS1ub3QtcmVhbA`;
})();

export const mockFetch: typeof fetch = async (input, init) => {
  const url = String(input);
  const u = new URL(url);
  if (u.hostname === "shop.example.com" && u.pathname === "/")
    return new Response(`<html><script src="/assets/app.js"></script></html>`, { status: 200, headers: { "strict-transport-security": "max-age=63072000" } });
  if (u.hostname === "shop.example.com" && u.pathname === "/assets/app.js")
    return new Response(`createClient("https://${MOCK_REF}.supabase.co","${anonJwt}");fetch("/functions/v1/checkout");sb.functions.invoke("stripe-webhook")`, { status: 200 });
  if (u.hostname === `${MOCK_REF}.supabase.co` && u.pathname === "/.well-known/oauth-authorization-server/auth/v1") {
    const iss = `https://${MOCK_REF}.supabase.co/auth/v1`;
    return new Response(JSON.stringify({ issuer: iss, authorization_endpoint: `${iss}/oauth/authorize`, token_endpoint: `${iss}/oauth/token`, registration_endpoint: `${iss}/oauth/clients/register` }), { status: 200 });
  }
  if (u.hostname === `${MOCK_REF}.supabase.co` && u.pathname === "/auth/v1/.well-known/jwks.json") return new Response(JSON.stringify({ keys: [] }), { status: 200 });
  if (u.hostname === `${MOCK_REF}.supabase.co` && u.pathname === "/rest/v1/") {
    return new Response(JSON.stringify({ paths: { "/": {}, "/products": {}, "/profiles": {}, "/orders": {}, "/rpc/apply_coupon": {} } }), { status: 200 });
  }
  if (u.hostname === `${MOCK_REF}.supabase.co` && init?.method === "HEAD") {
    const t = u.pathname.split("/").pop();
    const n = t === "products" ? 18400 : t === "profiles" ? 6210 : 0;
    return new Response(null, { status: 200, headers: { "content-range": n ? `0-0/${n}` : "*/0" } });
  }
  if (u.hostname === "old.example.com") return new Response("<h1>404</h1><p>There isn't a GitHub Pages site here.</p>", { status: 404 });
  return new Response("not found", { status: 404 });
};
