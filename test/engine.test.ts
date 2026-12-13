import { test } from "node:test";
import assert from "node:assert/strict";
import { runDoctor } from "../supabase/functions/_shared/doctor/engine.ts";
import { cronFrequency } from "../supabase/functions/_shared/doctor/cron.ts";
import { assertPublicUrl, extractSecrets } from "../supabase/functions/_shared/doctor/domain.ts";
import { mockFetch, mockRunner } from "./mock.ts";

test("cron frequency", () => {
  assert.equal(cronFrequency("* * * * *").perDayAvg, 1440);
  assert.equal(cronFrequency("*/15 * * * *").perDayAvg, 96);
  assert.equal(cronFrequency("30 seconds").perDayAvg, 2880);
  const wk = cronFrequency("* 4-9 * * 1-5");
  assert.equal(wk.perDayPeak, 360);
  assert.ok(Math.abs(wk.perDayAvg - (360 * 5) / 7) < 1);
});

test("SSRF guard", () => {
  for (const bad of ["http://localhost/", "http://127.0.0.1/", "http://10.0.0.5/", "http://169.254.169.254/", "http://192.168.1.1/",
    "file:///etc/passwd", "http://foo.internal/", "http://[::1]/", "http://example.com:8080/", "http://user:pw@example.com/"]) {
    assert.throws(() => assertPublicUrl(bad), bad);
  }
  assert.doesNotThrow(() => assertPublicUrl("https://example.com/path"));
});

test("secret extraction masks keys", () => {
  const r = extractSecrets(`x="sb_secret_abcdefghijklmnopqrstuv" y=https://abcdefghijklmnopqrst.supabase.co`, "app.js");
  assert.deepEqual([...r.refs], ["abcdefghijklmnopqrst"]);
  assert.equal(r.keys[0].info.kind, "secret");
  assert.ok(!r.keys[0].info.masked.includes("ghijklmnop"));
});

test("engine on synthetic project", async () => {
  const rep = await runDoctor(mockRunner(), { domains: ["shop.example.com", "old.example.com"], fetchImpl: mockFetch, mode: "test" });
  const ids = rep.findings.map((f) => f.id);
  for (const id of ["secdef-anon", "secdef-authenticated", "secdef-trigger-grants", "duplicate-indexes", "unused-indexes", "pg-net-bloat",
    "hidden-bloat", "cron-inline-secrets", "cron-high-frequency", "cron-failures", "functions-no-jwt", "functions-stale", "rls-off",
    "anon-pii", "lint-auth_rls_initplan", "dead-tuples"]) assert.ok(ids.includes(id), `missing ${id}`);
  assert.ok(ids.some((i) => i.endsWith("-dangling")), "dangling DNS");
  for (const id of ["oauth-hs256", "oauth-dcr-open", "oauth-http-redirect", "oauth-no-client-rls"]) assert.ok(ids.includes(id), `missing ${id}`);
  const o = rep.oauth!;
  assert.equal(o.enabled, true);
  assert.equal(o.dynamicRegistration, true);
  assert.equal(o.clients.length, 2);
  const st = Object.fromEntries(o.checklist.map((c) => [c.id, c.status]));
  assert.equal(st.server, "pass");
  assert.equal(st.signing, "fail");
  assert.equal(st.blockers, "fail"); // anon-pii in the mock blocks third-party readiness
  assert.equal(st.rls_client ?? st["rls-client"], "fail");

  const dup = rep.findings.find((f) => f.id === "duplicate-indexes")!;
  const drops = dup.fix!;
  assert.ok(drops.includes('"orders_user_id_idx"'), "drops the less-used duplicate");
  assert.ok(!drops.includes('"idx_orders_user"'), "keeps the busier one");
  assert.ok(!drops.includes("profiles_email_key"), "never drops a constraint-backing index");
  assert.ok(drops.includes('"idx_profiles_email"'));

  const stale = rep.findings.find((f) => f.id === "functions-stale")!;
  const staleNames = stale.evidence!.map((e) => e.function);
  assert.deepEqual(staleNames.sort(), ["hello-world", "legacy-export"]);
  assert.equal(rep.findings[0].severity, "critical");
  assert.ok(rep.scores.overall > 0 && rep.scores.overall < 70);
  assert.equal(rep.errors.length, 0);
  // never leaks raw tokens into the report
  assert.ok(!JSON.stringify(rep).includes("c2FtcGxlLXNpZ25hdHVyZS1ub3QtcmVhbA"));
});

test("every engine query is read-only", async () => {
  const seen: string[] = [];
  const r = mockRunner();
  await runDoctor({ ...r, sql: async (q) => { seen.push(q); return r.sql(q); } }, { mode: "test", fetchImpl: mockFetch });
  assert.ok(seen.some((q) => q.includes("auth.oauth_clients")), "oauth queries were checked too");
  for (const q of seen) {
    assert.match(q.trimStart(), /^select\b/i);
    const code = q.replace(/'(?:[^']|'')*'/g, "''"); // ignore string literals (e.g. regex patterns)
    assert.doesNotMatch(code, /\b(insert|update|delete|drop|alter|truncate|grant|revoke|create)\s/i, q.slice(0, 80));
  }
});

test("api runner: auth header, read-only endpoint, fallback, advisors merge", async () => {
  const { apiRunner } = await import("../supabase/functions/_shared/doctor/api-runner.ts");
  const calls: string[] = [];
  let hasReadOnly = false;
  const f: typeof fetch = async (u, init) => {
    const url = String(u); calls.push(`${init?.method ?? "GET"} ${url}`);
    assert.equal((init?.headers as Record<string, string>).authorization, "Bearer tok");
    if (url.endsWith("/read-only")) return hasReadOnly ? new Response("[{\"x\":1}]") : new Response("nope", { status: 404 });
    if (url.endsWith("/database/query")) return new Response("[{\"x\":2}]");
    if (url.includes("/advisors/")) return new Response(JSON.stringify({ lints: [{ name: url.endsWith("security") ? "a" : "b" }] }));
    return new Response("[]");
  };
  const r = apiRunner("tok", "abcdefghijklmnopqrst", f);
  assert.deepEqual(await r.sql("select 1"), [{ x: 2 }]); // falls back once
  assert.deepEqual(await r.sql("select 1"), [{ x: 2 }]); // and stays on the regular endpoint
  assert.equal(calls.filter((c) => c.endsWith("/read-only")).length, 1);
  hasReadOnly = true;
  const r2 = apiRunner("tok", "abcdefghijklmnopqrst", f);
  assert.deepEqual(await r2.sql("select 1"), [{ x: 1 }]);
  assert.deepEqual((await r2.advisors()).map((l) => l.name), ["a", "b"]);
});
