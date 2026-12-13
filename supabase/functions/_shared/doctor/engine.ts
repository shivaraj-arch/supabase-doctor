// Supabase Doctor engine: runs read-only checks through a Runner and builds a Report.
// Every SQL statement here is a SELECT. Nothing is ever written to the scanned database.

import type { Category, DomainReport, Finding, Lint, Report, Runner, Scores, Severity } from "./types.ts";
import { cronFrequency } from "./cron.ts";
import { scanDomain } from "./domain.ts";
import { checkOAuth } from "./oauth.ts";

export const VERSION = "0.1.0";
const MB = 1024 * 1024;

const num = (v: unknown): number => (v === null || v === undefined || v === "" ? 0 : Number(v));
const qi = (s: string) => `"${String(s).replace(/"/g, '""')}"`;
const fmtBytes = (b: number) =>
  b >= 1024 * MB ? `${(b / (1024 * MB)).toFixed(2)} GB` : b >= MB ? `${(b / MB).toFixed(1)} MB` : `${Math.round(b / 1024)} kB`;

const SYSTEM_SCHEMAS = [
  "pg_catalog", "information_schema", "auth", "storage", "realtime", "supabase_functions", "net", "cron",
  "vault", "extensions", "graphql", "graphql_public", "pgsodium", "pgsodium_masks", "supabase_migrations",
  "_realtime", "pgbouncer", "_analytics", "pg_toast",
];
const sysList = SYSTEM_SCHEMAS.map((s) => `'${s}'`).join(",");

const Q = {
  sizes: `select pg_database_size(current_database())::bigint as db_bytes,
    (select coalesce(sum(pg_relation_size(c.oid)),0) from pg_class c join pg_namespace n on n.oid=c.relnamespace
       where c.relkind in ('r','m') and n.nspname not in ('pg_catalog','information_schema'))::bigint as table_bytes,
    (select coalesce(sum(pg_relation_size(c.oid)),0) from pg_class c join pg_namespace n on n.oid=c.relnamespace
       where c.relkind='i' and n.nspname not in ('pg_catalog','information_schema'))::bigint as index_bytes,
    (select stats_reset from pg_stat_database where datname=current_database()) as stats_reset,
    now() as db_now`,
  schemas: `select n.nspname as schema, sum(pg_total_relation_size(c.oid))::bigint as bytes
    from pg_class c join pg_namespace n on n.oid=c.relnamespace
    where c.relkind in ('r','m') group by 1 order by 2 desc limit 12`,
  tables: `select s.schemaname as schema, s.relname as table, s.n_live_tup::bigint as live_rows, s.n_dead_tup::bigint as dead_rows,
    pg_relation_size(s.relid)::bigint as table_bytes, pg_indexes_size(s.relid)::bigint as index_bytes,
    pg_total_relation_size(s.relid)::bigint as total_bytes, s.seq_scan::bigint as seq_scan,
    coalesce(s.idx_scan,0)::bigint as idx_scan, s.last_autovacuum, c.relrowsecurity as rls_enabled
    from pg_stat_user_tables s join pg_class c on c.oid=s.relid order by total_bytes desc limit 40`,
  indexes: `select s.schemaname as schema, s.relname as table, s.indexrelname as index, s.idx_scan::bigint as scans,
    pg_relation_size(s.indexrelid)::bigint as bytes, i.indisunique as is_unique, i.indisprimary as is_primary,
    (select count(*) from pg_constraint k where k.conindid = s.indexrelid)::int as backs_constraint,
    pg_get_indexdef(s.indexrelid) as def,
    regexp_replace(pg_get_indexdef(s.indexrelid), '^CREATE (UNIQUE )?INDEX \\S+ ON ', '') as sig
    from pg_stat_user_indexes s join pg_index i on i.indexrelid=s.indexrelid
    where s.schemaname not in (${sysList})`,
  extensions: `select extname from pg_extension`,
  net: `select count(*)::bigint as rows, pg_total_relation_size('net._http_response')::bigint as bytes from net._http_response`,
  cronJobs: `select jobid, jobname, schedule, active,
    (command ~ 'eyJ[A-Za-z0-9_-]{10,}\\.') as inline_jwt,
    (command ~* 'sb_secret_[A-Za-z0-9_]+') as inline_secret_key,
    (command ~* '(vault\\.|decrypted_secret)') as uses_vault,
    (command ~* 'net\\.http_(get|post)') as uses_pg_net,
    left(regexp_replace(regexp_replace(command, 'eyJ[A-Za-z0-9_.-]+', '<redacted-jwt>', 'g'),
      'sb_secret_[A-Za-z0-9_]+', '<redacted-key>', 'g'), 200) as command_preview
    from cron.job order by jobname`,
  cronRuns: `select count(*)::bigint as rows, pg_total_relation_size('cron.job_run_details')::bigint as bytes,
    count(*) filter (where start_time > now()-interval '24 hours')::bigint as runs_24h,
    count(*) filter (where status='failed' and start_time > now()-interval '24 hours')::bigint as failed_24h
    from cron.job_run_details`,
  cronFailures: `select j.jobname, count(*) filter (where d.status='failed')::bigint as failed, count(*)::bigint as runs,
    max(d.start_time) as last_run from cron.job_run_details d join cron.job j on j.jobid=d.jobid
    where d.start_time > now()-interval '7 days' group by 1
    having count(*) filter (where d.status='failed') > 0 order by 2 desc limit 20`,
  secdef: `select n.nspname as schema, p.proname as name, pg_get_function_identity_arguments(p.oid) as args,
    (p.prorettype = 'trigger'::regtype) as is_trigger,
    has_function_privilege('anon', p.oid, 'EXECUTE') as anon_exec,
    has_function_privilege('authenticated', p.oid, 'EXECUTE') as auth_exec
    from pg_proc p join pg_namespace n on n.oid=p.pronamespace
    where p.prosecdef and n.nspname in ('public','graphql_public')
      and (has_function_privilege('anon', p.oid, 'EXECUTE') or has_function_privilege('authenticated', p.oid, 'EXECUTE'))
    order by anon_exec desc, name`,
  fnRefs: `select distinct (regexp_matches(p.prosrc, 'functions/v1/([A-Za-z0-9_-]+)', 'g'))[1] as slug
    from pg_proc p join pg_namespace n on n.oid=p.pronamespace
    where n.nspname not in ('pg_catalog','information_schema') and p.prosrc like '%functions/v1/%'`,
  piiCols: `select table_name as table, string_agg(column_name, ', ' order by ordinal_position) as cols
    from information_schema.columns where table_schema='public'
      and column_name ~* '(e_?mail|phone|mobile|address|birth|dob|aadhaar|ssn|passport|password|secret|token|ip_addr|lat(itude)?$|lng|longitude)'
    group by 1`,
  rlsOff: `select n.nspname as schema, c.relname as table,
    has_table_privilege('anon', c.oid, 'SELECT') as anon_select,
    has_table_privilege('authenticated', c.oid, 'SELECT') as auth_select
    from pg_class c join pg_namespace n on n.oid=c.relnamespace
    where n.nspname = 'public' and c.relkind in ('r','p') and not c.relrowsecurity`,
};

// Lint names the engine computes itself with richer detail; skip their advisor copies.
const COMPUTED_LINTS = new Set([
  "duplicate_index",
  "anon_security_definer_function_executable",
  "authenticated_security_definer_function_executable",
  "rls_disabled_in_public",
  "unused_index",
]);

const WEIGHT: Record<Severity, number> = { critical: 35, high: 18, medium: 8, low: 3, info: 0 };

// Multiplicative: each finding removes a share of what's left, so scores separate instead of flooring at 0.
function score(findings: Finding[], cat: Category): number {
  let s = 1;
  for (const f of findings) if (f.category === cat) s *= 1 - WEIGHT[f.severity] / 100;
  return Math.round(s * 100);
}

function grade(n: number): string {
  return n >= 90 ? "A" : n >= 75 ? "B" : n >= 60 ? "C" : n >= 40 ? "D" : "F";
}

export interface DoctorOptions {
  capBytes?: number; // plan database cap; default 500 MB (Free)
  domains?: string[];
  ownedRefs?: string[];
  mode?: string;
  fetchImpl?: typeof fetch;
  oauth?: boolean; // run OAuth-server readiness checks (default true)
}

export async function runDoctor(runner: Runner, opts: DoctorOptions = {}): Promise<Report> {
  const capBytes = opts.capBytes ?? 500 * MB;
  const findings: Finding[] = [];
  const errors: string[] = [];
  const add = (f: Finding) => findings.push(f);

  async function q(name: string, sql: string): Promise<Record<string, unknown>[]> {
    try {
      return await runner.sql(sql);
    } catch (e) {
      errors.push(`${name}: ${(e as Error).message}`.slice(0, 300));
      return [];
    }
  }

  const project = await runner.project();

  // ---------- capacity ----------
  const [sz] = await q("sizes", Q.sizes);
  const dbBytes = num(sz?.db_bytes);
  const tableBytes = num(sz?.table_bytes);
  const indexBytes = num(sz?.index_bytes);
  const statsReset = sz?.stats_reset ? new Date(String(sz.stats_reset)) : null;
  const dbNow = sz?.db_now ? new Date(String(sz.db_now)) : new Date();
  const statsAgeDays = statsReset ? Math.floor((dbNow.getTime() - statsReset.getTime()) / 86400000) : null;
  const pct = capBytes ? (dbBytes / capBytes) * 100 : 0;

  if (dbBytes) {
    const sev: Severity = pct >= 90 ? "critical" : pct >= 75 ? "high" : pct >= 60 ? "medium" : "info";
    add({
      id: "capacity", category: "reliability", severity: sev,
      title: `Database is at ${pct.toFixed(0)}% of its ${fmtBytes(capBytes)} cap`,
      summary: pct >= 75
        ? "Projects that exceed the plan cap are switched to read-only, which breaks every app writing to this database."
        : `Using ${fmtBytes(dbBytes)} of ${fmtBytes(capBytes)}. Comfortable for now.`,
      evidence: [{ database: fmtBytes(dbBytes), cap: fmtBytes(capBytes), tables: fmtBytes(tableBytes), indexes: fmtBytes(indexBytes) }],
    });
  }

  const schemas = (await q("schemas", Q.schemas)).map((r) => ({ schema: String(r.schema), bytes: num(r.bytes) }));
  const userSchemaBytes = schemas.filter((s) => !SYSTEM_SCHEMAS.includes(s.schema)).reduce((a, s) => a + s.bytes, 0);
  const hidden = schemas.filter((s) => ["net", "cron", "auth", "storage", "_analytics", "realtime"].includes(s.schema));
  const hiddenBytes = hidden.reduce((a, s) => a + s.bytes, 0);
  if (dbBytes && hiddenBytes > 0.3 * dbBytes && hiddenBytes > 20 * MB) {
    add({
      id: "hidden-bloat", category: "reliability", severity: "high",
      title: `${fmtBytes(hiddenBytes)} is in system schemas you can't see in the Table Editor`,
      summary: "Most of the database is outside your own tables (e.g. pg_net HTTP responses or cron history). The dashboard's table view won't show it, so it's easy to miss until the project goes read-only.",
      evidence: hidden.map((s) => ({ schema: s.schema, size: fmtBytes(s.bytes) })),
    });
  }

  // ---------- tables ----------
  const tables = (await q("tables", Q.tables)).map((r) => ({
    schema: r.schema, table: r.table, liveRows: num(r.live_rows), deadRows: num(r.dead_rows),
    tableBytes: num(r.table_bytes), indexBytes: num(r.index_bytes), totalBytes: num(r.total_bytes),
    seqScan: num(r.seq_scan), idxScan: num(r.idx_scan), rlsEnabled: r.rls_enabled === true, lastAutovacuum: r.last_autovacuum ?? null,
  }));
  const deadHeavy = tables.filter((t) => t.deadRows > 10000 && t.deadRows > 0.2 * Math.max(1, t.liveRows));
  if (deadHeavy.length) {
    add({
      id: "dead-tuples", category: "performance", severity: "low",
      title: `${deadHeavy.length} table(s) carry a large share of dead rows`,
      summary: "Dead rows waste space and slow scans until VACUUM reclaims them. Note that plain DELETE never returns disk to the OS. Use TRUNCATE for log-style tables.",
      evidence: deadHeavy.map((t) => ({ table: `${t.schema}.${t.table}`, live: t.liveRows, dead: t.deadRows })),
      fix: deadHeavy.map((t) => `vacuum (analyze) ${qi(String(t.schema))}.${qi(String(t.table))};`).join("\n"), fixKind: "sql",
    });
  }

  // ---------- indexes: duplicates + unused ----------
  const idx = (await q("indexes", Q.indexes)).map((r) => ({
    schema: String(r.schema), table: String(r.table), index: String(r.index), scans: num(r.scans), bytes: num(r.bytes),
    isUnique: r.is_unique === true, isPrimary: r.is_primary === true, backsConstraint: num(r.backs_constraint) > 0,
    def: String(r.def), sig: String(r.sig),
  }));
  const bySig = new Map<string, typeof idx>();
  for (const i of idx) bySig.set(i.sig, [...(bySig.get(i.sig) ?? []), i]);
  const dupDrops: { drop: (typeof idx)[number]; keep: (typeof idx)[number] }[] = [];
  for (const group of bySig.values()) {
    if (group.length < 2) continue;
    const rank = (i: (typeof idx)[number]) => (i.isPrimary ? 4 : 0) + (i.backsConstraint ? 2 : 0) + (i.isUnique ? 1 : 0);
    const sorted = [...group].sort((a, b) => rank(b) - rank(a) || b.scans - a.scans);
    const keep = sorted[0];
    for (const d of sorted.slice(1)) if (!d.backsConstraint && !d.isPrimary) dupDrops.push({ drop: d, keep });
  }
  if (dupDrops.length) {
    const bytes = dupDrops.reduce((a, d) => a + d.drop.bytes, 0);
    add({
      id: "duplicate-indexes", category: "cost", severity: bytes > 5 * MB ? "medium" : "low",
      title: `${dupDrops.length} duplicate index(es): ${fmtBytes(bytes)} can be dropped safely`,
      summary: "Each of these is identical to another index on the same table, which is kept. Duplicates cost disk and slow every INSERT/UPDATE with no query benefit.",
      evidence: dupDrops.map((d) => ({ drop: `${d.drop.schema}.${d.drop.index}`, size: fmtBytes(d.drop.bytes), identicalTo: d.keep.index, scansOnDropped: d.drop.scans })),
      fix: dupDrops.map((d) => `drop index concurrently if exists ${qi(d.drop.schema)}.${qi(d.drop.index)};`).join("\n"),
      fixKind: "sql", reclaimBytes: bytes,
    });
  }
  const dupNames = new Set(dupDrops.map((d) => d.drop.index));
  const unused = idx.filter((i) => i.scans === 0 && !i.isUnique && !i.isPrimary && !i.backsConstraint && !dupNames.has(i.index));
  if (unused.length) {
    const bytes = unused.reduce((a, i) => a + i.bytes, 0);
    const confident = statsAgeDays === null || statsAgeDays >= 14;
    add({
      id: "unused-indexes", category: "cost",
      severity: !confident ? "info" : bytes > 5 * MB ? "medium" : "low",
      title: `${unused.length} index(es) never used: ${fmtBytes(bytes)}`,
      summary: statsAgeDays !== null
        ? `Zero scans in the ${statsAgeDays} days since statistics were last reset. Review before dropping: an index used only by a rare report or by a replica won't show scans here.`
        : "Zero recorded scans. Review before dropping.",
      evidence: unused.sort((a, b) => b.bytes - a.bytes).map((i) => ({ index: `${i.schema}.${i.index}`, table: i.table, size: fmtBytes(i.bytes), definition: i.def })),
      fix: unused.map((i) => `drop index concurrently if exists ${qi(i.schema)}.${qi(i.index)};`).join("\n"),
      fixKind: "sql", reclaimBytes: bytes,
    });
  }
  if (indexBytes > 1.2 * tableBytes && indexBytes > 20 * MB) {
    add({
      id: "index-heavy", category: "cost", severity: "info",
      title: `Indexes (${fmtBytes(indexBytes)}) are larger than the data (${fmtBytes(tableBytes)})`,
      summary: "Not wrong on its own, but usually a sign of overlapping or speculative indexes. See the duplicate and unused index findings.",
    });
  }

  // ---------- extensions: pg_net + pg_cron ----------
  const exts = new Set((await q("extensions", Q.extensions)).map((r) => String(r.extname)));
  let netRows = 0, netBytes = 0;
  if (exts.has("pg_net")) {
    const [n] = await q("pg_net", Q.net);
    netRows = num(n?.rows);
    netBytes = num(n?.bytes);
    if (netBytes > 50 * MB || (capBytes && netBytes > 0.1 * capBytes)) {
      add({
        id: "pg-net-bloat", category: "reliability", severity: netBytes > 0.3 * capBytes ? "critical" : "high",
        title: `pg_net is storing ${fmtBytes(netBytes)} of HTTP responses`,
        summary: "Every net.http_* call keeps its response body in net._http_response. High-frequency cron jobs grow this fast. DELETE won't shrink it on disk. TRUNCATE does.",
        evidence: [{ rows: netRows, size: fmtBytes(netBytes) }],
        fix: "truncate net._http_response;", fixKind: "sql", reclaimBytes: netBytes,
      });
    }
  }

  let cronRows: Record<string, unknown>[] = [];
  let cronCallsPerDay = 0;
  const cronMeta: Record<string, unknown> = {};
  if (exts.has("pg_cron")) {
    const jobs = await q("cron.job", Q.cronJobs);
    cronRows = jobs.map((j) => {
      const fq = cronFrequency(String(j.schedule));
      if (j.active !== false) cronCallsPerDay += fq.perDayAvg;
      return {
        job: j.jobname, schedule: j.schedule, active: j.active, runsPerDay: fq.perDayAvg, runsPeakDay: fq.perDayPeak,
        usesPgNet: j.uses_pg_net === true, usesVault: j.uses_vault === true,
        inlineSecret: j.inline_jwt === true || j.inline_secret_key === true, command: j.command_preview,
      };
    });
    const leaky = cronRows.filter((c) => c.inlineSecret);
    if (leaky.length) {
      add({
        id: "cron-inline-secrets", category: "security", severity: "critical",
        title: `${leaky.length} cron job(s) embed a key or JWT in plain text`,
        summary: "cron.job.command is readable by anyone with database access and shows up in logs and dumps. Store the secret in Vault and read it with vault.decrypted_secrets at run time.",
        evidence: leaky.map((c) => ({ job: c.job, command: c.command })),
        fix: "Move the token into Vault (select vault.create_secret('<token>','name')), then reference it in the job via (select decrypted_secret from vault.decrypted_secrets where name='name').",
        fixKind: "steps",
      });
    }
    const hot = cronRows.filter((c) => c.active !== false && c.usesPgNet && Number(c.runsPeakDay) >= 300);
    if (hot.length) {
      add({
        id: "cron-high-frequency", category: "reliability", severity: "medium",
        title: `${hot.length} pg_net cron job(s) run 300+ times a day`,
        summary: "Each run stores an HTTP response row in net._http_response. At this rate the table re-bloats within days unless it's truncated regularly.",
        evidence: hot.map((c) => ({ job: c.job, schedule: c.schedule, runsOnActiveDays: c.runsPeakDay })),
      });
    }
    const [runs] = await q("cron.job_run_details", Q.cronRuns);
    cronMeta.historyRows = num(runs?.rows);
    cronMeta.historyBytes = num(runs?.bytes);
    cronMeta.runs24h = num(runs?.runs_24h);
    cronMeta.failed24h = num(runs?.failed_24h);
    if (cronRows.length && num(runs?.rows) === 0) {
      add({
        id: "cron-no-history", category: "reliability", severity: "low",
        title: "No cron run history is being kept",
        summary: `${cronRows.length} jobs are scheduled but cron.job_run_details is empty, so failed runs are invisible. If you purge it to save space, keep the last ~2 days (or truncate only above a size threshold) so failures stay visible.`,
      });
    }
    if (num(runs?.bytes) > 50 * MB) {
      add({
        id: "cron-history-bloat", category: "reliability", severity: "medium",
        title: `Cron history is using ${fmtBytes(num(runs?.bytes))}`,
        summary: "cron.job_run_details grows with every run. Trim it on a schedule.",
        fix: "delete from cron.job_run_details where end_time < now() - interval '7 days';", fixKind: "sql",
      });
    }
    if (num(runs?.failed_24h) > 0) {
      const fails = await q("cron failures", Q.cronFailures);
      add({
        id: "cron-failures", category: "reliability", severity: "medium",
        title: `${num(runs?.failed_24h)} cron run(s) failed in the last 24 hours`,
        summary: "Scheduled jobs are erroring. Check cron.job_run_details.return_message for the cause.",
        evidence: fails.map((f) => ({ job: f.jobname, failed7d: num(f.failed), runs7d: num(f.runs), lastRun: f.last_run })),
      });
    }
  }

  // ---------- security definer exposure ----------
  const secdef = await q("security definer", Q.secdef);
  const callable = secdef.filter((f) => f.is_trigger !== true);
  const anonCallable = callable.filter((f) => f.anon_exec === true);
  const authOnly = callable.filter((f) => f.anon_exec !== true && f.auth_exec === true);
  const fixFor = (rows: Record<string, unknown>[], roles: string) =>
    rows.map((f) => `revoke execute on function ${qi(String(f.schema))}.${qi(String(f.name))}(${f.args}) from ${roles};`).join("\n");
  if (anonCallable.length) {
    add({
      id: "secdef-anon", category: "security", severity: "high",
      title: `${anonCallable.length} SECURITY DEFINER function(s) can be called by anonymous users`,
      summary: "These run with the owner's privileges and are exposed at /rest/v1/rpc/<name>. The anon key is public (it ships in your app), so anyone can call them. pg_cron jobs run as postgres and are unaffected by revoking anon/authenticated.",
      evidence: anonCallable.map((f) => ({ function: `${f.schema}.${f.name}(${f.args})`, anon: true, authenticated: f.auth_exec === true })),
      fix: fixFor(anonCallable, "anon, authenticated, public"), fixKind: "sql",
    });
  }
  if (authOnly.length) {
    add({
      id: "secdef-authenticated", category: "security", severity: "medium",
      title: `${authOnly.length} SECURITY DEFINER function(s) callable by any signed-in user`,
      summary: "Any authenticated user can invoke these with the owner's privileges. Confirm each one checks auth.uid() internally.",
      evidence: authOnly.map((f) => ({ function: `${f.schema}.${f.name}(${f.args})` })),
      fix: fixFor(authOnly, "authenticated, public"), fixKind: "sql",
    });
  }
  const trig = secdef.filter((f) => f.is_trigger === true);
  if (trig.length) {
    add({
      id: "secdef-trigger-grants", category: "security", severity: "low",
      title: `${trig.length} SECURITY DEFINER trigger function(s) keep public EXECUTE`,
      summary: "Trigger functions can't be called directly through the API, so this is hygiene rather than a hole. Revoking keeps the advisor clean.",
      evidence: trig.map((f) => ({ function: `${f.schema}.${f.name}()` })),
      fix: fixFor(trig, "anon, authenticated, public"), fixKind: "sql",
    });
  }

  // ---------- RLS off ----------
  const rlsOff = await q("rls", Q.rlsOff);
  const worldReadable = rlsOff.filter((t) => t.anon_select === true);
  if (worldReadable.length) {
    add({
      id: "rls-off-anon", category: "security", severity: "critical",
      title: `${worldReadable.length} public table(s) have RLS off and are readable by anon`,
      summary: "Anyone with your public anon key can read (and possibly write) every row.",
      evidence: worldReadable.map((t) => ({ table: `${t.schema}.${t.table}` })),
      fix: worldReadable.map((t) => `alter table ${qi(String(t.schema))}.${qi(String(t.table))} enable row level security;`).join("\n"),
      fixKind: "sql",
    });
  } else if (rlsOff.length) {
    add({
      id: "rls-off", category: "security", severity: "low",
      title: `${rlsOff.length} public table(s) have RLS disabled`,
      summary: "Not currently granted to anon, but one GRANT away from being exposed. Enable RLS as a safety net.",
      evidence: rlsOff.map((t) => ({ table: `${t.schema}.${t.table}` })),
    });
  }

  // ---------- domains (before functions, so site references count as usage) ----------
  const domains: DomainReport[] = [];
  const candidateTables = tables.filter((t) => t.schema === "public").map((t) => String(t.table));
  for (const d of opts.domains ?? []) {
    domains.push(await scanDomain(d, { ownedRefs: opts.ownedRefs ?? [project.ref], candidateTables, fetchImpl: opts.fetchImpl }));
  }
  for (const d of domains) findings.push(...d.findings);
  const exposed = new Map<string, number>();
  for (const d of domains) for (const t of d.exposure?.tables ?? []) if ((t.anonReadableRows ?? 0) > 0) exposed.set(t.table, t.anonReadableRows!);
  if (exposed.size) {
    const pii = (await q("pii columns", Q.piiCols)).filter((r) => exposed.has(String(r.table)));
    if (pii.length) {
      add({
        id: "anon-pii", category: "security", severity: "critical",
        title: `Personal data is readable by anyone: ${pii.map((p) => p.table).join(", ")}`,
        summary: "Using only the public key your website ships, these tables return rows, and they contain personal-data columns. A SELECT policy of `using (true)` exposes every row and every column to the internet. Restrict the policy, and hide sensitive columns with column privileges or a view.",
        evidence: pii.map((p) => ({ table: `public.${p.table}`, rowsVisible: exposed.get(String(p.table)), sensitiveColumns: p.cols })),
        fixKind: "steps",
        fix: pii.map((p) =>
          `-- review the SELECT policies on public.${p.table} (select * from pg_policies where tablename='${p.table}')\n` +
          `-- e.g. replace "using (true)" with "to authenticated using (auth.uid() = id)", and/or:\n` +
          `revoke select on public.${qi(String(p.table))} from anon;\n` +
          `revoke select (${String(p.cols).split(", ").map(qi).join(", ")}) on public.${qi(String(p.table))} from authenticated;`
        ).join("\n\n"),
      });
    }
  }
  const siteFnRefs = new Set(domains.flatMap((d) => d.functionRefs ?? []));

  // ---------- edge functions ----------
  let fnRows: Record<string, unknown>[] = [];
  const dbFnRefs = new Set((await q("function refs", Q.fnRefs)).map((r) => String(r.slug)));
  try {
    const fns = await runner.functions();
    const cronText = cronRows.map((c) => String(c.command ?? "")).join("\n");
    const now = Date.now();
    fnRows = fns.map((f) => {
      const ageDays = Math.floor((now - num(f.updated_at)) / 86400000);
      const calledBy = [
        cronText.includes(`/${f.slug}`) ? "cron" : "",
        dbFnRefs.has(f.slug) ? "db" : "",
        siteFnRefs.has(f.slug) ? "site" : "",
      ].filter(Boolean);
      return { slug: f.slug, verifyJwt: f.verify_jwt, version: f.version, updatedDaysAgo: ageDays, calledByCron: calledBy.includes("cron"), calledBy };
    });
    const open = fnRows.filter((f) => f.verifyJwt === false);
    if (open.length) {
      add({
        id: "functions-no-jwt", category: "security", severity: "medium",
        title: `${open.length} edge function(s) accept requests without a JWT`,
        summary: "verify_jwt is off, so anyone who knows the URL can invoke them. That's fine for webhooks and public endpoints only if the function checks its own secret. Otherwise it's a cost and abuse vector.",
        evidence: open.map((f) => ({ function: f.slug, calledBy: (f.calledBy as string[]).join(", ") || "-" })),
      });
    }
    const stale = fnRows.filter((f) => Number(f.updatedDaysAgo) > 180 && !(f.calledBy as string[]).length);
    if (stale.length) {
      add({
        id: "functions-stale", category: "cost", severity: "low",
        title: `${stale.length} edge function(s) may be unused`,
        summary: `Not deployed in 6+ months, and not referenced by cron, database functions${domains.length ? " or the scanned sites" : ""}. Mobile apps, external webhooks and backend scripts are invisible to this check, so confirm before deleting.`,
        evidence: stale.map((f) => ({ function: f.slug, lastDeployDaysAgo: f.updatedDaysAgo })),
        fix: stale.map((f) => `supabase functions delete ${f.slug}`).join("\n"), fixKind: "steps",
      });
    }
  } catch (e) {
    errors.push(`functions: ${(e as Error).message}`.slice(0, 300));
  }

  // ---------- advisors (grouped by lint) ----------
  let lints: Lint[] = [];
  try {
    lints = await runner.advisors();
  } catch (e) {
    errors.push(`advisors: ${(e as Error).message}`.slice(0, 300));
  }
  const byName = new Map<string, Lint[]>();
  for (const l of lints) if (!COMPUTED_LINTS.has(l.name)) byName.set(l.name, [...(byName.get(l.name) ?? []), l]);
  for (const [name, group] of byName) {
    const l = group[0];
    const isSec = l.categories?.includes("SECURITY");
    const lvl = String(l.level).toUpperCase();
    const severity: Severity = lvl === "ERROR" ? "high" : lvl === "WARN" ? (isSec ? "medium" : "low") : "info";
    add({
      id: `lint-${name}`, category: isSec ? "security" : "performance", severity,
      title: group.length > 1 ? `${l.title} (${group.length})` : l.title,
      summary: l.description,
      evidence: group.slice(0, 25).map((g) => ({ detail: g.detail.replace(/\\`/g, "`") })),
      docs: l.remediation,
    });
  }

  // ---------- OAuth 2.1 server / AI-agent readiness (after all other findings, so blockers are known) ----------
  let oauth: Report["oauth"];
  if (opts.oauth !== false) {
    const o = await checkOAuth(project.ref, q, findings, opts.fetchImpl ?? fetch);
    oauth = o.readiness;
    findings.push(...o.findings);
  }

  // ---------- scores ----------
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  const s = {
    security: score(findings, "security"),
    performance: score(findings, "performance"),
    cost: score(findings, "cost"),
    reliability: score(findings, "reliability"),
  };
  const overall = Math.round(0.4 * s.security + 0.2 * s.performance + 0.2 * s.cost + 0.2 * s.reliability);
  const scores: Scores = { overall, grade: grade(overall), ...s };

  const reclaimable = findings.reduce((a, f) => a + (f.reclaimBytes ?? 0), 0);
  const counts: Record<string, number> = {};
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;

  return {
    schema: 1,
    generatedAt: new Date().toISOString(),
    tool: { name: "supabase-doctor", version: VERSION, mode: opts.mode ?? "unknown" },
    project,
    scores,
    metrics: {
      dbBytes, capBytes, capPct: Math.round(pct * 10) / 10, tableBytes, indexBytes, userSchemaBytes, schemas,
      statsAgeDays, reclaimableBytes: reclaimable, findingCounts: counts,
      netRows, netBytes, cronJobs: cronRows.length, cronCallsPerDay: Math.round(cronCallsPerDay), ...cronMeta,
      edgeFunctions: fnRows.length, publicFunctions: fnRows.filter((f) => f.verifyJwt === false).length,
      lints: lints.length,
    },
    findings,
    tables,
    indexes: idx.map((i) => ({ ...i, duplicateOf: dupDrops.find((d) => d.drop.index === i.index)?.keep.index ?? null, unused: unused.some((u) => u.index === i.index) })),
    cron: cronRows,
    functions: fnRows,
    domains,
    oauth,
    errors,
  };
}
