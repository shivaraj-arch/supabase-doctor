# Supabase Doctor

A **read-only** health, cost and security check-up for Supabase projects.

Supabase Doctor looks at a project the way an attacker, a billing page and an on-call engineer would. It reports:
- tables whose personal data anyone can read with your public key
- `SECURITY DEFINER` functions that anonymous users can call
- duplicate and unused indexes, with the storage you would get back
- runaway cron jobs and hidden `pg_net` bloat
- secrets written into the database
- keys your website ships, and DNS records that can be taken over

For most findings it also gives you the SQL to fix the problem. **You decide whether to run it. The Doctor never changes your project.**

> Not affiliated with, endorsed by or sponsored by Supabase, Inc. "Supabase" is a trademark of Supabase, Inc.

---

## Why you can trust it with your project

- **Read-only by construction.** Every database query the engine sends is a `SELECT`. A test (`test/engine.test.ts`) parses every query and fails the build if any of them could write.
- **Fixes are text, not actions.** Suggested SQL is shown for you to review and run yourself.
- **Nothing is stored.** In hosted mode the access token is held only as an encrypted blob in your own browser tab. The server keeps no database, no logs of results, and no tokens.
- **Least privilege.** Hosted mode asks only for *Read* access to Projects, Database and Edge Functions. Users choose which projects it can see, and can revoke access at any time in the Supabase dashboard.
- **Polite website probes.**
  - Website checks only test projects you own, and only with the key your site already ships publicly.
  - They send `HEAD` requests with `count=exact`, so no table data is downloaded.
  - RPC functions are listed but never called.
  - Every fetch is guarded against SSRF: no private, loopback or metadata addresses, every redirect is checked again, and there are size and time limits.

## What it checks

| Area | Checks |
|---|---|
| **Security** | Tables with personal-data columns readable with the public (anon) key · RLS disabled · `SECURITY DEFINER` functions executable by `anon` / `authenticated` · secrets inline in `cron.job` commands · `service_role` / `sb_secret_` keys in website JavaScript · Edge Functions without JWT verification · dangling DNS (subdomain takeover) · missing security headers · all Supabase security advisor lints |
| **Cost** | Duplicate indexes (never suggests dropping one that backs a constraint) · indexes never used · index-heavy tables · Edge Functions that look unused (not referenced by cron, database functions or your scanned sites) |
| **Reliability** | Database size against the plan cap · bloat in system schemas · `net._http_response` growth · cron frequency, failures and history retention · dead tuples |
| **Performance** | All Supabase performance advisor lints, grouped |
| **Third-party & AI readiness** | Whether the project is ready to act as an [OAuth 2.1 provider](https://supabase.com/docs/guides/auth/oauth-server) for third-party apps and AI agents (MCP): server enabled, asymmetric signing keys, dynamic client registration, HTTPS redirect URIs, client-aware RLS policies, blocking security findings. Each item comes with setup steps. |

Each finding has a severity (critical, high, medium or low), evidence and a fix. The project gets a score from 0 to 100 overall and one per area, plus a letter grade.

## Quick start: scan your own project from the terminal

You need Node.js 23.6 or newer and the [Supabase CLI](https://supabase.com/docs/guides/cli), logged in. The full steps are in [INSTALL.md](INSTALL.md).

```sh
git clone https://github.com/shivaraj-arch/supabase-doctor.git
cd supabase-doctor
npm test   # optional: runs the test suite against a synthetic project

node bin/doctor-local.ts --workdir ../my-app --ref <project-ref> \
  --domain app.example.com --out report.json
```

`--workdir` is a folder where `supabase link` has already been run for that project. The CLI prints a summary and writes the full report to `report.json`. Here is the output for the synthetic test project:

```
Acme Store (sample) (qxmplsamplerefabcdeq): D 47/100  security 9 · performance 94 · cost 82 · reliability 42
  [critical] reliability pg_net is storing 214.0 MB of HTTP responses
  [critical] security    1 cron job(s) embed a key or JWT in plain text
  [critical] security    Personal data is readable by anyone: profiles
  [high    ] reliability 241.0 MB is in system schemas you can't see in the Table Editor
  ...
```

## Two ways to run it

| | **CLI mode** | **Hosted mode** (Connect Supabase) |
|---|---|---|
| Who it's for | Scanning your own projects | Offering scans to other people through a web page |
| Access | Your logged-in Supabase CLI | Supabase Management API OAuth, which each user approves |
| Runs where | Your machine | A Supabase Edge Function you deploy |
| Setup | [INSTALL.md, part 1](INSTALL.md#part-1--cli-mode) | [INSTALL.md, part 2](INSTALL.md#part-2--hosted-mode-connect-supabase) |

Both modes run the same engine and produce the same report.

## Report format

A scan returns one JSON document (`schema: 1`):

```jsonc
{
  "schema": 1,
  "generatedAt": "2026-12-13T10:00:00.000Z",
  "tool": { "name": "supabase-doctor", "version": "0.1.0", "mode": "cli" },
  "project": { "ref": "…", "name": "…", "region": "…" },
  "scores": { "overall": 47, "grade": "D", "security": 9, "performance": 94, "cost": 82, "reliability": 42 },
  "findings": [
    { "id": "anon-pii", "category": "security", "severity": "critical",
      "title": "…", "summary": "…", "evidence": [ … ], "fix": "-- SQL you can review and run", "docs": "https://…" }
  ],
  "metrics": { … }, "tables": [ … ], "indexes": [ … ], "cron": [ … ], "functions": [ … ],
  "domains": [ … ], "oauth": { "checklist": [ … ], "score": 0 }, "errors": [ ]
}
```

All the types are in [`supabase/functions/_shared/doctor/types.ts`](supabase/functions/_shared/doctor/types.ts). The report is plain JSON, so you can diff it between runs, check it in CI, or render it with any dashboard.

## Project layout

```
supabase/functions/_shared/doctor/   the engine (web-standard APIs only: runs in Node and Deno)
  engine.ts      queries, findings, scoring
  domain.ts      website scan: shipped keys, exposure probe, headers, dangling DNS, SSRF guard
  oauth.ts       OAuth 2.1 server / AI-agent readiness checklist
  cron.ts        cron schedule frequency
  api-runner.ts  Management API runner (hosted mode)
  types.ts       report types
supabase/functions/doctor/index.ts   hosted mode: OAuth login, callback, /api/projects, /api/scan
bin/doctor-local.ts                  CLI entry point
bin/cli-runner.ts                    Supabase CLI runner
bin/make-sample.ts                   writes a sample report from the synthetic test project
test/                                tests and the synthetic "Acme Store" project
```

## Develop

```sh
npm test                                   # node --test with a synthetic mock project; no network, no Supabase account
node bin/make-sample.ts sample-report.json # sample report from the same fictional data
```

The engine uses only TypeScript that Node can strip without a build step: no enums, no parameter properties, and relative `.ts` imports. That's why the same files run under Node (CLI) and Deno (Edge Functions). Please keep it that way.

Contributions are welcome. A new check needs:
1. a finding with evidence and a suggested fix
2. a fixture in `test/mock.ts`
3. read-only queries only; the test suite enforces this

Report security issues in the Doctor itself privately, through GitHub's **Report a vulnerability** button on this repository, not as a public issue.

## License

[Apache License 2.0](LICENSE). See also [NOTICE](NOTICE).
