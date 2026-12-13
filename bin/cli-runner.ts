// Runner backed by the Supabase CLI (`supabase ... --linked`). Local development / self-scan mode.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { EdgeFn, Lint, ProjectInfo, Runner } from "../supabase/functions/_shared/doctor/types.ts";

const run = promisify(execFile);

function parseJson(out: string): unknown {
  const i = out.search(/[\[{]/);
  if (i < 0) throw new Error(`no JSON in CLI output: ${out.slice(0, 200)}`);
  return JSON.parse(out.slice(i));
}

export function cliRunner(workdir: string, ref: string): Runner {
  const sb = async (args: string[]) => {
    const { stdout } = await run("supabase", args, { maxBuffer: 64 * 1024 * 1024, env: { ...process.env, SUPABASE_TELEMETRY_DISABLED: "1" } });
    return stdout;
  };
  return {
    async project(): Promise<ProjectInfo> {
      const list = parseJson(await sb(["projects", "list", "-o", "json"])) as Record<string, unknown>[];
      const p = list.find((x) => x.ref === ref || x.id === ref);
      return { ref, name: String(p?.name ?? ref), region: p?.region as string | undefined, status: p?.status as string | undefined };
    },
    async sql(query: string) {
      const out = parseJson(await sb(["--workdir", workdir, "db", "query", "--linked", query])) as { rows?: Record<string, unknown>[] } | Record<string, unknown>[];
      return Array.isArray(out) ? out : out.rows ?? [];
    },
    async advisors(): Promise<Lint[]> {
      return parseJson(await sb(["--workdir", workdir, "db", "advisors", "--linked", "--output-format", "json"])) as Lint[];
    },
    async functions(): Promise<EdgeFn[]> {
      return parseJson(await sb(["functions", "list", "--project-ref", ref, "-o", "json"])) as EdgeFn[];
    },
  };
}
