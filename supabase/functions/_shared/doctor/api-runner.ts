// Runner backed by the Supabase Management API (OAuth access token or personal access token).
import type { EdgeFn, Lint, ProjectInfo, Runner } from "./types.ts";

const API = "https://api.supabase.com";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function mgmt<T>(token: string, path: string, init: RequestInit = {}, f: typeof fetch = fetch): Promise<T> {
  const res = await f(`${API}${path}`, {
    ...init,
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...(init.headers ?? {}) },
  });
  const text = await res.text();
  if (!res.ok) throw new ApiError(res.status, `${init.method ?? "GET"} ${path.replace(/[a-z0-9]{20}/, "<ref>")} → ${res.status}: ${text.slice(0, 200)}`);
  return (text ? JSON.parse(text) : null) as T;
}

export function apiRunner(token: string, ref: string, f: typeof fetch = fetch): Runner {
  let readOnly = true; // prefer the read-only query endpoint; fall back if this API version lacks it
  return {
    async project(): Promise<ProjectInfo> {
      const p = await mgmt<Record<string, unknown>>(token, `/v1/projects/${ref}`, {}, f);
      return { ref, name: String(p.name ?? ref), region: p.region as string | undefined, status: p.status as string | undefined };
    },
    async sql(query: string) {
      const body = JSON.stringify({ query });
      if (readOnly) {
        try {
          return await mgmt<Record<string, unknown>[]>(token, `/v1/projects/${ref}/database/query/read-only`, { method: "POST", body }, f);
        } catch (e) {
          if (!(e instanceof ApiError) || (e.status !== 404 && e.status !== 405)) throw e;
          readOnly = false;
        }
      }
      return await mgmt<Record<string, unknown>[]>(token, `/v1/projects/${ref}/database/query`, { method: "POST", body }, f);
    },
    async advisors(): Promise<Lint[]> {
      const [sec, perf] = await Promise.all(["security", "performance"].map((k) =>
        mgmt<{ lints?: Lint[] }>(token, `/v1/projects/${ref}/advisors/${k}`, {}, f).catch(() => ({ lints: [] as Lint[] }))
      ));
      return [...(sec.lints ?? []), ...(perf.lints ?? [])];
    },
    async functions(): Promise<EdgeFn[]> {
      return await mgmt<EdgeFn[]>(token, `/v1/projects/${ref}/functions`, {}, f);
    },
  };
}
