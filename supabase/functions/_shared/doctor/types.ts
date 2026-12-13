// Shared types for Supabase Doctor. Erasable TypeScript only (runs on Node >=23 and Deno).

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Category = "security" | "performance" | "cost" | "reliability";

export interface Finding {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  summary: string;
  evidence?: Record<string, unknown>[];
  fix?: string;
  fixKind?: "sql" | "steps";
  reclaimBytes?: number;
  docs?: string;
}

/** A Splinter lint as returned by the Management API advisors endpoints / `supabase db advisors`. */
export interface Lint {
  name: string;
  title: string;
  level: string; // ERROR | WARN | INFO
  facing?: string;
  categories: string[]; // SECURITY | PERFORMANCE
  description: string;
  detail: string;
  remediation?: string;
  metadata?: Record<string, unknown>;
  cache_key?: string;
}

export interface EdgeFn {
  slug: string;
  name?: string;
  verify_jwt: boolean;
  updated_at: number; // epoch ms
  version: number;
  status?: string;
}

export interface ProjectInfo {
  ref: string;
  name: string;
  region?: string;
  status?: string;
}

/** Data source abstraction: Supabase CLI (local) or Management API (OAuth / PAT). */
export interface Runner {
  project(): Promise<ProjectInfo>;
  sql(query: string): Promise<Record<string, unknown>[]>;
  advisors(): Promise<Lint[]>;
  functions(): Promise<EdgeFn[]>;
}

export interface KeyFinding {
  kind: "jwt" | "publishable" | "secret";
  role?: string;
  ref?: string;
  masked: string;
  foundIn: string;
}

export interface TableExposure {
  table: string;
  anonReadableRows: number | null;
  status: number;
}

export interface DomainReport {
  url: string;
  finalUrl?: string;
  status?: number;
  scriptsScanned: number;
  supabaseRefs: string[];
  keys: KeyFinding[];
  ownedRefs: string[];
  headers: Record<string, boolean>;
  functionRefs?: string[]; // edge function slugs referenced by the site's code
  exposure?: { ref: string; tables: TableExposure[]; rpcs: string[] };
  findings: Finding[];
  error?: string;
}

export interface Scores {
  overall: number;
  grade: string;
  security: number;
  performance: number;
  cost: number;
  reliability: number;
}

export type CheckStatus = "pass" | "fail" | "warn" | "todo" | "manual";

export interface ReadinessCheck {
  id: string;
  label: string;
  status: CheckStatus;
  detail: string;
  how?: string; // setup instructions (dashboard path, config.toml, SQL)
}

/** Readiness of the project's Supabase Auth OAuth 2.1 server for third-party apps, MCP servers and AI agents. */
export interface OAuthReadiness {
  enabled: boolean;
  issuer: string;
  discoveryUrl: string;
  dynamicRegistration: boolean | null;
  signingAlgs: string[];
  clients: { name: string; type: string; registration: string; redirectUris: string[]; createdAt: string }[];
  clientAwarePolicies: number;
  activeGrants: number | null;
  oauthSessions: number | null;
  checklist: ReadinessCheck[];
  score: number; // % of checklist passed
}

export interface Report {
  schema: 1;
  generatedAt: string;
  tool: { name: string; version: string; mode: string };
  project: ProjectInfo;
  scores: Scores;
  metrics: Record<string, unknown>;
  findings: Finding[];
  tables: Record<string, unknown>[];
  indexes: Record<string, unknown>[];
  cron: Record<string, unknown>[];
  functions: Record<string, unknown>[];
  domains: DomainReport[];
  oauth?: OAuthReadiness;
  errors: string[];
}
