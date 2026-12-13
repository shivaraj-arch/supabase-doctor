#!/usr/bin/env node
// Usage: node bin/doctor-local.ts --workdir <linked supabase dir> --ref <project-ref> [--domain example.com]... [--cap-mb 500] [--out report.json]
import { writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { cliRunner } from "./cli-runner.ts";
import { runDoctor } from "../supabase/functions/_shared/doctor/engine.ts";

const { values } = parseArgs({
  options: {
    workdir: { type: "string", default: "." },
    ref: { type: "string" },
    domain: { type: "string", multiple: true, default: [] },
    "cap-mb": { type: "string", default: "500" },
    out: { type: "string", default: "report.json" },
  },
});
if (!values.ref) {
  console.error("--ref <project-ref> is required");
  process.exit(2);
}

const report = await runDoctor(cliRunner(values.workdir!, values.ref), {
  capBytes: Number(values["cap-mb"]) * 1024 * 1024,
  domains: values.domain as string[],
  mode: "cli",
});
await writeFile(values.out!, JSON.stringify(report, null, 2));

const s = report.scores;
console.log(`${report.project.name} (${report.project.ref}): ${s.grade} ${s.overall}/100  security ${s.security} · performance ${s.performance} · cost ${s.cost} · reliability ${s.reliability}`);
for (const f of report.findings) console.log(`  [${f.severity.padEnd(8)}] ${f.category.padEnd(11)} ${f.title}`);
if (report.errors.length) console.log(`errors:\n  ${report.errors.join("\n  ")}`);
console.log(`→ ${values.out}`);
