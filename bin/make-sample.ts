// Writes the public sample report from the synthetic mock project (no real data).
import { writeFile } from "node:fs/promises";
import { runDoctor } from "../supabase/functions/_shared/doctor/engine.ts";
import { mockFetch, mockRunner } from "../test/mock.ts";

const out = process.argv[2] ?? "sample-report.json";
const rep = await runDoctor(mockRunner(), { domains: ["shop.example.com", "old.example.com"], fetchImpl: mockFetch, mode: "sample" });
await writeFile(out, JSON.stringify(rep, null, 2));
console.log(`${rep.scores.grade} ${rep.scores.overall} · ${rep.findings.length} findings → ${out}`);
