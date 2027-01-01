// uss-security sensor: run the scanner on the project and print one JSON verdict line.
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

type Finding = { severity: string; path: string; line: number; rule: string; message: string; accepted: unknown };
type Engine = { name: string; status: string };

export function main(_argv: string[]): void {
  const run = spawnSync("uss", ["scan", ".", "--json", "-"], { encoding: "utf-8", maxBuffer: 64 * 1024 * 1024 });
  if (run.error) throw new Error(`uss did not start: ${run.error.message}`);
  // Throwing gives a non-zero exit, which AI-DLC records as "could not run".
  // Do not exit 127: AI-DLC records that as a pass.
  if (run.status !== 0 && run.status !== 1) {
    let gaps = run.stderr.trim();
    try {
      const engines: Engine[] = JSON.parse(run.stdout).engines;
      gaps = engines.filter((e) => e.status !== "ok" && e.status !== "not-applicable").map((e) => `${e.name}: ${e.status}`).join(", ");
    } catch { /* keep stderr */ }
    throw new Error(`security scan incomplete: ${gaps}`);
  }
  const report = JSON.parse(run.stdout);
  const rank = ["low", "medium", "high", "critical"];
  const blocking = (report.findings as Finding[]).filter(
    (f) => !f.accepted && rank.indexOf(f.severity) >= rank.indexOf(report.policy.fail_on));
  console.log(JSON.stringify({
    pass: report.verdict === "pass",
    findings: blocking.map((f) => `${f.severity} ${f.path}:${f.line} ${f.rule}: ${f.message}`),
    findings_count: blocking.length,
  }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main(process.argv.slice(2));
