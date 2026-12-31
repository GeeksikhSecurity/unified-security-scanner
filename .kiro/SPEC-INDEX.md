# Process mapping: spec index

Status: planned. No code exists yet.

| Order | Spec | What it adds | Needs |
| --- | --- | --- | --- |
| 0 | Scanner v3 ([#7](https://github.com/GeeksikhSecurity/unified-security-scanner/pull/7) into [#6](https://github.com/GeeksikhSecurity/unified-security-scanner/pull/6), then #6 into `main`) | The evidence record these specs read | Review and merge |
| 1 | [process-map-engine](specs/process-map-engine/requirements.md) | `uss map`: a repo's real security process, worked out from its files and scan evidence, then drawn by Claude's visual skills | v3 |
| 2 | [security-workflow-library](specs/security-workflow-library/requirements.md) | Ready-made processes for own repos and client work, joined to the derived map | 1 |
| 3 | [tiered-scan-reports](specs/tiered-scan-reports/requirements.md) | Five report profiles, each adding value to the same scan | 1, 2 |
| 4 | [actions-hardening](specs/actions-hardening/requirements.md) | 2026 GitHub Actions advice that v3 does not cover yet. Tasks 1 and 2 can start as soon as v3 merges | v3; later tasks need 1 and 2 |

Shared words and rules: [steering/process-mapping.md](steering/process-mapping.md).

## Baseline these specs are built on

Scanner v3 (`4099dbe`) was run on `main` (`55fbb0f`) on 2026-12-31.

| Measure | Result |
| --- | --- |
| Verdict | Fail: 65 critical, 54 high, 29 medium, 6 low |
| Checks that did not run | None |
| Critical findings in one old report, `final-scan/results.json` | 61 of 65 |
| Known-vulnerable packages in the 2.x lockfile, which v3 deletes | 14 findings, 3 critical |
| CI process | 5 workflows, 11 jobs, 73 steps |
| CI steps that weaken or fake a check (`pipeline-*`) | 14 |

Reading the same workflows as a process showed three problems that v3 does not report:

1. **An alert that can never fire.** In `enhanced-security-scan.yml`, the critical-findings
   alert (line 320) reads `needs.stage3-validation.outputs.critical-count`. That job declares
   no outputs, and the step that sets the value always sets it to 0 (line 176).
2. **A release with no security check.** `release.yml` goes from tag to `pnpm publish`
   with no security step on the path.
3. **Tests that cannot fail.** `test.yml` line 37 runs `npm test || echo "Tests not configured"`.
   The v3 rule for masked checks looks only for security tools.

These three are the first acceptance tests for the mapper.
