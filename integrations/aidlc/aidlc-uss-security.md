---
id: uss-security
kind: deterministic
command: bun .claude/tools/aidlc-sensor-uss-security.ts
default_severity: blocking
description: Security checks ran and found nothing at the blocking level
category: security
fire_on: gate
input_schema:
  output_path: string
  stage_slug: string
output_schema:
  pass: boolean
  findings: string[]
  findings_count: number
timeout_seconds: 900
---

# uss-security

Runs `uss scan` on the whole repository before a person is asked to approve the
stage. If a required check could not run, the sensor reports that it could not
run. It never reports a pass.
