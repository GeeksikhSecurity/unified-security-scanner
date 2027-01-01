"""Evidence JSON, SARIF, terminal output and the multi-repo summary."""

from __future__ import annotations

import json
import urllib.parse

from . import __version__
from .model import COVERED, SEVERITIES, EngineResult
from .policy import Policy

SCHEMA = "uss-evidence/1"


def clean(text: str) -> str:
    """Repo content can hold terminal escapes, so only print safe characters."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def evidence(repo, results: list[EngineResult], policy: Policy, verdict: str, notes: list[str], when: str, partial: bool) -> dict:
    findings = sorted((f for r in results for f in r.findings),
                      key=lambda f: (-SEVERITIES.index(f.severity), f.path, f.line, f.rule))
    return {
        "schema": SCHEMA,
        "scanner": {"name": "unified-security-scanner", "version": __version__},
        "repo": {"name": repo.root.name, "commit": repo.commit, "uncommitted_changes": repo.dirty},
        "scanned_at": when,
        "verdict": verdict,
        "partial": partial,
        "policy": {"source": policy.source, "fail_on": policy.fail_on, "optional_engines": sorted(policy.optional)},
        "engines": [r.to_dict() for r in results],
        "files_scanned": len(repo.names()),
        "files_skipped": repo.skipped,
        "notes": notes,
        "findings": [f.to_dict() for f in findings],
    }


def sarif(data: dict) -> dict:
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    scores = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}
    rules, results = {}, []
    for f in data["findings"]:
        rules.setdefault(f["rule"], {
            "id": f["rule"], "shortDescription": {"text": f["rule"]},
            "properties": {"security-severity": scores[f["severity"]], "tags": ["security", *f["controls"]]}})
        results.append({
            "ruleId": f["rule"], "level": levels[f["severity"]], "message": {"text": f["message"]},
            "partialFingerprints": {"uss/v1": f["fingerprint"]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": urllib.parse.quote(f["path"], errors="surrogateescape")}, "region": {"startLine": f["line"]}}}],
            **({"suppressions": [{"kind": "external", "justification": f["accepted"]["reason"]}]} if f["accepted"] else {}),
        })
    failures = [e for e in data["engines"] if e["status"] not in COVERED]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "unified-security-scanner", "semanticVersion": __version__,
                                "informationUri": "https://github.com/GeeksikhSecurity/unified-security-scanner",
                                "rules": list(rules.values())}},
            "invocations": [{
                "executionSuccessful": not failures,
                "toolExecutionNotifications": [
                    {"level": "error", "message": {"text": f"{e['name']}: {e['status']} {e['detail']}"}} for e in failures]}],
            "results": results}]}


def terminal(data: dict) -> str:
    out = ["Checks"]
    for e in data["engines"]:
        mark = {"ok": "ran", "not-applicable": "n/a"}.get(e["status"], "DID NOT RUN")
        optional = " (optional)" if e["name"] in data["policy"]["optional_engines"] else ""
        detail = f"  {e['status']}: {e['detail']}" if mark == "DID NOT RUN" else ""
        out.append(f"  {mark:<12} {e['name']:<10} {e['findings'] if mark == 'ran' else '-':>4} findings{optional}{detail}")
    live = [f for f in data["findings"] if not f["accepted"]]
    if live:
        out += ["", "Findings"]
        out += [f"  {f['severity'].upper():<9}{f['path']}:{f['line']}  {f['rule']}\n           {f['message']}" for f in live[:200]]
        if len(live) > 200:
            out.append(f"  ... and {len(live) - 200} more in the JSON report")
    accepted = len(data["findings"]) - len(live)
    if accepted:
        out.append(f"\n{accepted} accepted risks are listed in the JSON report.")
    out += [f"Note: {n}" for n in data["notes"]]
    if data["files_skipped"]:
        out.append(f"Note: {len(data['files_skipped'])} files were not read (symlinks or very large files).")
    words = {
        "pass": f"PASS: every required check ran, and nothing is at {data['policy']['fail_on']} or above.",
        "fail": f"FAIL: at least one finding is at {data['policy']['fail_on']} or above.",
        "incomplete": "INCOMPLETE: a required check did not run or did not read every file. This is not a clean result."}
    out += ["", words[data["verdict"]]]
    if data["verdict"] == "fail" and any(e["status"] not in COVERED for e in data["engines"]):
        out.append("Some checks also did not run, so there may be more.")
    if data["partial"]:
        out.append("Only the checks you selected were run.")
    return "\n".join("\n".join(clean(part) for part in line.split("\n")) for line in out)


def summary(reports: list[dict]) -> str:
    """One Markdown table across repositories."""
    def cell(text) -> str:
        return clean(text).replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("`", "'")

    rows = ["| Repo | Verdict | Critical | High | Medium | Low | Accepted | Checks that did not run | Scanned |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    order = {"fail": 0, "incomplete": 1, "pass": 2}
    for r in sorted(reports, key=lambda r: (order[r["verdict"]], r["repo"]["name"])):
        live = [f for f in r["findings"] if not f["accepted"]]
        counts = " | ".join(str(sum(f["severity"] == s for f in live)) for s in reversed(SEVERITIES))
        gaps = ", ".join(e["name"] for e in r["engines"] if e["status"] not in COVERED) or "none"
        verdict = r["verdict"] + (" (partial)" if r["partial"] else "")
        rows.append(f"| {cell(r['repo']['name'])} | {verdict} | {counts} | {len(r['findings']) - len(live)} | {cell(gaps)} | {cell(r['scanned_at'][:10])} |")
    return "\n".join(rows)


def write_json(path: str, data: dict) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
