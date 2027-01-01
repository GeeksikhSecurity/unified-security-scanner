"""Command line: scan, selftest, lock and summary."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from . import __version__, policy, report
from .engines import ENGINES, NAMES, drop_duplicates, run_engine
from .engines.mcp import LOCK_FILE, build_lock, collect
from .controls import controls_for
from .model import OK, EngineResult, at_least
from .repo import Repo, RepoError, git


def _policy(repo: Repo, ref: str | None) -> policy.Policy:
    if ref:
        if ref.startswith("-"):
            raise policy.PolicyError("--policy-ref must be a branch, tag or commit")
        git(repo.root, "rev-parse", "--verify", f"{ref}^{{commit}}")
        repo.base = ref
        text = repo.at_base(policy.POLICY_FILE)
        if text is None:
            return policy.Policy(source=f"defaults ({ref} has no {policy.POLICY_FILE})")
        return policy.parse(text, f"{ref}:{policy.POLICY_FILE}", NAMES)
    if repo.staged:  # judge staged content by the staged policy, not by an edit that will not be committed
        text = repo.staged_text(policy.POLICY_FILE)
        return policy.parse(text, f"staged {policy.POLICY_FILE}", NAMES) if text is not None else policy.Policy()
    path = repo.root / policy.POLICY_FILE
    return policy.parse(path.read_text(encoding="utf-8"), policy.POLICY_FILE, NAMES) if path.is_file() else policy.Policy()


def scan(args) -> int:
    repo = Repo(args.path, staged=args.staged)
    rules = _policy(repo, args.policy_ref)
    if args.fail_on:
        if (args.policy_ref or args.staged) and not at_least(rules.fail_on, args.fail_on):
            raise policy.PolicyError(f"--fail-on {args.fail_on} is weaker than the {rules.fail_on} set by the policy")
        rules.fail_on = args.fail_on
    chosen = args.only.split(",") if args.only else list(NAMES)
    if set(chosen) - set(NAMES):
        raise policy.PolicyError(f"unknown engine; choose from {', '.join(NAMES)}")
    results = [run_engine(e(), repo) for e in ENGINES if e.name in chosen]
    drop_duplicates(results)
    large = repo.too_large()
    if large:
        for finding in large:
            finding.engine, finding.controls = "files", controls_for(finding.rule)
        results.append(EngineResult("files", OK, version="built-in", findings=large))
    notes = policy.apply(rules, results)
    policy.mark_unread(results)
    outcome = policy.verdict(rules, results)
    when = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    data = report.evidence(repo, results, rules, outcome, notes, when, partial=set(chosen) != set(NAMES) or args.staged)
    if args.sarif:
        report.write_json(args.sarif, report.sarif(data))
    if args.json == "-":
        print(json.dumps(data))
    else:
        if args.json:
            report.write_json(args.json, data)
        print(report.terminal(data))
    return policy.EXIT[outcome]


def selftest(_args) -> int:
    results = [run_engine(e()) for e in ENGINES]
    for r in results:
        print(f"{'ok' if r.status == OK else 'PROBLEM':<8} {r.name:<10} {report.clean(r.version)}  {report.clean(r.detail)}".rstrip())
    return 0 if all(r.status == OK for r in results) else 2


def lock(args) -> int:
    repo = Repo(args.path)
    tools, findings = collect(repo)
    unread = [f.path for f in findings if f.rule == "mcp-unparsed-file"]
    unread += [f.path for f in repo.too_large() if f.path.endswith((".py", ".ts", ".js", ".mjs", ".tsx"))]
    if unread:
        raise policy.PolicyError(f"cannot lock the tools, because {unread[0]} could not be read or parsed")
    (repo.root / LOCK_FILE).write_text(build_lock(tools))
    print(f"Locked {len(tools)} tool definitions in {LOCK_FILE}. Review the change before you commit it.")
    return 0


def summary(args) -> int:
    reports = [json.loads(Path(p).read_text()) for p in args.reports]
    bad = [p for p, r in zip(args.reports, reports) if not isinstance(r, dict) or r.get("schema") != report.SCHEMA]
    if bad:
        raise policy.PolicyError(f"not a scanner report: {', '.join(bad)}")
    try:
        print(report.summary(reports))
    except (AttributeError, KeyError, TypeError) as err:
        raise policy.PolicyError(f"a report is damaged: {type(err).__name__} {err}") from err
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="uss", description="Run security checks and prove that they ran.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(required=True)
    p = commands.add_parser("scan", help="scan a repository (exit 0 pass, 1 findings, 2 incomplete)")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--only", metavar="ENGINES", help=f"comma-separated: {','.join(NAMES)}")
    p.add_argument("--staged", action="store_true", help="scan only staged content, for a pre-commit hook")
    p.add_argument("--fail-on", choices=["low", "medium", "high", "critical"])
    p.add_argument("--policy-ref", metavar="REF", help="read .uss.toml and the MCP lock from this commit, so a pull request cannot weaken them")
    p.add_argument("--json", metavar="FILE", help="write the evidence record; - for stdout")
    p.add_argument("--sarif", metavar="FILE")
    p.set_defaults(run=scan)
    commands.add_parser("selftest", help="check that every engine finds its planted sample").set_defaults(run=selftest)
    p = commands.add_parser("lock", help="record the reviewed MCP tool definitions")
    p.add_argument("path", nargs="?", default=".")
    p.set_defaults(run=lock)
    p = commands.add_parser("summary", help="combine reports from several repos into one table")
    p.add_argument("reports", nargs="+")
    p.set_defaults(run=summary)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (policy.PolicyError, RepoError, OSError, UnicodeError, json.JSONDecodeError) as err:
        print(f"uss: {report.clean(err)}", file=sys.stderr)
        return 2
