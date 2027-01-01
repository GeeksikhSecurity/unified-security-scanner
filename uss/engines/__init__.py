"""Engine registry and the runner that decides whether each one is trustworthy."""

from __future__ import annotations

import time

from ..controls import controls_for
from ..model import ERROR, NOT_APPLICABLE, NOT_INSTALLED, OK, SELFTEST_FAILED, EngineResult, SelfTestFailed, ToolMissing
from .external import Gitleaks, Opengrep, Osv, Zizmor
from .mcp import Mcp
from .pipeline import Pipeline
from .repo_files import RepoFiles
from .secrets import Secrets
from .trust import Trust

ENGINES = (Secrets, Pipeline, Trust, Mcp, RepoFiles, Gitleaks, Opengrep, Osv, Zizmor)
NAMES = tuple(e.name for e in ENGINES)


def run_engine(engine, repo=None) -> EngineResult:
    """Self-test, then scan. Any failure becomes a status, never a clean result."""
    start = time.monotonic()
    result = EngineResult(engine.name, OK)
    try:
        if repo is not None and not engine.applies(repo):
            result.status, result.detail = NOT_APPLICABLE, "no matching files"
            return result
        engine.selftest()
        if repo is not None:
            result.findings = engine.scan(repo)
    except ToolMissing as err:
        result.status, result.detail = NOT_INSTALLED, str(err)
    except SelfTestFailed as err:
        result.status, result.detail = SELFTEST_FAILED, str(err)
    except Exception as err:  # noqa: BLE001 - a crash in one engine must not hide the others
        result.status, result.detail = ERROR, f"{type(err).__name__}: {err}"
    result.version = engine.version
    result.seconds = time.monotonic() - start
    for finding in result.findings:
        finding.engine = engine.name
        finding.controls = controls_for(finding.rule)
    return result


def drop_duplicates(results: list[EngineResult]) -> None:
    """Both secret engines often see the same secret. Keep the more specific one."""
    built_in: dict = {}
    for f in (f for r in results if r.name == Secrets.name for f in r.findings):
        built_in.setdefault((f.path, f.line), []).append(f.columns)

    def seen(f) -> bool:
        return any(start <= f.columns[1] and f.columns[0] <= end for start, end in built_in.get((f.path, f.line), []))

    for r in results:
        if r.name == Gitleaks.name:
            r.findings = [f for f in r.findings if not seen(f)]
