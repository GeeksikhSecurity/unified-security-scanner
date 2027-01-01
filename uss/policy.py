"""Policy file, accepted risks and the final verdict."""

from __future__ import annotations

import datetime as dt
import fnmatch
import re
import tomllib
from dataclasses import dataclass, field

from .model import COVERED, ERROR, OK, SEVERITIES, UNREAD, EngineResult, at_least

POLICY_FILE = ".uss.toml"
MAX_ACCEPT_DAYS = 180

PASS, FAIL, INCOMPLETE = "pass", "fail", "incomplete"
EXIT = {PASS: 0, FAIL: 1, INCOMPLETE: 2}


class PolicyError(Exception):
    pass


@dataclass
class Policy:
    fail_on: str = "high"
    optional: set[str] = field(default_factory=set)
    accept: list[dict] = field(default_factory=list)
    source: str = "defaults"


def parse(text: str, source: str, engines: tuple[str, ...], today: dt.date | None = None) -> Policy:
    """Reject anything unclear. A typo here must not quietly weaken the gate."""
    today = today or dt.date.today()
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise PolicyError(f"{source}: {err}") from err
    unknown = set(data) - {"fail_on", "optional_engines", "accept"}
    if unknown:
        raise PolicyError(f"{source}: unknown setting {', '.join(sorted(unknown))}")
    optional, accept = data.get("optional_engines", []), data.get("accept", [])
    if not isinstance(optional, list) or not all(isinstance(e, str) for e in optional):
        raise PolicyError(f"{source}: optional_engines must be a list of names")
    if not isinstance(accept, list) or not all(isinstance(item, dict) for item in accept):
        raise PolicyError(f"{source}: write each accepted risk under [[accept]]")
    policy = Policy(data.get("fail_on", "high"), set(optional), [], source)
    if policy.fail_on not in SEVERITIES:
        raise PolicyError(f"{source}: fail_on must be one of {', '.join(SEVERITIES)}")
    if policy.optional - set(engines):
        raise PolicyError(f"{source}: unknown engine {', '.join(sorted(policy.optional - set(engines)))}")
    for i, item in enumerate(accept, 1):
        missing = {"rule", "path", "reason", "owner", "expires"} - set(item)
        if missing:
            raise PolicyError(f"{source}: accept #{i} is missing {', '.join(sorted(missing))}")
        for key in ("rule", "path", "reason", "owner"):
            if not isinstance(item[key], str) or not item[key].strip():
                raise PolicyError(f"{source}: accept #{i} needs text for {key}")
        if type(item["expires"]) is not dt.date:  # a date with a time is a different type
            raise PolicyError(f"{source}: accept #{i} expires must be a date, such as 2027-03-01")
        if not re.search(r"[a-z]", re.sub(r"\[[^\]]*\]", "", item["rule"])):
            raise PolicyError(f"{source}: accept #{i} must name a rule")
        if (item["expires"] - today).days > MAX_ACCEPT_DAYS:
            raise PolicyError(f"{source}: accept #{i} expires more than {MAX_ACCEPT_DAYS} days away")
        policy.accept.append(item)
    return policy


def apply(policy: Policy, results: list[EngineResult], today: dt.date | None = None) -> list[str]:
    """Mark accepted findings. Return notes about expired or unused entries."""
    today = today or dt.date.today()
    notes = []
    for item in policy.accept:
        if item["expires"] < today:
            notes.append(f"Accepted risk expired on {item['expires']}: {item['rule']} in {item['path']} (owner {item['owner']})")
            continue
        used = False
        for finding in (f for r in results for f in r.findings):
            if fnmatch.fnmatchcase(finding.rule, item["rule"]) and fnmatch.fnmatchcase(finding.path, item["path"]):
                finding.accepted = {k: str(item[k]) for k in ("reason", "owner", "expires")}
                used = True
        if not used:
            notes.append(f"Accepted risk no longer matches anything: {item['rule']} in {item['path']}")
    return notes


def mark_unread(results: list[EngineResult]) -> None:
    """An engine that could not read a file did not cover the repo, unless someone accepted that file."""
    for r in results:
        paths = sorted({f.path for f in r.findings if f.rule in UNREAD and f.accepted is None})
        if r.status == OK and paths:
            r.status, r.detail = ERROR, f"could not fully read {len(paths)} files, such as {paths[0]}"


def verdict(policy: Policy, results: list[EngineResult]) -> str:
    if any(f.accepted is None and at_least(f.severity, policy.fail_on) for r in results for f in r.findings):
        return FAIL
    if any(r.status not in COVERED and r.name not in policy.optional for r in results):
        return INCOMPLETE
    return PASS
