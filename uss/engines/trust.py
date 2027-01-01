"""AWS trust policies that let GitHub Actions sign in without naming who may do so.

Short-lived access is only safer than a stored key when the policy limits which
repository and workflow can use it. Only JSON policy files are read.
"""

from __future__ import annotations

import json

from ..model import Finding, SelfTestFailed

ISSUER = "token.actions.githubusercontent.com"
ACTION = "sts:assumerolewithwebidentity"


def _list(value) -> list:
    return value if isinstance(value, list) else [value]


def _statements(node):
    if isinstance(node, dict):
        if "Principal" in node and "Action" in node:
            yield node
        for value in node.values():
            yield from _statements(value)
    elif isinstance(node, list):
        for value in node:
            yield from _statements(value)


def _values(statement: dict, claim: str) -> list[str]:
    """Values a claim must match. Negative and IfExists operators limit nothing we can rely on."""
    out = []
    condition = statement.get("Condition")
    for operator, tests in (condition.items() if isinstance(condition, dict) else []):
        name = operator.lower().rpartition(":")[2]
        if name not in {"stringequals", "stringequalsignorecase", "stringlike"} or not isinstance(tests, dict):
            continue
        for key, value in tests.items():
            if key.lower() == f"{ISSUER}:{claim}":
                out += [str(v) for v in _list(value)]
    return out


def _covers(pattern: str, action: str) -> bool:
    """IAM patterns: * is any text and ? is any one character."""
    reached = {0}  # how much of the action each part of the pattern can cover
    for c in pattern.lower():
        if c == "*":
            reached = set(range(min(reached), len(action) + 1))
        else:
            reached = {i + 1 for i in reached if i < len(action) and c in ("?", action[i].lower())}
        if not reached:
            return False
    return len(action) in reached


def _too_wide(subject: str) -> bool:
    """True unless the value names one owner and one repository."""
    kind, _, rest = subject.partition(":")
    owner, _, repo = rest.partition(":")[0].partition("/")
    return kind != "repo" or not owner or not repo or any(c in owner + repo for c in "*?")


def check(text: str, path: str) -> list[Finding]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return [Finding("trust-unread", "medium", path, 1, "Not valid JSON, so its trust policy was not checked.", context="parse")]
    out = []
    for index, statement in enumerate(_statements(data)):
        principal = statement["Principal"]
        federated = _list(principal.get("Federated", [])) if isinstance(principal, dict) else []
        if statement.get("Effect") != "Allow" or not any(ISSUER in str(f) for f in federated) \
                or not any(_covers(str(a), ACTION) for a in _list(statement["Action"])):
            continue

        def add(rule: str, severity: str, message: str) -> None:
            out.append(Finding(rule, severity, path, 1, message, context=f"{index}:{rule}"))

        subjects = _values(statement, "sub")
        if not subjects:
            add("trust-no-subject", "critical", "This role trusts GitHub Actions without checking which repository is asking.")
        elif any(_too_wide(s) for s in subjects):
            add("trust-wide-subject", "high", "This role's subject check does not name a single repository.")
        audiences = _values(statement, "aud")
        if not audiences or any(c in a for a in audiences for c in "*?"):
            add("trust-no-audience", "medium", "This role does not check who the GitHub token was issued for.")
    return out


def _sample(condition: dict) -> str:
    return json.dumps({"Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
        "Principal": {"Federated": f"arn:aws:iam::111122223333:oidc-provider/{ISSUER}"}, "Condition": condition}]})


class Trust:
    name = "trust"
    version = "built-in"

    def _files(self, repo) -> list[str]:
        return [n for n in repo.names(".json") if ISSUER in repo.text(n)]

    def applies(self, repo) -> bool:
        return bool(self._files(repo))

    def selftest(self) -> None:
        good = {"StringEquals": {f"{ISSUER}:aud": "sts.amazonaws.com", f"{ISSUER}:sub": "repo:o/r:environment:release"}}
        if {f.rule for f in check(_sample({}), "bad.json")} != {"trust-no-subject", "trust-no-audience"} \
                or check(_sample(good), "good.json"):
            raise SelfTestFailed("trust policy checks gave the wrong answer")

    def scan(self, repo) -> list[Finding]:
        return [f for n in self._files(repo) for f in check(repo.text(n), n)]
