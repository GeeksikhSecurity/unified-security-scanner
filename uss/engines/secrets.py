"""Built-in secret detection. Fast enough for a pre-commit hook."""

from __future__ import annotations

import re

from ..model import Finding, SelfTestFailed

PATTERNS: dict[str, str] = {
    "aws-access-key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "github-token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    "github-fine-grained-token": r"\bgithub_pat_[A-Za-z0-9_]{60,}\b",
    "anthropic-key": r"\bsk-ant-[A-Za-z0-9_-]{40,}",
    "openai-key": r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{48}\b",
    "google-api-key": r"\bAIza[0-9A-Za-z_-]{35}",
    "slack-token": r"\bxox[abeprs]-[A-Za-z0-9-]{20,}",
    "stripe-live-key": r"\b[rs]k_live_[0-9A-Za-z]{20,}",
    "npm-token": r"\bnpm_[A-Za-z0-9]{36}\b",
    "pypi-token": r"\bpypi-AgEI[A-Za-z0-9_-]{50,}",
    "huggingface-token": r"\bhf_[A-Za-z]{34}\b",
    "sendgrid-key": r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
    # Needs key material after the header, so prose that names the header is ignored.
    "private-key": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----(?:\\n|\s)+"
                   r"(?:[A-Za-z0-9+/=]{40,}|(?:[A-Za-z0-9+/=]{16,}(?:\\n|\s)+){2}[A-Za-z0-9+/=]{8,})",
}
COMPILED = {name: re.compile(p) for name, p in PATTERNS.items()}


def _is_placeholder(value: str) -> bool:
    body = re.sub(r"^[A-Za-z]+[-_]", "", value)
    return value.endswith("EXAMPLE") or len(set(body)) < 8


def samples() -> dict[str, str]:
    """Fake credentials, assembled at run time so no file ever contains one."""
    mix = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU1vW0xYz"
    upper = "Q7W3E9R5T1Y8U2I6"
    long = mix * 3
    begin = "-----BEGIN " + "PRIVATE KEY-----"
    return {
        "aws-access-key": "ASIA" + upper,
        "github-token": "gho_" + long[:36],
        "github-fine-grained-token": "github_pat_" + long[:70],
        "anthropic-key": "sk-ant-" + long[:60],
        "openai-key": "sk-proj-" + long[:60],
        "google-api-key": "AIza" + long[:35],
        "slack-token": "xoxb-" + long[:30],
        "stripe-live-key": "sk_live_" + long[:24],
        "npm-token": "npm_" + long[:36],
        "pypi-token": "pypi-AgEI" + long[:60],
        "huggingface-token": "hf_" + ("abcdefghijklmnopqrstuvwxyzABCDEFGH"),
        "sendgrid-key": "SG." + long[:22] + "." + long[:43],
        "private-key": begin + "\n" + long[:64],
    }


def find(text: str, path: str) -> list[Finding]:
    out = []
    for name, regex in COMPILED.items():
        for match in regex.finditer(text):
            if name != "private-key" and _is_placeholder(match.group(0)):
                continue
            line = text.count("\n", 0, match.start()) + 1
            column = match.start() - text.rfind("\n", 0, match.start())
            # The value never leaves this function: not in the message, not hashed.
            out.append(Finding(
                f"secret-{name}", "critical", path, line,
                f"Possible {name.replace('-', ' ')}. Revoke it at the provider, then remove it.",
                columns=(column, column + len(match.group(0))),
            ))
    return out


class Secrets:
    name = "secrets"
    version = "built-in"

    def applies(self, repo) -> bool:
        return True

    def selftest(self) -> None:
        for name, value in samples().items():
            if not any(f.rule == f"secret-{name}" for f in find(f"key = '{value}'", "sample")):
                raise SelfTestFailed(f"planted {name} was not found")

    def scan(self, repo) -> list[Finding]:
        out = []
        for name in repo.names():
            if not repo.is_binary(name):
                out += find(repo.text(name), name)
        return out
