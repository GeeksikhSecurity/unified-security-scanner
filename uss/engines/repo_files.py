"""Files a repository should carry."""

from __future__ import annotations

from pathlib import PurePosixPath

from ..model import Finding, SelfTestFailed

JS_LOCKS = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "npm-shrinkwrap.json"}


def check(names: set[str]) -> list[Finding]:
    out = []

    def add(rule: str, severity: str, path: str, message: str) -> None:
        out.append(Finding(rule, severity, path, 1, message, context=path))

    for name in sorted(n for n in names if PurePosixPath(n).name == "package.json"):
        folders = [PurePosixPath(name).parent, *PurePosixPath(name).parent.parents]
        if not any(str(f / lock) in names for f in folders for lock in JS_LOCKS):
            add("repo-no-lockfile", "medium", name, "No lockfile, so installs can change without review.")
    if not names & {"LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"}:
        add("repo-no-license", "low", ".", "No licence file at the root.")
    if not names & {"AGENTS.md", "CLAUDE.md"}:
        add("repo-no-agent-guide", "low", ".", "No AGENTS.md at the root, so coding agents get no project rules.")
    return out


class RepoFiles:
    name = "repo"
    version = "built-in"

    def applies(self, repo) -> bool:
        return not repo.staged

    def selftest(self) -> None:
        if len(check({"app/package.json"})) != 3 or check({"package.json", "yarn.lock", "LICENSE", "AGENTS.md"}):
            raise SelfTestFailed("file checks gave the wrong answer")

    def scan(self, repo) -> list[Finding]:
        return check(set(repo.names()))
