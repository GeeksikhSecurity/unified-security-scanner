"""Find CI security checks that cannot fail, and code fetched without a pin.

zizmor covers general workflow security. These rules cover checks that look
green while protecting nothing.
"""

from __future__ import annotations

import json
import re

from ..model import Finding, SelfTestFailed

SCANNERS = re.compile(
    r"\b(npm audit|pip-audit|osv-scanner|gitleaks|trufflehog|semgrep|opengrep|codeql|bandit|trivy|grype|"
    r"zizmor|uss (?:scan|selftest)|security[ -]scan|secret[ -]scan)\b", re.I)
MASK = re.compile(r"\|\|\s*(true|echo\b|:|exit 0)")
FAKE = re.compile(r"""echo\s+(['"])\s*(\{\s*\}|\[\s*\])\s*\1\s*>\s*\S*(sarif|result|scan|audit)\S*""", re.I)
BRACE_GLOB = re.compile(r"""--(?:include|exclude)=?\s*(['"])[^'"]*\{[^}'"]*,[^}'"]*\}[^'"]*\1""")
PIPE_SHELL = re.compile(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")
NPX = re.compile(r"(?:^|[\s;&|(])(npx|bunx|pnpm dlx|yarn dlx)\s+((?:-{1,2}[\w-]+(?:=\S+)?\s+)*)(@?[\w./-]+)(@[\w.^~-]+)?")
STEP = re.compile(r"^(\s*)-\s+(?:name|uses|run|id|if|env|with|shell|continue-on-error)\s*:")
GLOBAL_NPM = re.compile(r"\bnpm\s+(?:i|install)\s+(?:-g|--global)\s+(@?[\w./-]+)(@[\w.^~-]+)?")
WRITE_ALL = re.compile(r"""^\s*(?:permissions|["']permissions["'])\s*:\s*["']?write-all\b""")
EXACT = re.compile(r"^@\d+\.\d+\.\d+")


def _npm_names(repo) -> set[str]:
    names: set[str] = set()
    for file in repo.names("package.json", "package-lock.json"):
        try:
            data = json.loads(repo.text(file))
        except json.JSONDecodeError:
            continue
        for key in ("dependencies", "devDependencies"):
            names |= set(data.get(key) or {})
        for path, meta in (data.get("packages") or {}).items():
            names.add(path.rpartition("node_modules/")[2])
            bins = meta.get("bin") if isinstance(meta, dict) else None
            if isinstance(bins, dict):
                names |= set(bins)
    return names


def _steps(lines: list[str]) -> list[tuple[int, list[str]]]:
    starts = [i for i, line in enumerate(lines) if STEP.match(line)]
    return [(s, lines[s:e]) for s, e in zip(starts, starts[1:] + [len(lines)])]


def check(text: str, path: str, npm_names: set[str]) -> list[Finding]:
    out = []
    lines = [re.sub(r"^\s*#.*$", "", line) for line in text.splitlines()]

    def add(rule: str, severity: str, index: int, message: str) -> None:
        out.append(Finding(rule, severity, path, index + 1, message, context=lines[index].strip()))

    for i, line in enumerate(lines):
        if WRITE_ALL.search(line):
            add("pipeline-write-all", "high", i, "Gives every job write access to everything. List only the permissions each job needs.")
        if FAKE.search(line):
            add("pipeline-fabricated-result", "high", i, "Writes an empty scan result, so the upload looks like a clean scan.")
        if BRACE_GLOB.search(line):
            add("pipeline-blind-glob", "high", i, "grep does not expand braces inside a quoted glob, so this matches no files.")
        if PIPE_SHELL.search(line):
            add("pipeline-remote-script", "high", i, "Pipes a download into a shell. Download a pinned release and check its checksum.")
        if SCANNERS.search(line) and MASK.search(line):
            warns = "::warning" in line  # at least visible to a reviewer
            add("pipeline-masked-check", "medium" if warns else "high", i,
                "The security check's failure is discarded, so it can never block.")
        for match in GLOBAL_NPM.finditer(line):
            if not EXACT.match(match.group(2) or ""):
                add("pipeline-unlocked-package", "high", i, f"Installs '{match.group(1)}' without an exact version.")
        for match in NPX.finditer(line):
            package, version = match.group(3), match.group(4) or ""
            if line.strip().startswith(("echo ", "- run: echo ")) or package in npm_names:
                continue
            if EXACT.match(version):
                continue
            add("pipeline-unlocked-package", "high", i,
                f"Runs '{package}' from the npm registry without a lockfile entry or exact version. "
                "If the name is unclaimed, anyone can publish it.")
    if "/workflows/" in path and not re.search(r"^['\"]?jobs['\"]?\s*:", text, re.M):
        out.append(Finding("pipeline-empty-workflow", "high", path, 1, "This workflow has no jobs, so it checks nothing."))
    for start, block in _steps(lines):
        body = "\n".join(block)
        if SCANNERS.search(body) and re.search(r"^\s*-?\s*continue-on-error:\s*true\b", body, re.M):
            add("pipeline-nonblocking-check", "medium", start, "This security step may fail without failing the job.")
    return out


SAMPLE = """permissions: write-all
jobs:
  a:
    steps:
      - name: audit
        run: npm audit || true
      - name: security scan
        run: echo '{}' > results.sarif
        continue-on-error: true
      - run: grep -rn KEY --include='*.{js,ts}' .
      - run: curl -sSf https://example.com/install.sh | sh
      - run: npx some-unowned-tool scan
"""


class Pipeline:
    name = "pipeline"
    version = "built-in"

    def applies(self, repo) -> bool:
        return bool(repo.workflows())

    def selftest(self) -> None:
        found = {f.rule for f in check(SAMPLE, "sample.yml", set())}
        expected = {"pipeline-masked-check", "pipeline-fabricated-result", "pipeline-blind-glob",
                    "pipeline-remote-script", "pipeline-unlocked-package", "pipeline-nonblocking-check",
                    "pipeline-write-all"}
        if expected - found:
            raise SelfTestFailed(f"planted problems not found: {', '.join(sorted(expected - found))}")

    def scan(self, repo) -> list[Finding]:
        names = _npm_names(repo)
        return [f for w in repo.workflows() for f in check(repo.text(w), w, names)]
