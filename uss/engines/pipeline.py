"""Find CI security checks that cannot fail, and code fetched without a pin.

zizmor covers general workflow security. These rules cover checks that look
green while protecting nothing.
"""

from __future__ import annotations

import json
import re

from ..model import Finding, SelfTestFailed
from .repo_files import has_lockfile

SCANNERS = re.compile(
    r"\b(npm audit|pip-audit|osv-scanner|gitleaks|trufflehog|semgrep|opengrep|codeql|bandit|trivy|grype|"
    r"zizmor|uss (?:scan|selftest)|security[ -]scan|secret[ -]scan)\b", re.I)
MASK = re.compile(r"\|\|\s*(true|echo\b|:|exit 0)")
FAKE = re.compile(r"""echo\s+(['"])\s*(\{\s*\}|\[\s*\])\s*\1\s*>\s*\S*(sarif|result|scan|audit)\S*""", re.I)
BRACE_GLOB = re.compile(r"""--(?:include|exclude)=?\s*(['"])[^'"]*\{[^}'"]*,[^}'"]*\}[^'"]*\1""")
OPTIONS = r"(?:-\S+\s+(?:[^-\s|=][^\s|=]*\s+)?|\w+=\S*\s+)*"  # such as -u root, -i or NAME=value
PIPE_SHELL = re.compile(rf"\b(curl|wget)\b[^|\n]*\|\s*(?:sudo\s+{OPTIONS})?(?:(?:\S*/)?env\s+{OPTIONS})?(?:\S*/)?(ba|z|da)?sh\b")
QUOTED_ECHO = re.compile(r"""\becho\s+(?:"[^"$`]*"|'[^']*')""")  # text that is printed, not run
NEVER_FAILS = r"continue-on-error:\s*(?:true\b|\$\{\{\s*true\s*\}\})"
NPX = re.compile(r"(?:^|[\s;&|(])(npx|bunx|pnpm dlx|yarn dlx)\s+((?:-{1,2}[\w-]+(?:=\S+)?\s+)*)(@?[\w./-]+)(@[\w.^~-]+)?")
STEP = re.compile(r"^(\s*)-\s+(?:name|uses|run|id|if|env|with|shell|continue-on-error)\s*:")
GLOBAL_NPM = re.compile(r"\bnpm\s+(?:i|install)\s+(?:-g|--global)\s+(@?[\w./-]+)(@[\w.^~-]+)?")
WRITE_ALL = re.compile(r"""^\s*(?:permissions|["']permissions["'])\s*:\s*["']?write-all\b""")
EXACT = re.compile(r"^@\d+\.\d+\.\d+")


def _npm_names(repo) -> set[str]:
    """Packages whose version a lockfile holds."""
    names: set[str] = set()
    for file in repo.names("package.json", "package-lock.json", "npm-shrinkwrap.json"):
        if file.endswith("package.json") and not has_lockfile(file, repo.names()):
            continue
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


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _steps(lines: list[str]) -> list[tuple[int, list[str]]]:
    starts = [i for i, line in enumerate(lines) if STEP.match(line)]
    out = []
    for start, end in zip(starts, starts[1:] + [len(lines)]):
        # The last step of a job ends where the next job begins.
        stop = next((i for i in range(start + 1, end) if lines[i].strip() and _indent(lines[i]) <= _indent(lines[start])), end)
        out.append((start, lines[start:stop]))
    return out


def _jobs_line(lines: list[str]) -> int | None:
    return next((i for i, line in enumerate(lines) if re.match(r"""['"]?jobs['"]?\s*:""", line)), None)


def _jobs(lines: list[str]) -> list[tuple[int, list[str]]] | None:
    """Each job with the line it starts on, or None when they are written inline."""
    top = _jobs_line(lines)
    if top is None:
        return []
    inline = re.sub(r"\s#.*$", "", lines[top]).partition(":")[2].strip()
    if inline and not re.fullmatch(r"&\S+", inline):
        return [] if re.fullmatch(r"\{\s*\}|null|~", inline) else None
    end = next((i for i in range(top + 1, len(lines)) if lines[i].strip() and not _indent(lines[i])), len(lines))
    body = [i for i in range(top + 1, end) if lines[i].strip()]
    starts = [i for i in body if _indent(lines[i]) == _indent(lines[body[0]])]
    return [(s, lines[s:e]) for s, e in zip(starts, starts[1:] + [end])]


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
        run = QUOTED_ECHO.sub("echo", line)
        if SCANNERS.search(run) and MASK.search(run):
            warns = "::warning" in line  # at least visible to a reviewer
            add("pipeline-masked-check", "medium" if warns else "high", i,
                "The security check's failure is discarded, so it can never block.")
        for match in GLOBAL_NPM.finditer(line):
            if not EXACT.match(match.group(2) or ""):
                add("pipeline-unlocked-package", "high", i, f"Installs '{match.group(1)}' without an exact version.")
        for match in NPX.finditer(line):
            package, version = match.group(3), match.group(4) or ""
            if line.strip().startswith(("echo ", "- run: echo ")) or (package in npm_names and not version):
                continue
            if EXACT.match(version):
                continue
            add("pipeline-unlocked-package", "high", i,
                f"Runs '{package}' from the npm registry without a lockfile entry or exact version. "
                "If the name is unclaimed, anyone can publish it.")
    jobs = _jobs(lines)
    if "/workflows/" in path and jobs == []:
        out.append(Finding("pipeline-empty-workflow", "high", path, 1, "This workflow has no jobs, so it checks nothing."))
    short = _jobs_line(lines) if jobs is None else next((s for s, b in jobs if re.search(r":\s*\{", b[0])), None)
    if "/workflows/" in path and short is not None:
        add("pipeline-unread", "medium", short, "Jobs written in braces on one line are not checked. Write them as an indented block.")
    for start, block in jobs or []:
        inner = [line for line in block[1:] if line.strip()]
        setting = next((i for i, line in enumerate(block) if inner and _indent(line) == _indent(inner[0])
                        and re.match(NEVER_FAILS, line.strip())), None)
        if setting is not None and SCANNERS.search("\n".join(block)):
            add("pipeline-nonblocking-check", "medium", start + setting, "This security job may fail without failing the workflow.")
    for start, block in _steps(lines):
        body = "\n".join(block)
        if SCANNERS.search(body) and re.search(rf"^\s*-?\s*{NEVER_FAILS}", body, re.M):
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
