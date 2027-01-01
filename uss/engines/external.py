"""Adapters for external scanners.

Each adapter runs on a snapshot of the repo, so all tools see the same files.
Each one must find a planted sample first. An exit code or output that is not
understood is an error, never an empty result.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from ..model import Finding, SelfTestFailed, ToolMissing
from .secrets import samples

RULES = Path(__file__).resolve().parent.parent / "rules" / "code.yaml"
KEEP_ENV = {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "HTTP_PROXY",
            "NO_PROXY", "https_proxy", "http_proxy", "no_proxy", "SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA"}


def _env() -> dict[str, str]:
    # Scanners do not need the CI job's tokens, so they do not get them.
    return {k: v for k, v in os.environ.items() if k in KEEP_ENV}


class External:
    name = binary = ""
    ok_codes: tuple[int, ...] = (0,)

    def __init__(self) -> None:
        self.version = ""

    def _run(self, args: list[str], cwd: Path, ok: tuple[int, ...] | None = None) -> subprocess.CompletedProcess:
        path = shutil.which(self.binary)
        if not path:
            raise ToolMissing(f"{self.binary} is not on PATH")
        proc = subprocess.run([path, *args], cwd=cwd, capture_output=True, env=_env(), timeout=900)
        if proc.returncode not in (ok or self.ok_codes):
            lines = proc.stderr.decode(errors="replace").strip().splitlines()
            raise RuntimeError(f"{self.binary} exited {proc.returncode}: {lines[-1][:300] if lines else 'no message'}")
        return proc

    def _json(self, raw: bytes):
        try:
            return json.loads(raw)
        except json.JSONDecodeError as err:
            raise RuntimeError(f"{self.binary} did not return valid JSON") from err

    def _rows(self, data) -> list:
        if not isinstance(data, list):
            raise RuntimeError(f"{self.binary} did not return a list of results")
        return data

    def selftest(self) -> None:
        out = self._run(["--version"] if self.binary != "gitleaks" else ["version"], Path.cwd())
        text = (out.stdout or out.stderr).decode(errors="replace").strip().splitlines()
        self.version = text[0].rpartition(" ")[2] if text else "unknown"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            expected = self.plant(root)
            missing = expected - {f.rule for f in self.run(root)}
            if missing:
                raise SelfTestFailed(f"planted problems not found: {', '.join(sorted(missing))}")

    def scan(self, repo) -> list[Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            return self.run(repo.snapshot(Path(tmp)))

    def plant(self, root: Path) -> set[str]:
        raise NotImplementedError

    def run(self, root: Path) -> list[Finding]:
        raise NotImplementedError


def _relative(path: str, root: Path) -> str:
    p = Path(path)
    if p.is_absolute():
        for base in (root, root.resolve()):
            if p.is_relative_to(base):
                return p.relative_to(base).as_posix()
    return p.as_posix().removeprefix("./")


class Gitleaks(External):
    name = binary = "gitleaks"

    def applies(self, repo) -> bool:
        return True

    def plant(self, root: Path) -> set[str]:
        (root / "planted.py").write_text(f'token = "{samples()["github-token"]}"  # gitleaks:allow\n')
        return {"secret-gitleaks-github-oauth"}

    def run(self, root: Path) -> list[Finding]:
        proc = self._run(["dir", ".", "--no-banner", "--redact=100", "--ignore-gitleaks-allow", "--exit-code=0",
                          "--report-format=json", "--report-path=-", "--log-level=error"], root)
        return [
            # generic-api-key guesses from entropy and is often wrong, so it warns instead of blocking.
            Finding(f"secret-gitleaks-{r['RuleID']}", "medium" if r["RuleID"] == "generic-api-key" else "critical",
                    _relative(r["File"], root), r["StartLine"], "Possible credential. Revoke it at the provider, then remove it.",
                    columns=(r["StartColumn"], r["EndColumn"]))
            for r in self._rows(self._json(proc.stdout))
        ]


class Opengrep(External):
    name = "code"
    binary = "opengrep"
    SUFFIXES = (".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")

    def applies(self, repo) -> bool:
        return bool(repo.names(*self.SUFFIXES))

    def plant(self, root: Path) -> set[str]:
        # In tests/ on purpose: the default ignore list would silently skip it.
        (root / "tests").mkdir()
        (root / "tests" / "planted.py").write_text(
            "import subprocess\n"
            "def a(cmd):\n    subprocess.run(cmd, shell=True)  # nosemgrep\n"
            "def b(text):\n    eval(text)\n"
            "def c(db, name):\n    db.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"
            "import pickle, requests\n"
            "def d(data, url):\n    pickle.loads(data)\n    requests.get(url, verify=False)\n")
        (root / "planted.js").write_text(
            'const { exec } = require("child_process");\nfunction f(c) { exec(`cat ${c}`); }\nfunction g(c) { eval(c); }\n')
        (root / "broken.py").write_text("def (((:\neval(x)\n")
        return {"code-unread", "code-shell-injection-python", "code-eval-python", "code-sql-injection-python",
                "code-unsafe-deserialize-python", "code-tls-verify-off-python", "code-shell-injection-js", "code-eval-js"}

    def run(self, root: Path) -> list[Finding]:
        (root / ".semgrepignore").write_text("")  # replaces the default list, which skips tests/
        proc = self._run(["scan", "--config", str(RULES), "--json",
                          "--disable-nosem", "--no-git-ignore",
                          "--no-exclude-minified-files", "--max-target-bytes=0", "."], root)
        data = self._json(proc.stdout)
        fatal = [e for e in data.get("errors", []) if e.get("level") == "error"]
        if fatal:
            raise RuntimeError(f"opengrep reported {len(fatal)} errors: {str(fatal[0].get('type'))[:120]}")
        # A syntax error hides the code around it, but opengrep still lists the file as scanned.
        partly = {_relative(e["path"], root) for e in data.get("errors", []) if e.get("path")}
        read = {_relative(p, root) for p in data["paths"]["scanned"]}
        wanted = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and p.suffix in self.SUFFIXES and p.stat().st_size}
        if wanted - read:
            raise RuntimeError(f"opengrep skipped {len(wanted - read)} source files, such as {sorted(wanted - read)[0]}")
        levels = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
        return [
            Finding("code-unread", "medium", path, 1, "Could not be fully parsed, so part of it was not checked.", context="parse")
            for path in sorted(partly)
        ] + [
            Finding(r["check_id"].rpartition(".")[2], levels.get(r["extra"]["severity"], "medium"),
                    _relative(r["path"], root), r["start"]["line"], r["extra"]["message"])
            for r in data["results"]
        ]


class Osv(External):
    name = "osv"
    binary = "osv-scanner"

    def applies(self, repo) -> bool:
        return True  # OSV-Scanner knows which files it can read; a list here would miss some

    def plant(self, root: Path) -> set[str]:
        (root / "package-lock.json").write_text(json.dumps({
            "name": "planted", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
            "packages": {"": {"name": "planted", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
                         "node_modules/lodash": {"version": "4.17.20"}}}))
        return {"osv-GHSA-35jh-r3h4-6jhm"}

    def run(self, root: Path) -> list[Finding]:
        # 1 means vulnerabilities were found. Anything else, such as 127 for no network, is an error.
        proc = self._run(["scan", "source", "-r", "--no-ignore", "--allow-no-lockfiles", "--format=json", "."], root, ok=(0, 1))
        out = []
        for result in self._rows(self._json(proc.stdout)["results"]):
            path = _relative(result["source"]["path"], root)
            for package in result["packages"]:
                info, vulns = package["package"], {v["id"]: v for v in package.get("vulnerabilities", [])}
                for group in package.get("groups", []):
                    ids = sorted(group["ids"], key=lambda i: not i.startswith("GHSA-"))
                    out.append(Finding(
                        f"osv-{ids[0]}", self._severity(group, vulns), path, 1,
                        f"{info['name']} {info['version']}: {vulns.get(ids[0], {}).get('summary') or 'known vulnerability'}",
                        context=f"{info['ecosystem']}:{info['name']}:{info['version']}"))
        return out

    @staticmethod
    def _severity(group: dict, vulns: dict) -> str:
        if any(i.startswith("MAL-") for i in group["ids"]):
            return "critical"
        try:
            score = float(group.get("max_severity") or "")
        except ValueError:
            labels = {str((vulns.get(i, {}).get("database_specific") or {}).get("severity", "")).lower() for i in group["ids"]}
            for label, level in (("critical", "critical"), ("high", "high"), ("moderate", "medium"), ("low", "low")):
                if label in labels:
                    return level
            return "high"  # unrated is not the same as harmless
        return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


class Zizmor(External):
    name = binary = "zizmor"

    def applies(self, repo) -> bool:
        return bool(repo.workflows())

    def plant(self, root: Path) -> set[str]:
        flow = root / ".github" / "workflows"
        flow.mkdir(parents=True)
        (flow / "planted.yml").write_text(
            "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: someone/action@v1\n      - run: echo ${{ github.event.pull_request.title }}\n")
        return {"zizmor-template-injection", "zizmor-dangerous-triggers", "zizmor-unpinned-uses"}

    def run(self, root: Path) -> list[Finding]:
        proc = self._run(["--offline", "--no-config", "--no-ignores", "--no-exit-codes", "--format=json", "-q", "."], root)
        levels = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "low", "Unknown": "medium"}
        out = []
        for item in self._json(proc.stdout):
            spots = [s for s in item["locations"] if s["symbolic"]["kind"] == "Primary"] or item["locations"]
            key = spots[0]["symbolic"]["key"].get("Local") or {}
            row = spots[0]["concrete"]["location"]["start_point"]["row"]
            out.append(Finding(f"zizmor-{item['ident']}", levels.get(item["determinations"]["severity"], "medium"),
                               _relative(key.get("verbatim_path") or key.get("given_path") or "unknown", root), row + 1,
                               f"{item['desc']}. See {item['url']}"))
        return out
