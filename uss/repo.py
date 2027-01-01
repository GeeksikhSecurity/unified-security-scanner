"""Read the files of a repository without running anything from it."""

from __future__ import annotations

import os
import secrets
import subprocess
import threading
from pathlib import Path

from .model import Finding

MAX_BYTES = 20_000_000
TIMEOUT = 120
# Files that would let the scanned repo silence an external scanner.
# Accepted risks belong in .uss.toml, where they need an owner and an expiry.
SCANNER_CONFIG = {
    ".gitleaks.toml", ".gitleaksignore", ".semgrepignore", "osv-scanner.toml",
}  # zizmor runs with --no-config, and zizmor.yml is a common name for a workflow


class RepoError(Exception):
    pass


def git(root: Path, *args: str, settings: tuple[tuple[str, str], ...] = (), limit: int = -1) -> bytes:
    """Run git, reading at most limit bytes of its output, without letting the folder's own .git/config start a program."""
    env = dict(os.environ)
    env.update(GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")  # never fetch or write
    settings = (("core.fsmonitor", "false"), ("core.hooksPath", os.devnull), ("safe.bareRepository", "explicit"), *settings)
    # Passed by environment, because "-c" cannot carry a name that contains "=".
    start = int(env.get("GIT_CONFIG_COUNT") or 0)
    for i, (key, value) in enumerate(settings, start):
        env[f"GIT_CONFIG_KEY_{i}"], env[f"GIT_CONFIG_VALUE_{i}"] = key, value
    env["GIT_CONFIG_COUNT"] = str(start + len(settings))
    command = ["git", "-C", str(root), *args]
    if limit >= 0:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env) as part:
            timer = threading.Timer(TIMEOUT, part.kill)
            timer.start()
            data = part.stdout.read(limit)
            timer.cancel()
            if len(data) == limit:
                part.kill()
                return data
        if part.returncode:
            raise RepoError(f"git {args[0]} failed")
        return data
    try:
        proc = subprocess.run(command, capture_output=True, timeout=TIMEOUT, env=env)
    except subprocess.TimeoutExpired as err:
        raise RepoError(f"git {args[0]} took too long") from err
    if proc.returncode:
        raise RepoError(proc.stderr.decode(errors="replace").strip() or f"git {args[0]} failed")
    return proc.stdout


def filters_off(root: Path) -> tuple[tuple[str, str], ...]:
    """Settings that switch off every clean and process filter, which git status would otherwise run."""
    guard = secrets.token_hex(8)  # the folder's own config cannot guess it
    entries = os.fsdecode(git(root, "config", "--list", "-z", settings=(("uss.guard", guard),))).split("\0")
    names = {e.partition("\n")[0] for e in entries if e}
    if f"uss.guard\n{guard}" not in entries:
        raise RepoError("git 2.31 or later is needed to scan safely")
    drivers = {n.rpartition(".")[0] for n in names if n.startswith("filter.")}
    return tuple((f"{d}.{key}", value) for d in sorted(drivers)
                 for key, value in (("clean", ""), ("process", ""), ("required", "false")))


def in_work_tree(root: Path) -> bool:
    """True for a folder inside a git work tree, unless that work tree ignores it."""
    above = next((p for p in root.parents if (p / ".git").exists()), None)
    if above is None:
        return False
    try:
        top = Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel")).strip()).resolve()
    except (RepoError, OSError):
        return False
    if top != above:
        return False
    try:
        git(above, "check-ignore", "-q", "--", str(root.relative_to(above)))
    except RepoError:
        return True  # git answers 1 for a folder that it does not ignore
    return False


class Repo:
    """Tracked and untracked-but-not-ignored files, or only staged content."""

    def __init__(self, root: str | Path, staged: bool = False) -> None:
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise RepoError(f"{root} is not a directory")
        self.staged = staged
        self.skipped: list[dict] = []
        self.base: str | None = None  # commit that holds the approved policy and tool lock
        self.commit, self.dirty = "", None
        self.is_git = (self.root / ".git").exists()
        if staged and not self.is_git:
            raise RepoError("--staged needs the root of a git repository")
        self.is_git = self.is_git or in_work_tree(self.root)
        self._filters = filters_off(self.root) if self.is_git else ()  # first, because it refuses an unsafe git
        self._files: dict[str, bytes] = {}
        self._load()

    def _names(self) -> list[str]:
        if not self.is_git:
            names = []
            for base, dirs, files in os.walk(self.root):
                dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "__pycache__"}]
                names += [(Path(base) / f).relative_to(self.root).as_posix() for f in files]
            return sorted(names)
        if self.staged:
            out = git(self.root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
        else:
            out = git(self.root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
            try:
                self.commit = git(self.root, "rev-parse", "HEAD").decode().strip()
            except RepoError:
                self.commit = ""  # no commits yet
            self.dirty = bool(git(self.root, "status", "--porcelain", "--ignore-submodules=dirty", "--", ".",
                                  settings=self._filters).strip())
        return sorted({n for n in out.decode(errors="surrogateescape").split("\0") if n})

    def _load(self) -> None:
        for name in self._names():
            path = self.root / name
            if self.staged:
                data = git(self.root, "cat-file", "blob", f":0:{name}", limit=MAX_BYTES + 1)
            else:
                if path.is_symlink():
                    self.skipped.append({"path": name, "reason": "symlink"})
                    continue
                if not path.is_file():
                    continue  # deleted, or a submodule
                with path.open("rb") as handle:
                    data = handle.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                kind = "binary" if b"\0" in data[:8192] else "text"
                self.skipped.append({"path": name, "reason": f"{kind} larger than {MAX_BYTES} bytes"})
                continue
            self._files[name] = data

    def too_large(self) -> list[Finding]:
        """Large images and archives are normal. Large text was meant to be checked."""
        return [Finding("file-unread", "medium", s["path"], 1, "Too large to read, so no check covered it.", context="size")
                for s in self.skipped if s["reason"].startswith("text")]

    def at_base(self, name: str) -> str | None:
        """A file from the approved commit, or None if that commit does not have it."""
        if not git(self.root, "ls-tree", "--name-only", self.base, name).strip():
            return None
        return git(self.root, "show", f"{self.base}:./{name}").decode()

    def staged_text(self, name: str) -> str | None:
        """A file as it is in the index, or None if it is not there."""
        if not git(self.root, "ls-files", "--cached", "--", name).strip():
            return None
        data = git(self.root, "cat-file", "blob", f":0:{name}", limit=MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise RepoError(f"{name} is too large to read")
        return data.decode()

    def names(self, *suffixes: str) -> list[str]:
        return [n for n in self._files if not suffixes or n.endswith(suffixes)]

    def text(self, name: str) -> str:
        return self._files[name].decode("utf-8", errors="replace")

    def is_binary(self, name: str) -> bool:
        return b"\0" in self._files[name][:8192]

    def workflows(self) -> list[str]:
        return [
            n for n in self.names(".yml", ".yaml")
            if n.startswith(".github/workflows/") or n.endswith(("action.yml", "action.yaml"))
        ]

    def snapshot(self, target: Path) -> Path:
        """Copy the same files elsewhere so every external scanner sees one scope."""
        for name, data in self._files.items():
            if Path(name).name in SCANNER_CONFIG:
                continue
            dest = target / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        return target
