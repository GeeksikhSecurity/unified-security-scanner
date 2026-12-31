"""Read the files of a repository without running anything from it."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .model import Finding

MAX_BYTES = 20_000_000
# Files that would let the scanned repo silence an external scanner.
# Accepted risks belong in .uss.toml, where they need an owner and an expiry.
SCANNER_CONFIG = {
    ".gitleaks.toml", ".gitleaksignore", ".semgrepignore", "osv-scanner.toml",
}  # zizmor runs with --no-config, and zizmor.yml is a common name for a workflow


class RepoError(Exception):
    pass


def git(root: Path, *args: str, settings: tuple[tuple[str, str], ...] = ()) -> bytes:
    """Run git without letting the folder's own .git/config start a program."""
    env = dict(os.environ)
    env.update(GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")  # never fetch or write
    settings = (("core.fsmonitor", "false"), ("core.hooksPath", os.devnull), *settings)
    # Passed by environment, because "-c" cannot carry a name that contains "=".
    start = int(env.get("GIT_CONFIG_COUNT") or 0)
    for i, (key, value) in enumerate(settings, start):
        env[f"GIT_CONFIG_KEY_{i}"], env[f"GIT_CONFIG_VALUE_{i}"] = key, value
    env["GIT_CONFIG_COUNT"] = str(start + len(settings))
    proc = subprocess.run(["git", "-C", str(root), *args], capture_output=True, timeout=120, env=env)
    if proc.returncode:
        raise RepoError(proc.stderr.decode(errors="replace").strip() or f"git {args[0]} failed")
    return proc.stdout


def filters_off(root: Path) -> tuple[tuple[str, str], ...]:
    """Settings that switch off every clean and process filter, which git status would otherwise run."""
    listed = git(root, "config", "--list", "--name-only", "-z", settings=(("uss.guard", "1"),))
    names = {n for n in os.fsdecode(listed).split("\0") if n}
    if "uss.guard" not in names:
        raise RepoError("git 2.31 or later is needed to scan safely")
    drivers = {n.rpartition(".")[0] for n in names if n.startswith("filter.")}
    return tuple((f"{d}.{key}", value) for d in sorted(drivers)
                 for key, value in (("clean", ""), ("process", ""), ("required", "false")))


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
        self._files: dict[str, bytes] = {}
        self._load()

    def _names(self) -> list[str]:
        if not self.is_git:
            names = []
            for base, dirs, files in os.walk(self.root):
                dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "__pycache__"}]
                names += [str((Path(base) / f).relative_to(self.root)) for f in files]
            return sorted(names)
        if self.staged:
            out = git(self.root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
        else:
            out = git(self.root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
            try:
                self.commit = git(self.root, "rev-parse", "HEAD").decode().strip()
            except RepoError:
                self.commit = ""  # no commits yet
            self.dirty = bool(git(self.root, "status", "--porcelain", "--ignore-submodules=dirty",
                                  settings=filters_off(self.root)).strip())
        return sorted({n for n in out.decode(errors="surrogateescape").split("\0") if n})

    def _load(self) -> None:
        for name in self._names():
            path = self.root / name
            if self.staged:
                data = git(self.root, "show", f":{name}")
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
