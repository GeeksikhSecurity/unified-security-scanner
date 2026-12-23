"""Read the files of a repository without running anything from it."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

MAX_BYTES = 2_000_000
# Files that would let the scanned repo silence an external scanner.
# Accepted risks belong in .uss.toml, where they need an owner and an expiry.
SCANNER_CONFIG = {
    ".gitleaks.toml", ".gitleaksignore", ".semgrepignore", "osv-scanner.toml",
    "zizmor.yml", "zizmor.yaml",
}


class RepoError(Exception):
    pass


def git(root: Path, *args: str) -> bytes:
    # fsmonitor and hooksPath can name programs, so a hostile repo must not set them.
    cmd = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-C", str(root), *args]
    proc = subprocess.run(cmd, capture_output=True, timeout=120)
    if proc.returncode:
        raise RepoError(proc.stderr.decode(errors="replace").strip() or f"git {args[0]} failed")
    return proc.stdout


class Repo:
    """Tracked and untracked-but-not-ignored files, or only staged content."""

    def __init__(self, root: str | Path, staged: bool = False) -> None:
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise RepoError(f"{root} is not a directory")
        self.staged = staged
        self.skipped: list[dict] = []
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
            self.dirty = bool(git(self.root, "status", "--porcelain").strip())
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
                if path.stat().st_size > MAX_BYTES:
                    self.skipped.append({"path": name, "reason": f"larger than {MAX_BYTES} bytes"})
                    continue
                data = path.read_bytes()
            if len(data) > MAX_BYTES:
                self.skipped.append({"path": name, "reason": f"larger than {MAX_BYTES} bytes"})
                continue
            self._files[name] = data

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
