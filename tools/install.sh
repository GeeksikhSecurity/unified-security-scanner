#!/usr/bin/env bash
# Installs the external scanners into $1. Linux x86-64 only.
# Every download is pinned to a version and a SHA-256 checksum.
set -euo pipefail

dest="${1:?usage: install.sh DIRECTORY}"
[[ "$(uname -sm)" == "Linux x86_64" ]] || { echo "install.sh supports Linux x86-64 only" >&2; exit 2; }
mkdir -p "$dest"
dest="$(cd "$dest" && pwd)"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch() { # url sha256 file
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$tmp/$3" "$1"
  echo "$2  $tmp/$3" | sha256sum --check --quiet
}

fetch https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks.tgz
tar -xzf "$tmp/gitleaks.tgz" -C "$tmp" gitleaks
fetch https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64 \
  57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f osv-scanner
fetch https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86 \
  c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74 opengrep
install -m 0755 "$tmp/gitleaks" "$tmp/osv-scanner" "$tmp/opengrep" "$dest/"

python3 -m venv "$dest/venv"
"$dest/venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes --only-binary :all: -r "$here/zizmor.txt"
ln -sf "$dest/venv/bin/zizmor" "$dest/zizmor"
echo "Installed gitleaks, osv-scanner, opengrep and zizmor in $dest"
