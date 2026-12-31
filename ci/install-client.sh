#!/usr/bin/env bash
# Installs one pinned client from ci/tools.lock after verifying its SHA-256.
# Unlike install-tool.sh, the archive may be a zip or a tree: the member names
# the directory or file to keep, and the binaries land in <destination>/bin.
#
# Usage: ci/install-client.sh <tool> <destination-directory>
# Linux only (x86_64 and aarch64).
set -euo pipefail

tool=${1:?usage: install-client.sh <tool> <destination>}
dest=${2:?usage: install-client.sh <tool> <destination>}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) echo "install-client: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

line=$(grep -E "^${tool} [^ ]+ ${arch} " "$here/tools.lock" | head -n 1 || true)
[ -n "$line" ] || { echo "install-client: $tool for $arch is not in ci/tools.lock" >&2; exit 1; }
read -r _ version _ sha url member <<<"$line"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
file="$work/asset"
curl --fail --silent --show-error --location --retry 3 --output "$file" "$url"
actual=$(sha256sum "$file" | cut -d' ' -f1)
if [ "$actual" != "$sha" ]; then
  echo "install-client: checksum mismatch for $tool $version" >&2
  echo "  expected $sha" >&2
  echo "  actual   $actual" >&2
  exit 1
fi

mkdir -p "$dest/bin" "$dest/opt"
tree="$dest/opt/$tool"
rm -rf "$tree"
mkdir -p "$tree"

extract() {
  case "$url" in
    *.tar.gz | *.tgz) tar -xzf "$file" -C "$work" ;;
    *.tar.xz) tar -xJf "$file" -C "$work" ;;
    *.zip)
      python3 - "$file" "$work" <<'PY'
import os, sys, zipfile
archive = zipfile.ZipFile(sys.argv[1])
archive.extractall(sys.argv[2])
# zipfile drops the Unix mode, and the Dart SDK binaries are not executable without it.
for info in archive.infolist():
    mode = (info.external_attr >> 16) & 0o777
    if mode:
        os.chmod(os.path.join(sys.argv[2], info.filename), mode)
PY
      ;;
    *)
      # A raw binary, named by the tool.
      install -m 0755 "$file" "$dest/bin/$tool"
      echo "install-client: $tool $version installed to $dest/bin/$tool"
      exit 0
      ;;
  esac
}

extract

if [ -n "${member:-}" ] && [ -e "$work/$member" ]; then
  if [ -d "$work/$member" ]; then
    rm -rf "$tree"
    mv "$work/$member" "$tree"
  else
    install -m 0755 "$work/$member" "$dest/bin/$tool"
    echo "install-client: $tool $version installed to $dest/bin/$tool"
    exit 0
  fi
else
  # Temurin archives have a versioned top directory and no member field.
  top=$(find "$work" -mindepth 1 -maxdepth 1 -type d ! -name asset | head -n 1 || true)
  [ -n "$top" ] || { echo "install-client: $tool archive has no directory" >&2; exit 1; }
  rm -rf "$tree"
  mv "$top" "$tree"
fi

link_bin() {
  local name=$1
  local path=$2
  [ -x "$path" ] || { echo "install-client: $tool has no $name at $path" >&2; exit 1; }
  ln -sfn "$path" "$dest/bin/$name"
}

case "$tool" in
  maven) link_bin mvn "$tree/bin/mvn" ;;
  jre) link_bin java "$tree/bin/java" ;;
  node)
    link_bin node "$tree/bin/node"
    link_bin npm "$tree/bin/npm"
    ;;
  python)
    link_bin python3 "$tree/bin/python3"
    link_bin pip "$tree/bin/pip"
    ;;
  dart) link_bin dart "$tree/bin/dart" ;;
  go) link_bin go "$tree/bin/go" ;;
  distribution-spec)
    # Source tree for the conformance build; nothing goes on PATH.
    ;;
  *)
    echo "install-client: do not know which binary $tool provides" >&2
    exit 1
    ;;
esac

echo "install-client: $tool $version installed under $dest"
