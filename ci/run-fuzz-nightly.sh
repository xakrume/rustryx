#!/usr/bin/env bash
# Nightly fuzz of every cargo-fuzz target under crates/*/fuzz.
# Each target runs FUZZ_SECONDS (default 600). A crash, timeout or sanitizer
# failure copies the reproducing input into FUZZ_CRASH_DIR and fails the script
# so the pipeline goes red. The target list comes from ci/list-fuzz-targets.py.
#
# Usage: ci/run-fuzz-nightly.sh   (from the repository root)
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

seconds=${FUZZ_SECONDS:-600}
toolchain=${FUZZ_TOOLCHAIN:-nightly-2026-10-01}
crash_dir=${FUZZ_CRASH_DIR:-fuzz-crashes}
rss_limit_mb=${FUZZ_RSS_LIMIT_MB:-2048}
timeout_secs=${FUZZ_TIMEOUT:-30}

case "$seconds" in
  '' | *[!0-9]*)
    echo "run-fuzz-nightly: FUZZ_SECONDS must be a positive integer" >&2
    exit 1
    ;;
esac
if [ "$seconds" -lt 1 ]; then
  echo "run-fuzz-nightly: FUZZ_SECONDS must be a positive integer" >&2
  exit 1
fi

mkdir -p "$crash_dir"

targets=()
while IFS=$'\t' read -r fuzz_dir target; do
  if [ -n "${fuzz_dir:-}" ] && [ -n "${target:-}" ]; then
    targets+=("$fuzz_dir"$'\t'"$target")
  fi
done < <(python3 "$root/ci/list-fuzz-targets.py" "$root")

if [ "${#targets[@]}" -eq 0 ]; then
  echo "run-fuzz-nightly: no fuzz targets under crates/*/fuzz/fuzz_targets" >&2
  exit 1
fi

echo "run-fuzz-nightly: ${#targets[@]} target(s), ${seconds}s each, toolchain ${toolchain}"

status=0
for entry in "${targets[@]}"; do
  fuzz_dir=${entry%%$'\t'*}
  target=${entry#*$'\t'}
  echo "=== fuzz ${fuzz_dir} ${target} for ${seconds}s ==="
  set +e
  (
    cd "$root/$fuzz_dir"
    cargo "+$toolchain" fuzz run "$target" -- \
      -max_total_time="$seconds" \
      -rss_limit_mb="$rss_limit_mb" \
      -timeout="$timeout_secs"
  )
  rc=$?
  set -e
  artifact_src="$root/$fuzz_dir/artifacts/$target"
  if [ "$rc" -ne 0 ]; then
    status=1
    dest="$crash_dir/${fuzz_dir//\//-}-${target}"
    mkdir -p "$dest"
    if [ -d "$artifact_src" ]; then
      # crash-*, timeout-*, oom-* and leak-* are the reproducing inputs.
      cp -a "$artifact_src"/. "$dest"/
    fi
    echo "run-fuzz-nightly: ${fuzz_dir} ${target} failed with ${rc}" >&2
    if [ -d "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then
      echo "run-fuzz-nightly: reproducing inputs saved in ${dest}" >&2
    else
      echo "run-fuzz-nightly: no reproducing input was written for ${fuzz_dir} ${target}" >&2
    fi
  fi
done

exit "$status"
