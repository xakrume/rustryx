#!/usr/bin/env bash
# Installs the pinned format clients and runs them against a built node.
# A missing tool is an error: this job does not skip.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/.." && pwd)
prefix=${RUSTRYX_CLIENT_PREFIX:-$root/.client-tools}
mkdir -p "$prefix"

for tool in python jre maven node helm dart skopeo go distribution-spec; do
  "$here/install-client.sh" "$tool" "$prefix"
done

export RUSTRYX_CLIENT_PREFIX="$prefix"
export PATH="$prefix/bin:$PATH"
export JAVA_HOME="$prefix/opt/jre"

# The scenario driver is the pinned interpreter, not whatever python3 the image has.
exec "$prefix/bin/python3" "$here/client-scenarios.py"
