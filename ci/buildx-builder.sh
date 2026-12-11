#!/usr/bin/env bash
# Creates or removes the BuildKit builder of one CI job, on the engine behind
# DOCKER_HOST (gitlab.xakru.me: the runner's podman socket).
#
#   ci/buildx-builder.sh create <name>   create the builder, select it, boot it
#   ci/buildx-builder.sh rm <name>       remove it with its state (never fails)
#
# The engine outlives the job, unlike docker-in-docker, so the name is per job
# and `rm` runs in after_script: a cancelled job leaves nothing a later job
# trips over, and the build cache volume does not stay on the runner's disk.
#
# The builder container shares the host network: containers on the engine's
# bridge have no outbound NAT there. Its RUN steps use the host network too
# (--oci-worker-net=host); the build job passes the proxy settings to them as
# build arguments. The builder itself gets them as environment, for pulling
# base images.
set -euo pipefail

usage="usage: buildx-builder.sh {create|rm} <name>"
action=${1:?$usage}
name=${2:?$usage}

case "$action" in
  create)
    # buildx reads --driver-opt as CSV: quote the field, NO_PROXY has commas.
    docker buildx create --use --name "$name" --driver docker-container \
      --driver-opt network=host \
      --driver-opt "env.HTTP_PROXY=${HTTP_PROXY:-}" \
      --driver-opt "env.HTTPS_PROXY=${HTTPS_PROXY:-}" \
      --driver-opt "\"env.NO_PROXY=${NO_PROXY:-}\"" \
      --buildkitd-flags '--oci-worker-net=host' >/dev/null
    docker buildx inspect --bootstrap "$name"
    ;;
  rm)
    docker buildx rm -f "$name" >/dev/null 2>&1 || true
    ;;
  *)
    echo "$usage" >&2
    exit 2
    ;;
esac
