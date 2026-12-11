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
# BuildKit runs ROOTLESS (BUILDKIT_IMAGE, a *-rootless image): podman there
# cannot create a privileged container (open /dev/.incus-mounts: permission
# denied), and for a rootless image buildx asks for unconfined seccomp and
# system paths instead of privileged mode. Without privileges BuildKit cannot
# mount a fresh /proc for each step, hence --oci-worker-no-process-sandbox:
# RUN steps share the builder's process namespace, which is acceptable for a
# builder that lives for one job.
#
# The builder container shares the host network: containers on the engine's
# bridge have no outbound NAT there. Its RUN steps use the host network too
# (--oci-worker-net=host); the build job passes the proxy settings to them as
# build arguments. The builder itself gets them as environment, for pulling
# base images.
set -euo pipefail

buildkit_image=${BUILDKIT_IMAGE:?BUILDKIT_IMAGE names the rootless BuildKit image}

usage="usage: buildx-builder.sh {create|rm} <name>"
action=${1:?$usage}
name=${2:?$usage}

case "$action" in
  create)
    # buildx reads --driver-opt as CSV: quote the field, NO_PROXY has commas.
    docker buildx create --use --name "$name" --driver docker-container \
      --driver-opt "image=$buildkit_image" \
      --driver-opt network=host \
      --driver-opt "env.HTTP_PROXY=${HTTP_PROXY:-}" \
      --driver-opt "env.HTTPS_PROXY=${HTTPS_PROXY:-}" \
      --driver-opt "\"env.NO_PROXY=${NO_PROXY:-}\"" \
      --buildkitd-flags '--oci-worker-no-process-sandbox --oci-worker-net=host' >/dev/null
    # The inspect output lists the driver options, proxy URLs included: keep
    # it out of the job log, report the status only.
    docker buildx inspect --bootstrap "$name" >/dev/null
    echo "builder $name: $(docker buildx inspect "$name" | sed -n 's/^Status: *//p' | head -n 1)"
    ;;
  rm)
    docker buildx rm -f "$name" >/dev/null 2>&1 || true
    ;;
  *)
    echo "$usage" >&2
    exit 2
    ;;
esac
