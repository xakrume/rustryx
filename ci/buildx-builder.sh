#!/usr/bin/env bash
# Starts or removes the BuildKit builder of one CI job, on the engine behind
# DOCKER_HOST (gitlab.xakru.me: the runner's podman socket).
#
#   ci/buildx-builder.sh create <name>   start buildkitd, register it, select it
#   ci/buildx-builder.sh rm <name>       remove both with their state (never fails)
#
# Why not `buildx create --driver docker-container`: that driver always asks
# for a privileged container, and podman there cannot create one (open
# /dev/.incus-mounts: permission denied). So buildkitd runs as a plain
# container started here, and buildx reaches it with the `remote` driver.
#
#   BUILDKIT_IMAGE   the moby/buildkit image (pinned by digest in CI)
#   BUILDKIT_MODE    rootful (default): root in the container, SYS_ADMIN added,
#                    seccomp and AppArmor unconfined, no privileged mode;
#                    rootless: a *-rootless image under rootlesskit, unconfined
#                    seccomp, AppArmor and system paths
#
# In both modes --oci-worker-no-process-sandbox: without privileges BuildKit
# cannot mount a fresh /proc per step, so RUN steps share buildkitd's process
# namespace. Acceptable for a builder that lives for one job.
#
# Network: host. Containers on the engine's bridge have no outbound NAT there.
# buildkitd listens on 127.0.0.1 only, on a port derived from the name; RUN
# steps use the host network (--oci-worker-net=host) and get the proxy as build
# arguments from the build job; buildkitd gets it as environment, passed by
# name so the values never appear in a command line or in this log.
#
# The engine outlives the job, unlike docker-in-docker: the name is per job and
# `rm` runs in after_script, so a cancelled job leaves neither a container nor
# its state volume behind.
set -euo pipefail

usage="usage: buildx-builder.sh {create|rm} <name>"
action=${1:?$usage}
name=${2:?$usage}

port_of() { echo $((20000 + $(printf '%s' "$1" | cksum | cut -d' ' -f1) % 20000)); }

start_buildkitd() { # name port
  local mode=${BUILDKIT_MODE:-rootful}
  local image=${BUILDKIT_IMAGE:?BUILDKIT_IMAGE names the BuildKit image}
  local -a security
  case "$mode" in
    rootful) security=(--cap-add SYS_ADMIN) ;;
    rootless) security=(--security-opt systempaths=unconfined) ;;
    *) echo "BUILDKIT_MODE must be rootful or rootless" >&2; return 2 ;;
  esac
  docker run --detach --name "$1" --network host \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined "${security[@]}" \
    -e HTTP_PROXY -e HTTPS_PROXY -e NO_PROXY -e http_proxy -e https_proxy -e no_proxy \
    "$image" --addr "tcp://127.0.0.1:$2" \
    --oci-worker-no-process-sandbox --oci-worker-net=host >/dev/null
}

wait_ready() { # name
  local _
  for _ in $(seq 1 30); do
    if docker buildx inspect --bootstrap "$1" >/dev/null 2>&1; then
      echo "builder $1: running (${BUILDKIT_MODE:-rootful})"
      return 0
    fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$1" 2>/dev/null)" != true ]; then
      break
    fi
    sleep 2
  done
  echo "builder $1 did not come up; buildkitd log:" >&2
  docker logs --tail 40 "$1" >&2 2>&1 || true
  return 1
}

case "$action" in
  create)
    port=$(port_of "$name")
    start_buildkitd "$name" "$port"
    docker buildx create --use --name "$name" --driver remote "tcp://127.0.0.1:$port" >/dev/null
    wait_ready "$name"
    ;;
  rm)
    docker buildx rm -f "$name" >/dev/null 2>&1 || true
    docker rm -f -v "$name" >/dev/null 2>&1 || true
    ;;
  *)
    echo "$usage" >&2
    exit 2
    ;;
esac
