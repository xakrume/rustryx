#!/usr/bin/env bash
# Starts or removes the BuildKit builder of one CI job, on the engine behind
# DOCKER_HOST (gitlab.xakru.me: the runner's podman socket).
#
#   ci/buildx-builder.sh create <name>   start buildkitd, register it, select it
#   ci/buildx-builder.sh rm <name>       remove both with their state (never fails)
#
# Why not `buildx create --driver docker-container`: that driver always asks
# for a privileged container, and podman there cannot create one (open
# /dev/.incus-mounts: permission denied). The rootless image does not help
# either: nested user namespaces are refused (newuidmap: write to uid_map).
# So buildkitd runs as root in a plain container started here, with SYS_ADMIN
# and the capabilities BuildKit grants each RUN step (NET_RAW, MKNOD,
# AUDIT_WRITE are not in podman's default set), seccomp and AppArmor
# unconfined, and buildx reaches it with the `remote` driver.
# --oci-worker-no-process-sandbox: without privileges BuildKit cannot mount a
# fresh /proc per step, so RUN steps share buildkitd's process namespace.
# Acceptable for a builder that lives for one job.
#
# Network: host. Containers on the engine's bridge have no outbound NAT there.
# buildkitd listens on 127.0.0.1, on a random port, with mutual TLS: a CA and
# certificates made for this job only, so nothing else on that host network
# can drive it. RUN steps use the host network (--oci-worker-net=host) and get
# the proxy as build arguments from the build job; buildkitd gets it as
# environment, passed by name so the values never reach a command line or log.
#
# The engine outlives the job, unlike docker-in-docker: the name is per job and
# `rm` runs in after_script, so a cancelled job leaves neither a container nor
# its state volume behind.
#
#   BUILDKIT_IMAGE    the moby/buildkit image (pinned by digest in CI)
#   BUILDKITD_CONFIG  optional buildkitd.toml content, for registry mirrors:
#                     buildkitd does not read the engine's registries.conf, so a
#                     runner whose engine pulls through mirrors (gitlab.xakru.me:
#                     Nexus; the proxy refuses manifest requests by digest) has
#                     to give BuildKit the same table
set -euo pipefail

usage="usage: buildx-builder.sh {create|rm} <name>"
action=${1:?$usage}
name=${2:?$usage}
pki="${TMPDIR:-/tmp}/buildkit-$name"

# make_pki: CA, server certificate for 127.0.0.1, client certificate.
make_pki() {
  rm -rf "$pki" && mkdir -p "$pki" && chmod 0700 "$pki"
  (
    cd "$pki"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
      -subj "/CN=buildkit-ca-$name" -keyout ca-key.pem -out ca.pem \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
    leaf() { # file-prefix cn extensions
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -subj "/CN=$2" -keyout "$1-key.pem" -out "$1.csr" 2>/dev/null
      printf '%s\n' "$3" >"$1.ext"
      openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
        -days 1 -extfile "$1.ext" -out "$1.pem" 2>/dev/null
    }
    leaf server buildkitd "$(printf '%s\n' 'basicConstraints=CA:FALSE' \
      'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' 'subjectAltName=IP:127.0.0.1')"
    leaf client buildx "$(printf '%s\n' 'basicConstraints=CA:FALSE' \
      'keyUsage=critical,digitalSignature' 'extendedKeyUsage=clientAuth')"
    rm -f ./*.csr ./*.ext ./*.srl ca-key.pem
  )
}

start_buildkitd() { # port
  local image=${BUILDKIT_IMAGE:?BUILDKIT_IMAGE names the BuildKit image}
  local server
  local -a config=()
  server=$(mktemp -d)
  cp "$pki/ca.pem" "$pki/server.pem" "$pki/server-key.pem" "$server/"
  if [ -n "${BUILDKITD_CONFIG:-}" ]; then
    printf '%s\n' "$BUILDKITD_CONFIG" >"$server/buildkitd.toml"
    config=(--config /job/buildkitd.toml)
  fi
  docker create --name "$name" --network host \
    --cap-add SYS_ADMIN --cap-add NET_RAW --cap-add MKNOD --cap-add AUDIT_WRITE \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    -e HTTP_PROXY -e HTTPS_PROXY -e NO_PROXY -e http_proxy -e https_proxy -e no_proxy \
    "$image" --addr "tcp://127.0.0.1:$1" "${config[@]}" \
    --tlscacert /job/ca.pem --tlscert /job/server.pem --tlskey /job/server-key.pem \
    --oci-worker-no-process-sandbox --oci-worker-net=host >/dev/null
  docker cp "$server" "$name:/job" >/dev/null
  rm -rf "$server"
  docker start "$name" >/dev/null
}

wait_ready() {
  for _ in $(seq 1 30); do
    if docker buildx inspect --bootstrap "$name" >/dev/null 2>&1; then
      echo "builder $name: running"
      return 0
    fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$name" 2>/dev/null)" != true ]; then
      break
    fi
    sleep 2
  done
  echo "builder $name did not come up; buildkitd log:" >&2
  docker logs --tail 40 "$name" >&2 2>&1 || true
  return 1
}

case "$action" in
  create)
    port=$(shuf -i 20000-59999 -n 1)
    make_pki
    start_buildkitd "$port"
    docker buildx create --use --name "$name" --driver remote \
      --driver-opt "cacert=$pki/ca.pem,cert=$pki/client.pem,key=$pki/client-key.pem" \
      "tcp://127.0.0.1:$port" >/dev/null
    wait_ready
    ;;
  rm)
    docker buildx rm -f "$name" >/dev/null 2>&1 || true
    docker rm -f -v "$name" >/dev/null 2>&1 || true
    rm -rf "$pki"
    ;;
  *)
    echo "$usage" >&2
    exit 2
    ;;
esac
