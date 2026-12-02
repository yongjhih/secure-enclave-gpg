#!/usr/bin/env bash
# ==============================================================================
# se-gpg-docker: Docker/Podman wrapper CLI for secure-enclave-gpg
#
# Enables Linux containers to sign Git commits & tags using the macOS host's
# Apple Secure Enclave (ECDSA P-256) + Touch ID / WebAuthn Passkey via an
# authenticated localhost TCP bridge, without ever mounting the private key
# blob (`key.se`) into the container.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SE_GPG_IMAGE="${SE_GPG_IMAGE:-se-gpg-docker:latest}"
SE_GPG_HOME_HOST="${SE_GPG_HOME:-$HOME/.se-gpg}"
SE_GPG_TCP_PORT="${SE_GPG_TCP_PORT:-19823}"
SE_GPG_BIN="${SE_GPG_BIN:-$(command -v se-gpg 2>/dev/null || echo "$HOME/.local/bin/se-gpg")}"

CONTAINER_RUNTIME=""
if [ "${SE_GPG_NO_DOCKER:-0}" != "1" ]; then
  if command -v docker >/dev/null 2>&1; then
    CONTAINER_RUNTIME="docker"
  elif command -v podman >/dev/null 2>&1; then
    CONTAINER_RUNTIME="podman"
  fi
fi

if [ -z "$CONTAINER_RUNTIME" ]; then
  echo "Error: Neither 'docker' nor 'podman' was found in your PATH." >&2
  echo "Install Docker (https://docs.docker.com/get-docker/) or Podman (https://podman.io/)." >&2
  exit 1
fi

usage() {
  cat <<EOF
se-gpg-docker — Docker/Podman wrapper for Apple Secure Enclave GPG signing

USAGE:
  se-gpg-docker <command> [args...]

COMMANDS:
  build                 Build local Docker image ($SE_GPG_IMAGE)
  shell                 Start an interactive container shell with Secure Enclave Git signing ready
  run <cmd...>          Execute a command inside the container with Secure Enclave Git signing ready
  status                Check macOS host se-gpg bridge status from inside the container
  unlock [--passkey]    Trigger host Touch ID / Passkey unlock from inside the container
  lock                  Lock the host se-gpg session from inside the container
  covpages [args...]    Run covpages report generation inside the container
  help, --help          Show this help message

ENVIRONMENT VARIABLES:
  SE_GPG_IMAGE          Container image (default: se-gpg-docker:latest)
  SE_GPG_TCP_PORT       Host localhost TCP bridge port (default: 19823)
  SE_GPG_HOME           Host se-gpg directory (default: ~/.se-gpg)
EOF
}

if [ $# -eq 0 ] || [ "$1" = "help" ] || [ "$1" = "--help" ] || [ "$1" = "-h" ]; then
  usage
  exit 0
fi

if [ "$1" = "build" ]; then
  shift
  echo "Building $SE_GPG_IMAGE from $REPO_ROOT/Dockerfile ..."
  exec "$CONTAINER_RUNTIME" build -t "$SE_GPG_IMAGE" "$@" "$REPO_ROOT"
fi

ensure_host_bridge() {
  if [ ! -f "$SE_GPG_HOME_HOST/config.json" ]; then
    echo "Error: se-gpg is not initialized in $SE_GPG_HOME_HOST. Run 'se-gpg init' on macOS first." >&2
    exit 1
  fi

  local need_start=1
  if [ -f "$SE_GPG_HOME_HOST/bridge.port" ]; then
    local running_port
    running_port="$(cat "$SE_GPG_HOME_HOST/bridge.port" 2>/dev/null || true)"
    if [ "$running_port" = "$SE_GPG_TCP_PORT" ] && [ -x "$SE_GPG_BIN" ] && "$SE_GPG_BIN" status >/dev/null 2>&1; then
      need_start=0
    fi
  fi

  if [ "$need_start" -eq 1 ]; then
    if [ ! -x "$SE_GPG_BIN" ]; then
      echo "Error: host se-gpg binary not found at $SE_GPG_BIN." >&2
      exit 1
    fi
    "$SE_GPG_BIN" agent --stop >/dev/null 2>&1 || true
    nohup "$SE_GPG_BIN" agent --foreground --tcp-port "$SE_GPG_TCP_PORT" \
      >>"$SE_GPG_HOME_HOST/agent.log" 2>&1 &
    for _ in $(seq 1 30); do
      if [ -f "$SE_GPG_HOME_HOST/bridge.port" ] && [ -f "$SE_GPG_HOME_HOST/bridge.token" ]; then
        break
      fi
      sleep 0.1
    done
  fi
}

TTY_FLAGS=("-i")
if [ -t 0 ] && [ -t 1 ]; then
  TTY_FLAGS=("-it")
fi

USER_FLAGS=()
if [ "$(uname -s)" != "MINGW"* ] && [ "$(uname -s)" != "CYGWIN"* ] && [ "$(id -u)" != "0" ]; then
  USER_FLAGS=("-u" "$(id -u):$(id -g)")
fi

build_common_args() {
  ensure_host_bridge
  local token
  token="$(cat "$SE_GPG_HOME_HOST/bridge.token")"
  COMMON_ARGS=(
    --rm
    "${TTY_FLAGS[@]}"
    --add-host=host.docker.internal:host-gateway
    -e "SE_GPG_AGENT_HOST=host.docker.internal"
    -e "SE_GPG_AGENT_PORT=$SE_GPG_TCP_PORT"
    -e "SE_GPG_BRIDGE_TOKEN=$token"
    -e "SE_GPG_HOME=/run/se-gpg"
    -v "$PWD:/workspace"
    -w /workspace
    -v "$SE_GPG_HOME_HOST/config.json:/run/se-gpg/config.json:ro"
    -v "$SE_GPG_HOME_HOST/public.asc:/run/se-gpg/public.asc:ro"
  )
  # Notice: key.se is intentionally NEVER mounted into the container!
}

CMD="$1"
shift

case "$CMD" in
  status|unlock|lock)
    build_common_args
    exec "$CONTAINER_RUNTIME" run "${COMMON_ARGS[@]}" "$SE_GPG_IMAGE" "$CMD" "$@"
    ;;
  shell)
    build_common_args
    KEY_ID="$(python3 -c "import json; print(json.load(open('$SE_GPG_HOME_HOST/config.json'))['keyID'])")"
    exec "$CONTAINER_RUNTIME" run "${COMMON_ARGS[@]}" \
      --entrypoint /bin/bash "$SE_GPG_IMAGE" -lc "
        gpg --batch --import /run/se-gpg/public.asc >/dev/null 2>&1 || true
        git config --global gpg.format openpgp
        git config --global gpg.program /usr/local/bin/se-gpg-remote
        git config --global user.signingkey '$KEY_ID'
        git config --global commit.gpgsign true
        git config --global tag.gpgsign true
        exec bash
      "
    ;;
  run)
    if [ $# -eq 0 ]; then
      echo "Usage: se-gpg-docker run <command...>" >&2
      exit 2
    fi
    build_common_args
    KEY_ID="$(python3 -c "import json; print(json.load(open('$SE_GPG_HOME_HOST/config.json'))['keyID'])")"
    exec "$CONTAINER_RUNTIME" run "${COMMON_ARGS[@]}" "${USER_FLAGS[@]}" \
      -e "HOME=/tmp/se-gpg-container-home" \
      --entrypoint /bin/bash "$SE_GPG_IMAGE" -lc "
        mkdir -p \"\$HOME\"
        gpg --batch --import /run/se-gpg/public.asc >/dev/null 2>&1 || true
        git config --global --add safe.directory /workspace
        git config --global gpg.format openpgp
        git config --global gpg.program /usr/local/bin/se-gpg-remote
        git config --global user.signingkey '$KEY_ID'
        git config --global commit.gpgsign true
        git config --global tag.gpgsign true
        exec \"\$@\"
      " -- "$@"
    ;;
  covpages)
    COVPAGES_IMAGE="${COVPAGES_IMAGE:-ghcr.io/yongjhih/covpages:latest}"
    exec "$CONTAINER_RUNTIME" run --rm "${TTY_FLAGS[@]}" "${USER_FLAGS[@]}" \
      -v "$PWD:/workspace" -w /workspace \
      "$COVPAGES_IMAGE" "$@"
    ;;
  *)
    build_common_args
    exec "$CONTAINER_RUNTIME" run "${COMMON_ARGS[@]}" "$SE_GPG_IMAGE" "$CMD" "$@"
    ;;
esac
