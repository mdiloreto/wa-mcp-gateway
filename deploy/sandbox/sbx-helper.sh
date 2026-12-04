#!/usr/bin/env bash
set -euo pipefail

# Host helper script for validating, building templates for, and launching the
# wa-mcp-gateway Docker Sandboxes (sbx v0.47+) microVM environment.
# Guarantees non-interactive auth checks so CI and scripts never hang on an OAuth
# device prompt when `sbx login` has not been completed.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MANIFEST_PATH="${SCRIPT_DIR}/wa-gateway.sbxenv.yaml"
POLICY_PATH="${SCRIPT_DIR}/sbx-egress-policy.yaml"
DOCKERFILE_PATH="${SCRIPT_DIR}/Dockerfile.sandbox"
TEMPLATE_IMAGE="docker.io/local/wa-mcp-gateway-sandbox:local"

resolve_sbx_bin() {
  if [[ -n "${SBX_BIN+x}" ]]; then
    printf '%s\n' "$SBX_BIN"
    return 0
  fi

  if command -v sbx >/dev/null 2>&1; then
    printf '%s\n' "sbx"
    return 0
  fi

  local candidates=()
  local candidate
  if [[ -n "${HOME:-}" ]]; then
    for candidate in "${HOME}/.local/share/docker-sandboxes/"*/bin/sbx; do
      if [[ -x "$candidate" ]]; then
        candidates+=("$candidate")
      fi
    done
  fi

  if (( ${#candidates[@]} > 0 )); then
    printf '%s\n' "${candidates[@]}" | sort -V | tail -n 1
    return 0
  fi

  printf '%s\n' "sbx"
}

SBX_BIN="$(resolve_sbx_bin)"

usage() {
  cat <<'EOF'
Usage: sbx-helper.sh <command> [args...]

Commands:
  check-auth       Verify `sbx` CLI availability, authentication, and daemon connectivity.
  smoke            Validate auth and run `sbx env plan` against wa-gateway.sbxenv.yaml.
  build-template   Build the local DinD shell template image and load it into sbx.
  load-images      Stream the 4 built local runtime images into the wa-mcp-gateway microVM.
  policy-commands  Print the explicit host `sbx policy` commands mirroring sbx-egress-policy.yaml.
  run [args...]    Validate auth and launch the wa-mcp-gateway microVM environment detached.
  -h, --help       Show this help message.
EOF
}

check_sbx_auth() {
  if [[ -z "$SBX_BIN" ]] || { ! command -v "$SBX_BIN" >/dev/null 2>&1 && [[ ! -x "$SBX_BIN" ]]; }; then
    echo "Error: '${SBX_BIN}' CLI not found. Install Docker Sandboxes (sbx) and run 'sbx login' before using the microVM runtime." >&2
    return 1
  fi

  # Non-interactive auth & daemon check: close stdin, disable prompts, and bound runtime
  # so sbx can never block waiting for an OAuth device flow.
  local auth_output=""
  local rc=0
  if command -v timeout >/dev/null 2>&1; then
    auth_output="$(SBX_NO_PROMPT=1 CI=1 timeout 10 "$SBX_BIN" ls </dev/null 2>&1)" || rc=$?
  else
    auth_output="$(SBX_NO_PROMPT=1 CI=1 "$SBX_BIN" ls </dev/null 2>&1)" || rc=$?
  fi

  if (( rc != 0 )); then
    echo "Error: sbx is not authenticated or daemon is unavailable on this host. Run 'sbx login' interactively as the owner user first." >&2
    if [[ -n "$auth_output" ]]; then
      echo "Details: ${auth_output}" >&2
    fi
    return 1
  fi

  if grep -Eiq '(not logged in|not signed in|complete sign-in|invalid_grant|unauthenticated|login required|expired|please run.*sbx login)' <<<"$auth_output"; then
    echo "Error: sbx session is not authenticated. Run 'sbx login' interactively as the owner user first." >&2
    if [[ -n "$auth_output" ]]; then
      echo "Details: ${auth_output}" >&2
    fi
    return 1
  fi

  return 0
}

cmd="${1:-}"
case "$cmd" in
  check-auth)
    check_sbx_auth
    echo "sbx authentication and daemon connectivity verified."
    ;;
  smoke)
    if [[ ! -f "$MANIFEST_PATH" || ! -f "$POLICY_PATH" ]]; then
      echo "Error: Missing sbx manifests in ${SCRIPT_DIR}" >&2
      exit 1
    fi
    check_sbx_auth
    echo "Running sbx microVM plan validation against ${MANIFEST_PATH}..."
    SBX_NO_PROMPT=1 "$SBX_BIN" env plan "$MANIFEST_PATH" </dev/null
    ;;
  build-template)
    if [[ ! -f "$DOCKERFILE_PATH" ]]; then
      echo "Error: Missing Dockerfile.sandbox at ${DOCKERFILE_PATH}" >&2
      exit 1
    fi
    check_sbx_auth
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' EXIT
    tmp_tar="${tmp_dir}/wa-mcp-gateway-sandbox.tar"
    echo "Building sbx DinD shell template image ${TEMPLATE_IMAGE}..."
    docker build -f "$DOCKERFILE_PATH" -t "$TEMPLATE_IMAGE" "$REPO_ROOT"
    echo "Saving template image and loading into local sbx..."
    docker save -o "$tmp_tar" "$TEMPLATE_IMAGE"
    "$SBX_BIN" template load "$tmp_tar"
    ;;
  load-images)
    check_sbx_auth
    runtime_images=(
      "wa-mcp-gateway/broker:local"
      "wa-mcp-gateway/transport-worker:local"
      "wa-mcp-gateway/egress-proxy:local"
      "wa-mcp-gateway/mcp-server:local"
    )
    missing_images=()
    for img in "${runtime_images[@]}"; do
      if ! docker image inspect "$img" >/dev/null 2>&1; then
        missing_images+=("$img")
      fi
    done
    if (( ${#missing_images[@]} > 0 )); then
      echo "Error: Missing required local runtime image(s): ${missing_images[*]}" >&2
      echo "Build them on the host first with:" >&2
      echo "  docker compose -f deploy/sandbox/compose.yaml --profile slot-1 build" >&2
      exit 1
    fi
    echo "Streaming 4 local runtime images into wa-mcp-gateway microVM..."
    docker save "${runtime_images[@]}" | "$SBX_BIN" exec -i wa-mcp-gateway -- docker load
    ;;
  policy-commands)
    cat <<'EOF'
# Explicit host `sbx policy` commands mirroring deploy/sandbox/sbx-egress-policy.yaml.
# Review and run these manually as the owner OS user; sbx-helper.sh never mutates global host policy.

# Step 1 (one-time host global policy init, BEFORE `./deploy/sandbox/sbx-helper.sh run`):
# Required once on the host before launching the sandbox, otherwise `sbx` returns `412 Precondition Failed`.
# Note: sets the host's global default sbx policy to deny-all (or use `balanced` if desired; reversible via `sbx policy reset`).
sbx policy init deny-all

# Step 2 (per-sandbox WhatsApp Web :443 allow rule, AFTER `./deploy/sandbox/sbx-helper.sh run`):
# Must run after the sandbox exists, otherwise `sbx` returns `sandbox "wa-mcp-gateway" not found`.
sbx policy allow network --sandbox wa-mcp-gateway "whatsapp.com:443,*.whatsapp.com:443,**.whatsapp.com:443,whatsapp.net:443,*.whatsapp.net:443,**.whatsapp.net:443"
EOF
    ;;
  run)
    if [[ ! -f "$MANIFEST_PATH" || ! -f "$POLICY_PATH" ]]; then
      echo "Error: Missing sbx manifests in ${SCRIPT_DIR}" >&2
      exit 1
    fi
    check_sbx_auth
    shift
    exec "$SBX_BIN" env run --detached "$MANIFEST_PATH" "$@"
    ;;
  -h|--help|"")
    usage
    [[ -n "$cmd" ]] && exit 0 || exit 2
    ;;
  *)
    echo "Error: Unknown command '${cmd}'" >&2
    usage >&2
    exit 2
    ;;
esac
