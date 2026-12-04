#!/usr/bin/env bash
set -euo pipefail

# Host helper script for validating and launching the wa-mcp-gateway sbx microVM.
# Guarantees non-interactive auth checks so CI and scripts never hang on an OAuth
# device prompt when `sbx login` has not been completed.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST_PATH="${SCRIPT_DIR}/wa-gateway.sbxenv.yaml"
POLICY_PATH="${SCRIPT_DIR}/sbx-egress-policy.yaml"
SBX_BIN="${SBX_BIN:-sbx}"

usage() {
  cat <<'EOF'
Usage: sbx-helper.sh <command>

Commands:
  check-auth   Verify `sbx` CLI availability and non-interactive login status.
  smoke        Validate auth and run a non-interactive sbx smoke check.
  run          Validate auth and launch the wa-mcp-gateway sbx microVM environment.
  -h, --help   Show this help message
EOF
}

check_sbx_auth() {
  if ! command -v "$SBX_BIN" >/dev/null 2>&1; then
    echo "Error: '${SBX_BIN}' CLI not found on PATH. Install sbx and run 'sbx login' before using the microVM runtime." >&2
    return 1
  fi

  # Non-interactive auth check: close stdin and disable browser prompts so sbx
  # can never block waiting for OAuth device flow.
  local auth_output=""
  if ! auth_output="$(SBX_NO_PROMPT=1 CI=1 "$SBX_BIN" whoami </dev/null 2>&1)"; then
    echo "Error: sbx is not authenticated on this host. Run 'sbx login' interactively as the owner user first." >&2
    if [[ -n "$auth_output" ]]; then
      echo "Details: ${auth_output}" >&2
    fi
    return 1
  fi

  if grep -Eiq '(not logged in|unauthenticated|login required|expired|please run.*sbx login)' <<<"$auth_output"; then
    echo "Error: sbx session is not authenticated. Run 'sbx login' interactively as the owner user first." >&2
    return 1
  fi

  return 0
}

cmd="${1:-}"
case "$cmd" in
  check-auth)
    check_sbx_auth
    echo "sbx authentication verified."
    ;;
  smoke)
    if [[ ! -f "$MANIFEST_PATH" || ! -f "$POLICY_PATH" ]]; then
      echo "Error: Missing sbx manifests in ${SCRIPT_DIR}" >&2
      exit 1
    fi
    check_sbx_auth
    echo "Running sbx microVM smoke validation against ${MANIFEST_PATH}..."
    SBX_NO_PROMPT=1 "$SBX_BIN" env validate -f "$MANIFEST_PATH" </dev/null
    ;;
  run)
    if [[ ! -f "$MANIFEST_PATH" || ! -f "$POLICY_PATH" ]]; then
      echo "Error: Missing sbx manifests in ${SCRIPT_DIR}" >&2
      exit 1
    fi
    check_sbx_auth
    exec "$SBX_BIN" env run -f "$MANIFEST_PATH"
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
