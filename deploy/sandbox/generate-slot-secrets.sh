#!/usr/bin/env bash
set -euo pipefail

# Generates cryptographically random 32-byte hex per-slot RPC secrets
# (slot-1.secret .. slot-N.secret) and a one-time bootstrap.secret with strict
# 0400 permissions. Never overwrites existing secret files unless --force is given.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRETS_DIR="${WA_SECRETS_DIR:-${SCRIPT_DIR}/secrets}"
SLOT_COUNT=3
FORCE=0

usage() {
  cat <<'EOF'
Usage: generate-slot-secrets.sh [OPTIONS]

Options:
  --dir <path>     Target directory for secret files (default: deploy/sandbox/secrets)
  --slots <N>      Number of pre-provisioned transport slots (default: 3, range: 1-32)
  --force          Overwrite existing secret files (use for planned rotation)
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      [[ $# -ge 2 ]] || { echo "Error: --dir requires a path" >&2; exit 2; }
      SECRETS_DIR="$2"
      shift 2
      ;;
    --slots)
      [[ $# -ge 2 ]] || { echo "Error: --slots requires a number" >&2; exit 2; }
      SLOT_COUNT="$2"
      shift 2
      ;;
    --force)
      FORCE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! [[ "$SLOT_COUNT" =~ ^[1-9][0-9]*$ ]] || (( SLOT_COUNT < 1 || SLOT_COUNT > 32 )); then
  echo "Error: --slots must be an integer between 1 and 32 (got: ${SLOT_COUNT})" >&2
  exit 2
fi

generate_hex_32() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif command -v node >/dev/null 2>&1; then
    node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))"
  else
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  fi
}

write_secret_file() {
  local target_file="$1"
  if [[ -e "$target_file" ]]; then
    if (( FORCE == 0 )); then
      chmod 0400 "$target_file"
      echo "Preserved existing secret: ${target_file} (0400)"
      return 0
    fi
    chmod 0600 "$target_file"
    rm -f "$target_file"
  fi

  local tmp_file
  tmp_file="$(mktemp "${SECRETS_DIR}/.tmp.XXXXXX")"
  chmod 0600 "$tmp_file"
  generate_hex_32 >"$tmp_file"
  chmod 0400 "$tmp_file"
  mv -f "$tmp_file" "$target_file"
  chmod 0400 "$target_file"
  echo "Generated secret: ${target_file} (0400)"
}

umask 077
mkdir -p "$SECRETS_DIR"
chmod 0700 "$SECRETS_DIR"

for (( i = 1; i <= SLOT_COUNT; i++ )); do
  write_secret_file "${SECRETS_DIR}/slot-${i}.secret"
done

write_secret_file "${SECRETS_DIR}/bootstrap.secret"

echo "Secrets ready in ${SECRETS_DIR} (${SLOT_COUNT} slot secrets + bootstrap.secret, mode 0400)."
