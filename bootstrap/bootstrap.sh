#!/usr/bin/env bash
set -euo pipefail

HUB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI_DIR="${HUB_ROOT}/cli"

echo "=== AIGuard WSL / Linux / Docker Bootstrap ==="
echo "Hub root: ${HUB_ROOT}"

export AIGUARD_HUB_DIR="${HUB_ROOT}"

# Persist AIGUARD_HUB_DIR in shell profile if interactive user environment
for rc in "${HOME}/.bashrc" "${HOME}/.zshrc"; do
  if [[ -f "${rc}" ]] && ! grep -q "AIGUARD_HUB_DIR" "${rc}"; then
    printf '\nexport AIGUARD_HUB_DIR="%s"\n' "${HUB_ROOT}" >> "${rc}"
  fi
done

if command -v uv >/dev/null 2>&1; then
  echo "Installing aiguard via uv tool install --editable ..."
  uv tool install --force --editable "${CLI_DIR}"
elif command -v python3 >/dev/null 2>&1; then
  echo "uv not found; installing aiguard via python3 -m pip install -e ..."
  python3 -m pip install --user --editable "${CLI_DIR}"
else
  echo "Error: neither uv nor python3 found in PATH." >&2
  exit 1
fi

echo ""
if command -v aiguard >/dev/null 2>&1; then
  aiguard doctor
else
  python3 -m aiguard.main doctor
fi
