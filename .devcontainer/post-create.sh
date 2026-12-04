#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PYTHON_BIN="$(command -v python3 || command -v python || true)"
if [[ -z "$PYTHON_BIN" ]]; then
  echo "Python is missing; installing the Codespaces runtime packages."
  sudo apt-get update
  sudo apt-get install -y python3 python3-pip python3-venv
  PYTHON_BIN="$(command -v python3)"
fi

if ! "$PYTHON_BIN" -m venv .venv-codespaces 2>/dev/null; then
  echo "Python venv support is missing; installing python3-venv."
  sudo apt-get update
  sudo apt-get install -y python3-venv
  "$PYTHON_BIN" -m venv .venv-codespaces
fi

.venv-codespaces/bin/python -m pip install --upgrade pip
.venv-codespaces/bin/python -m pip install --editable ".[dev]"

mkdir -p "$HOME/.local/bin"
ln -sfn "$REPO_ROOT/.venv-codespaces/bin/sentinel" "$HOME/.local/bin/sentinel"
if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
  echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"
  export PATH="$HOME/.local/bin:$PATH"
fi

mkdir -p "${SENTINEL_DATA_DIR:-$REPO_ROOT/data}"

# A Codespaces secret is exported as an environment variable automatically.
# Use the free router only when the user did not set a model secret.
if [[ -z "${OPENROUTER_MODEL:-}" ]]; then
  echo 'export OPENROUTER_MODEL=openrouter/free' >> "$HOME/.bashrc"
  export OPENROUTER_MODEL=openrouter/free
fi

echo
echo "Sentinel Codespace is ready."
echo "  Check tools:  sentinel -t"
echo "  Run tests:    .venv-codespaces/bin/python -m pytest -q"
echo "  Start:        sentinel -c -a <authorized-target>"
echo
echo "Reminder: private lab targets require network/VPN reachability from this Codespace."
