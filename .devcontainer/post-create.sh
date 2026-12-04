#!/usr/bin/env bash
set -euo pipefail

python -m pip install --upgrade pip
python -m pip install --editable ".[dev]"

mkdir -p "${SENTINEL_DATA_DIR:-$PWD/data}"

# A Codespaces secret is exported as an environment variable automatically.
# Use the free router only when the user did not set a model secret.
if [[ -z "${OPENROUTER_MODEL:-}" ]]; then
  echo 'export OPENROUTER_MODEL=openrouter/free' >> "$HOME/.bashrc"
  export OPENROUTER_MODEL=openrouter/free
fi

echo
echo "Sentinel Codespace is ready."
echo "  Check tools:  sentinel -t"
echo "  Run tests:    python -m pytest -q"
echo "  Start:        sentinel -c -a <authorized-target>"
echo
echo "Reminder: private lab targets require network/VPN reachability from this Codespace."
