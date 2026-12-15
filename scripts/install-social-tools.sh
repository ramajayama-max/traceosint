#!/usr/bin/env bash
set -euo pipefail

# Install the common engines into isolated pipx environments.
# Blackbird is intentionally left as a manual install because its upstream
# packaging/entrypoint varies; see docs/SOCIAL_RECOGNITION.md.
if ! command -v pipx >/dev/null 2>&1; then
  python3 -m pip install --user pipx
  python3 -m pipx ensurepath
fi

pipx install maigret || pipx upgrade maigret
pipx install sherlock-project || pipx upgrade sherlock-project
pipx install social-analyzer || pipx upgrade social-analyzer

echo
echo "Installed optional engines (where pipx succeeded)."
echo "Check availability with: curl http://127.0.0.1:8000/api/social-recognition/tools"
echo "Configure executable overrides in docs/SOCIAL_RECOGNITION.md."
