#!/usr/bin/env bash
set -euo pipefail

SE_GPG_DIR="${SE_GPG_HOME:-$HOME/.se-gpg}"

if [ -f "$SE_GPG_DIR/public.asc" ]; then
  gpg --batch --import "$SE_GPG_DIR/public.asc" >/dev/null 2>&1 || true
fi

if [ -f "$SE_GPG_DIR/config.json" ]; then
  KEY_ID="$(python3 -c "import json; print(json.load(open('$SE_GPG_DIR/config.json'))['keyID'])")"
  git config --global gpg.format openpgp
  git config --global gpg.program /usr/local/bin/se-gpg-remote
  git config --global user.signingkey "$KEY_ID"
  git config --global commit.gpgsign true
  git config --global tag.gpgsign true
  echo "[se-gpg devcontainer] Configured git to sign via host Apple Secure Enclave (Key ID: $KEY_ID)."
  echo "[se-gpg devcontainer] Ensure host agent bridge is running on macOS:"
  echo "  se-gpg agent --tcp-port 19823"
else
  echo "[se-gpg devcontainer] Note: ~/.se-gpg/config.json not mounted; run 'se-gpg init' on macOS host to enable container signing."
fi
