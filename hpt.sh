#!/bin/bash
# HARMATTAN-PT launcher
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
# Go tools (nuclei, subfinder, naabu…) + local bins
export PATH="${HOME}/go/bin:${HOME}/.local/bin:/usr/local/go/bin:${PATH}"

PYTHON="./venv/bin/python"
PIP="./venv/bin/pip"

if [ ! -x "$PYTHON" ]; then
  echo "[*] Création venv…"
  python3 -m venv venv
fi

if ! "$PYTHON" -c "import flask" 2>/dev/null; then
  echo "[*] Installation dépendances…"
  "$PIP" install --upgrade pip
  "$PIP" install -r requirements.txt
fi

mkdir -p data reports

if ! command -v nmap &>/dev/null; then
  echo "[!] nmap manquant — sudo apt install nmap"
fi
if ! command -v enum4linux &>/dev/null && ! command -v enum4linux-ng &>/dev/null; then
  echo "[!] enum4linux manquant — bash scripts/install-pt-tools.sh"
fi
if ! command -v smbclient &>/dev/null; then
  echo "[!] smbclient manquant — sudo apt install smbclient"
fi

# Auto-fix missing critical tools once
if ! command -v enum4linux-ng &>/dev/null || ! command -v smbmap &>/dev/null || ! command -v nbtscan &>/dev/null; then
  if [[ -x ./scripts/install-pt-tools.sh ]]; then
    echo "[*] Outils manquants — lancement install-pt-tools.sh…"
    bash ./scripts/install-pt-tools.sh || true
  fi
fi

HOST="${HPT_HOST:-127.0.0.1}"
PORT="${HPT_PORT:-8090}"
echo "[*] HARMATTAN-PT → http://${HOST}:${PORT}"
echo "[*] Tools PATH: ${HOME}/.local/bin + ${HOME}/go/bin"
exec "$PYTHON" app.py
