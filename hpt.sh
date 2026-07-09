#!/bin/bash
# HARMATTAN-PT launcher
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1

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

HOST="${HPT_HOST:-127.0.0.1}"
PORT="${HPT_PORT:-8090}"
echo "[*] HARMATTAN-PT → http://${HOST}:${PORT}"
exec "$PYTHON" app.py
