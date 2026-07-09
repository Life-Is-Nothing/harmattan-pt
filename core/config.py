"""Configuration HARMATTAN-PT."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("HPT_DATA", BASE_DIR / "data"))
REPORTS_DIR = Path(os.environ.get("HPT_REPORTS", BASE_DIR / "reports"))
EVIDENCE_DIR = Path(os.environ.get("HPT_EVIDENCE", DATA_DIR / "evidence"))
DB_PATH = Path(os.environ.get("HPT_DB", DATA_DIR / "pentest.db"))
WORDLISTS_DIR = BASE_DIR / "wordlists"

HOST = os.environ.get("HPT_HOST", "127.0.0.1")
PORT = int(os.environ.get("HPT_PORT", "8090"))
SECRET_KEY = os.environ.get("HPT_SECRET", secrets.token_hex(32))
API_TOKEN = os.environ.get("HPT_TOKEN", "").strip()
AUTO_TOKEN = os.environ.get("HPT_AUTO_TOKEN", "1") in ("1", "true", "True")

MAX_JOBS = int(os.environ.get("HPT_MAX_JOBS", "4"))
NMAP_TIMEOUT = int(os.environ.get("HPT_NMAP_TIMEOUT", "900"))
HTTP_TIMEOUT = float(os.environ.get("HPT_HTTP_TIMEOUT", "12"))
HISTORY_LIMIT = 200
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()

VERSION = "2.0.0"
APP_NAME = "HARMATTAN-PT"
TAGLINE = "Full-Spectrum Penetration Testing Platform — PTES Complete"

LEGAL_ACK = (
    "J'atteste disposer d'une autorisation écrite et valide pour tester "
    "les cibles définies dans le scope de cet engagement. "
    "Tout usage hors cadre légal est interdit."
)

# Full PTES-aligned phases
PHASES = [
    {"id": "pre", "name": "1. Pré-engagement", "order": 0},
    {"id": "recon", "name": "2. Recon / OSINT", "order": 1},
    {"id": "scanning", "name": "3. Scanning", "order": 2},
    {"id": "enum", "name": "4. Énumération", "order": 3},
    {"id": "vuln", "name": "5. Vulnérabilités", "order": 4},
    {"id": "web", "name": "6. Web App (OWASP)", "order": 5},
    {"id": "ad", "name": "7. Active Directory", "order": 6},
    {"id": "creds", "name": "8. Auth / Passwords", "order": 7},
    {"id": "wireless", "name": "9. Wireless", "order": 8},
    {"id": "exploit", "name": "10. Exploitation", "order": 9},
    {"id": "post", "name": "11. Post-exploit", "order": 10},
    {"id": "lateral", "name": "12. Latéral / Pivot", "order": 11},
    {"id": "social", "name": "13. Social Eng.", "order": 12},
    {"id": "report", "name": "14. Reporting", "order": 13},
]


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    WORDLISTS_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
