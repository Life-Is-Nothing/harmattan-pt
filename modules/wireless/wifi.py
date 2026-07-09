"""Wireless assessment helpers — tool detection + methodology (no attack automation)."""
from __future__ import annotations

import shutil
import subprocess
from datetime import datetime


def wireless_assessment() -> dict:
    tools = {}
    for name in (
        "iwconfig", "iw", "nmcli", "airmon-ng", "airodump-ng", "aireplay-ng",
        "aircrack-ng", "reaver", "wash", "hcxdumptool", "wifite",
    ):
        tools[name] = shutil.which(name) is not None

    interfaces = []
    try:
        out = subprocess.check_output(["iw", "dev"], stderr=subprocess.DEVNULL, text=True, timeout=5)
        cur = None
        for line in out.splitlines():
            if "Interface" in line:
                cur = line.split()[-1]
                interfaces.append({"name": cur, "type": ""})
            elif cur and "type" in line:
                interfaces[-1]["type"] = line.split()[-1]
    except Exception:
        try:
            out = subprocess.check_output(["iwconfig"], stderr=subprocess.DEVNULL, text=True, timeout=5)
            for line in out.splitlines():
                if "IEEE 802.11" in line:
                    interfaces.append({"name": line.split()[0], "type": "managed/monitor?"})
        except Exception:
            pass

    methodology = [
        {"step": 1, "title": "Recon passif", "detail": "Identifier SSID, BSSID, canaux, encryption (WPA2/3), clients"},
        {"step": 2, "title": "Rogue AP / Evil Twin", "detail": "Si ROE autorise — capturer handshakes éthiques uniquement"},
        {"step": 3, "title": "WPA handshake", "detail": "Capture + crack offline (hashcat) — jamais de deauth massif hors ROE"},
        {"step": 4, "title": "WPS", "detail": "Tester Pixie Dust si WPS actif (wash/reaver) — lab only"},
        {"step": 5, "title": "Guest isolation", "detail": "Vérifier segmentation guest/corporate"},
        {"step": 6, "title": "Enterprise (EAP)", "detail": "Cert validation, evil twin EAP, user/pass capture si autorisé"},
        {"step": 7, "title": "Rapport", "detail": "Signal, crypto faible, clients vulnérables, reco WPA3/802.1X"},
    ]

    findings = []
    if not any(tools.get(t) for t in ("airmon-ng", "airodump-ng", "aircrack-ng")):
        findings.append({
            "severity": "info",
            "title": "Suite Aircrack non détectée",
            "description": "Installer aircrack-ng pour audits Wi‑Fi (apt install aircrack-ng)",
            "phase": "wireless",
        })

    return {
        "started": datetime.now().isoformat(timespec="seconds"),
        "tools": tools,
        "interfaces": interfaces,
        "methodology": methodology,
        "findings": findings,
        "note": "Module non offensif automatique — exécution manuelle des attaques Wi‑Fi dans le cadre ROE.",
    }
