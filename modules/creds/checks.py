"""
Credential surface analysis — NO password spraying / brute force automation.
Identifies auth endpoints and known-default service exposure for manual testing.
"""
from __future__ import annotations

from datetime import datetime
from typing import Callable, Optional

from core.validation import ValidationError, validate_target

# Informational only — pentester validates manually with authorization
DEFAULT_HINTS = {
    22: {"service": "SSH", "hint": "Tester clés faibles / users communs (manual)", "risk": "medium"},
    21: {"service": "FTP", "hint": "Anonymous FTP? comptes constructeur", "risk": "high"},
    23: {"service": "Telnet", "hint": "Clair + defaults fréquents — critique", "risk": "critical"},
    445: {"service": "SMB", "hint": "Null session / guest / shares ouverts", "risk": "high"},
    3389: {"service": "RDP", "hint": "NLA? comptes locaux faibles", "risk": "high"},
    5900: {"service": "VNC", "hint": "Souvent sans auth ou mdp faible", "risk": "critical"},
    3306: {"service": "MySQL", "hint": "root sans mdp? bind-address", "risk": "high"},
    5432: {"service": "PostgreSQL", "hint": "trust auth? defaults", "risk": "high"},
    161: {"service": "SNMP", "hint": "community public/private", "risk": "high"},
    80: {"service": "HTTP", "hint": "admin/admin panels, basic auth", "risk": "medium"},
    443: {"service": "HTTPS", "hint": "login panels, default CMS creds", "risk": "medium"},
    8080: {"service": "HTTP-alt", "hint": "Tomcat/manager, Jenkins, etc.", "risk": "high"},
    8443: {"service": "HTTPS-alt", "hint": "Consoles admin HTTPS", "risk": "high"},
}


def auth_surface(open_ports: list[int], target: str = "") -> dict:
    items = []
    for p in sorted(set(open_ports)):
        if p in DEFAULT_HINTS:
            h = DEFAULT_HINTS[p]
            items.append({
                "port": p,
                "service": h["service"],
                "hint": h["hint"],
                "risk": h["risk"],
                "target": target,
            })
    return {
        "target": target,
        "auth_services": items,
        "count": len(items),
        "note": "Aucun brute-force automatisé. Tests manuels uniquement dans le cadre du ROE.",
    }


def default_checks(
    target: str,
    open_ports: Optional[list[int]] = None,
    progress: Optional[Callable] = None,
) -> dict:
    try:
        target = validate_target(target)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}

    if progress:
        progress(20, "Analyse surface auth…")
    ports = open_ports or []
    surface = auth_surface(ports, target)
    findings = []
    for item in surface["auth_services"]:
        findings.append({
            "severity": item["risk"],
            "title": f"Surface d'auth: {item['service']} :{item['port']}",
            "description": item["hint"],
            "phase": "creds",
            "target": target,
        })
    if progress:
        progress(100, f"{len(findings)} points d'attention")
    return {
        "target": target,
        "started": datetime.now().isoformat(timespec="seconds"),
        "surface": surface,
        "findings": findings,
        "disclaimer": "Module non destructif — pas de spray/brute automatisé.",
    }
