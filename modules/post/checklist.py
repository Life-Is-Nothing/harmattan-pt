"""Post-exploitation methodology guide (documentation, not automated exploit)."""
from __future__ import annotations


def post_exploit_guide(os_hint: str = "unknown") -> dict:
    common = [
        {"id": "stabilize", "title": "Stabiliser l'accès", "detail": "TTY stable, agent autorisé, logs d'accès documentés."},
        {"id": "situational", "title": "Situational awareness", "detail": "whoami, id, hostname, ip a, routes, process list."},
        {"id": "creds", "title": "Chasse aux credentials", "detail": "Configs, history, vaults, tokens — dans le scope uniquement."},
        {"id": "persist", "title": "Persistance (si ROE)", "detail": "Uniquement si explicitement autorisé dans le ROE."},
        {"id": "lateral", "title": "Mouvement latéral", "detail": "Cartographier trusts, shares, admin rights — documenter sans bruit excessif."},
        {"id": "loot", "title": "Preuves", "detail": "Screenshots, commandes, hashes (si autorisé), timestamps."},
        {"id": "cleanup", "title": "Cleanup", "detail": "Retirer outils, comptes test, restaurer état — checklist de sortie."},
    ]
    linux = [
        {"id": "linpeas", "title": "Enum privesc Linux", "detail": "SUID, capabilities, cron, docker.sock, kernel, writable services."},
        {"id": "sudo", "title": "sudo -l", "detail": "Règles sudo dangereuses (GTFOBins)."},
    ]
    windows = [
        {"id": "winpeas", "title": "Enum privesc Windows", "detail": "Token privileges, AlwaysInstallElevated, unquoted paths, services."},
        {"id": "ad", "title": "AD awareness", "detail": "BloodHound/SharpHound si dans le scope domaine."},
    ]
    items = list(common)
    o = (os_hint or "").lower()
    if "win" in o:
        items.extend(windows)
    elif "linux" in o or "unix" in o or "mac" in o:
        items.extend(linux)
    else:
        items.extend(linux + windows)

    return {
        "os_hint": os_hint,
        "items": items,
        "warning": "Ce module est une checklist méthodologique. Aucune exploitation automatique.",
    }
