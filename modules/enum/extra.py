"""NFS, DB ports, RPC — enum non destructive."""
from __future__ import annotations

import socket
import subprocess
from datetime import datetime
from typing import Callable, Optional

from core.validation import ValidationError, validate_target


def nfs_enum(target: str, progress: Optional[Callable] = None) -> dict:
    try:
        target = validate_target(target)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}
    if progress:
        progress(20, "showmount…")
    findings = []
    raw = ""
    try:
        r = subprocess.run(
            ["showmount", "-e", target],
            capture_output=True, text=True, timeout=20,
        )
        raw = (r.stdout or "") + (r.stderr or "")
        if r.returncode == 0 and ("Export" in raw or "/" in raw):
            findings.append({
                "severity": "high",
                "title": f"Exports NFS visibles sur {target}",
                "description": raw[:500],
                "phase": "enum",
                "target": target,
                "evidence": raw[:400],
                "remediation": "Restreindre exports, root_squash, no_all_squash, firewall 2049.",
            })
    except FileNotFoundError:
        # fallback: port probe only
        open_nfs = _port_open(target, 2049)
        if open_nfs:
            findings.append({
                "severity": "medium",
                "title": f"Port NFS 2049 ouvert sur {target}",
                "description": "showmount non installé (apt install nfs-common) — vérifier exports manuellement",
                "phase": "enum",
                "target": target,
                "remediation": "Installer nfs-common pour showmount -e; restreindre NFS.",
            })
        return {
            "target": target,
            "tool": "nfs",
            "showmount": False,
            "port_2049": open_nfs,
            "findings": findings,
            "raw_tail": raw,
        }
    except Exception as e:
        return {"error": "failed", "message": str(e), "findings": []}

    if progress:
        progress(100, f"{len(findings)} NFS")
    return {
        "target": target,
        "started": datetime.now().isoformat(timespec="seconds"),
        "tool": "showmount",
        "findings": findings,
        "raw_tail": raw[:3000],
    }


def db_ports_enum(target: str, progress: Optional[Callable] = None) -> dict:
    try:
        target = validate_target(target)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}
    ports = {
        1433: "mssql",
        1521: "oracle",
        3306: "mysql",
        5432: "postgres",
        6379: "redis",
        27017: "mongodb",
        9200: "elasticsearch",
        5984: "couchdb",
        11211: "memcached",
    }
    open_ = []
    findings = []
    total = len(ports)
    for i, (port, name) in enumerate(ports.items()):
        if progress and i % 2 == 0:
            progress(5 + int(90 * i / total), f"{name}:{port}")
        if _port_open(target, port):
            open_.append({"port": port, "service": name})
            sev = "high" if name in ("redis", "memcached", "elasticsearch", "mongodb") else "medium"
            findings.append({
                "severity": sev,
                "title": f"Service DB/cache exposé: {name}:{port}",
                "description": "Port ouvert depuis le segment de test",
                "phase": "enum",
                "target": f"{target}:{port}",
                "remediation": "Ne pas exposer DB sur le réseau large; auth forte; TLS; bind localhost/VPN.",
            })
    if progress:
        progress(100, f"{len(open_)} DB ports")
    return {
        "target": target,
        "started": datetime.now().isoformat(timespec="seconds"),
        "open": open_,
        "findings": findings,
        "count": len(open_),
    }


def _port_open(host: str, port: int, timeout: float = 1.2) -> bool:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        ok = s.connect_ex((host, port)) == 0
        s.close()
        return ok
    except Exception:
        return False
