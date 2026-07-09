"""Active Directory enumeration helpers (safe / non-destructive)."""
from __future__ import annotations

import socket
import subprocess
from datetime import datetime
from typing import Callable, Optional

from core.validation import ValidationError, validate_target


def ad_methodology() -> dict:
    return {
        "phases": [
            {
                "id": "recon_ad",
                "title": "Recon AD",
                "items": [
                    "Identifier le domaine (DNS SRV _ldap._tcp)",
                    "Lister DC (nslookup, nmap 88/389/636/3268)",
                    "Anonymous LDAP bind? null session SMB?",
                ],
            },
            {
                "id": "enum_ad",
                "title": "Énumération",
                "items": [
                    "users (RID cycling, kerbrute userenum si ROE)",
                    "groups, GPO, trusts",
                    "BloodHound / SharpHound (si autorisé)",
                    "AS-REP roastable / Kerberoastable (si auth user)",
                ],
            },
            {
                "id": "abuse",
                "title": "Abus courants (manuel / ROE)",
                "items": [
                    "Kerberoasting",
                    "AS-REP Roasting",
                    "NTLM relay (coercions)",
                    "ACL abuse (GenericAll, WriteDACL)",
                    "Unconstrained/Constrained Delegation",
                    "ADCS ESC1–ESC8",
                    "Golden/Silver ticket (post DA)",
                ],
            },
            {
                "id": "defense",
                "title": "Remédiations types",
                "items": [
                    "Tiering model, LAPS, Protected Users",
                    "SMB signing, LDAP signing/channel binding",
                    "Disable NTLM où possible, MFA admin",
                    "Audit ACLs et ADCS templates",
                ],
            },
        ],
        "ports": {
            88: "Kerberos",
            135: "RPC",
            139: "NetBIOS",
            389: "LDAP",
            445: "SMB",
            464: "kpasswd",
            636: "LDAPS",
            3268: "Global Catalog",
            3269: "GC SSL",
            5985: "WinRM HTTP",
            5986: "WinRM HTTPS",
        },
    }


def ad_enum(target: str, progress: Optional[Callable] = None) -> dict:
    try:
        target = validate_target(target)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}

    if progress:
        progress(10, "Ports AD…")
    ports = [88, 135, 139, 389, 445, 464, 636, 3268, 3269, 5985, 5986]
    open_ports = []
    for i, port in enumerate(ports):
        if progress and i % 2 == 0:
            progress(10 + int(50 * i / len(ports)), f"Port {port}")
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.2)
            if s.connect_ex((target, port)) == 0:
                open_ports.append({
                    "port": port,
                    "service": ad_methodology()["ports"].get(port, "unknown"),
                })
            s.close()
        except Exception:
            pass

    ldap = None
    if any(p["port"] == 389 for p in open_ports):
        if progress:
            progress(70, "LDAP anon probe…")
        ldap = _ldap_rootdse(target)

    smb = None
    if any(p["port"] == 445 for p in open_ports):
        if progress:
            progress(85, "SMB…")
        smb = _smb_null(target)

    findings = []
    if open_ports:
        findings.append({
            "severity": "info",
            "title": f"Services AD/Windows détectés sur {target}",
            "description": ", ".join(f"{p['port']}/{p['service']}" for p in open_ports),
            "phase": "ad",
            "target": target,
        })
    if ldap and ldap.get("anonymous_ok"):
        findings.append({
            "severity": "high",
            "title": f"LDAP accessible (bind anonyme possible?) sur {target}",
            "description": str(ldap.get("info", ""))[:400],
            "phase": "ad",
            "target": target,
            "remediation": "Restreindre LDAP anon, imposer LDAPS + auth.",
        })

    if progress:
        progress(100, "AD enum done")
    return {
        "target": target,
        "started": datetime.now().isoformat(timespec="seconds"),
        "open_ports": open_ports,
        "ldap": ldap,
        "smb": smb,
        "methodology": ad_methodology(),
        "findings": findings,
        "is_likely_dc": any(p["port"] in (88, 389, 636) for p in open_ports),
    }


def _ldap_rootdse(host: str) -> dict:
    """Best-effort ldapsearch if available."""
    try:
        r = subprocess.run(
            ["ldapsearch", "-x", "-H", f"ldap://{host}", "-s", "base", "-b", "", "(objectClass=*)", "+"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        out = (r.stdout or r.stderr or "")[:2500]
        return {
            "available": True,
            "anonymous_ok": r.returncode == 0 and (
                "namingcontexts" in out.lower() or "rootdomainnamingcontext" in out.lower()
            ),
            "info": out,
        }
    except FileNotFoundError:
        return {"available": False, "message": "ldapsearch non installé (apt install ldap-utils)"}
    except Exception as e:
        return {"available": False, "error": str(e)}


def _smb_null(host: str) -> dict:
    try:
        r = subprocess.run(
            ["smbclient", "-L", f"//{host}", "-N", "-g"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return {
            "available": True,
            "returncode": r.returncode,
            "output": (r.stdout or r.stderr or "")[:2000],
            "null_session_hint": r.returncode == 0 and "Disk" in (r.stdout or ""),
        }
    except FileNotFoundError:
        return {"available": False, "message": "smbclient manquant"}
    except Exception as e:
        return {"available": False, "error": str(e)}
