"""
Wrappers for external pentest binaries (authorized testing only).
Tools: gobuster/ffuf, nikto, whatweb, sslscan, subfinder, naabu,
smbclient, enum4linux / enum4linux-ng, smbmap, nbtscan, snmpwalk.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from core.logging_setup import get_logger
from core.validation import ValidationError, validate_target, validate_url

log = get_logger("hpt.tools_ext")

# Ensure user Go tools + local wrappers are visible
_EXTRA_PATHS = [
    Path.home() / "go" / "bin",
    Path.home() / ".local" / "bin",
    Path("/usr/local/go/bin"),
    Path.home() / "tools" / "pentest",
]


def _ensure_path() -> None:
    parts = os.environ.get("PATH", "").split(":")
    for base in _EXTRA_PATHS:
        s = str(base)
        if s not in parts and base.is_dir():
            parts.insert(0, s)
    os.environ["PATH"] = ":".join(parts)


_ensure_path()


def _which(name: str) -> Optional[str]:
    p = shutil.which(name)
    if p:
        return p
    for base in _EXTRA_PATHS:
        cand = base / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
        # enum4linux.pl style
        cand2 = base / f"{name}.pl"
        if cand2.is_file() and os.access(cand2, os.X_OK):
            return str(cand2)
    return None


# Categories for UI / health dashboard
TOOL_CATALOG: dict[str, dict] = {
    "nmap": {"cat": "scan", "desc": "Scan ports / services"},
    "masscan": {"cat": "scan", "desc": "Scan TCP ultra-rapide"},
    "naabu": {"cat": "scan", "desc": "Port scan ProjectDiscovery"},
    "whois": {"cat": "recon", "desc": "WHOIS domaines"},
    "dig": {"cat": "recon", "desc": "Requêtes DNS"},
    "traceroute": {"cat": "recon", "desc": "Chemin réseau"},
    "subfinder": {"cat": "recon", "desc": "Sous-domaines passifs"},
    "smbclient": {"cat": "enum", "desc": "Client SMB / partages"},
    "rpcclient": {"cat": "enum", "desc": "RPC Windows"},
    "nmblookup": {"cat": "enum", "desc": "NetBIOS lookup"},
    "enum4linux": {"cat": "enum", "desc": "Enum SMB classic"},
    "enum4linux-ng": {"cat": "enum", "desc": "Enum SMB moderne"},
    "smbmap": {"cat": "enum", "desc": "Permissions partages"},
    "nbtscan": {"cat": "enum", "desc": "Scan NetBIOS"},
    "ldapsearch": {"cat": "enum", "desc": "LDAP / AD"},
    "onesixtyone": {"cat": "enum", "desc": "SNMP communities"},
    "snmpwalk": {"cat": "enum", "desc": "SNMP walk"},
    "nikto": {"cat": "web", "desc": "Scan config web"},
    "gobuster": {"cat": "web", "desc": "Dirbust / DNS bust"},
    "ffuf": {"cat": "web", "desc": "Fuzzer web rapide"},
    "dirb": {"cat": "web", "desc": "Directory brute"},
    "dirsearch": {"cat": "web", "desc": "Dir search Python"},
    "whatweb": {"cat": "web", "desc": "Fingerprint techno"},
    "sslscan": {"cat": "web", "desc": "TLS / ciphers"},
    "sqlmap": {"cat": "web", "desc": "SQLi (ROE)"},
    "nuclei": {"cat": "vuln", "desc": "Templates CVE / misconfig"},
    "searchsploit": {"cat": "vuln", "desc": "Base Exploit-DB"},
    "hydra": {"cat": "creds", "desc": "Brute online (ROE)"},
    "hashcat": {"cat": "creds", "desc": "Crack offline GPU"},
    "john": {"cat": "creds", "desc": "Crack offline CPU"},
}


def tool_inventory() -> dict[str, bool]:
    """Simple bool map (compat)."""
    return {n: _which(n) is not None for n in TOOL_CATALOG}


def tool_inventory_rich() -> dict:
    """Detailed inventory for dashboard."""
    _ensure_path()
    tools = {}
    by_cat: dict[str, list] = {}
    for name, meta in TOOL_CATALOG.items():
        path = _which(name)
        ok = path is not None
        entry = {
            "name": name,
            "ok": ok,
            "path": path,
            "cat": meta["cat"],
            "desc": meta["desc"],
        }
        tools[name] = entry
        by_cat.setdefault(meta["cat"], []).append(entry)
    ready = sum(1 for t in tools.values() if t["ok"])
    wl = _wordlist()
    seclists_roots = [
        Path("/usr/share/seclists"),
        Path.home() / "tools" / "SecLists",
        Path.home() / ".local" / "share" / "seclists",
        Path(__file__).resolve().parents[1] / "wordlists" / "seclists",
    ]
    seclists_ok = any(p.is_dir() for p in seclists_roots)
    return {
        "tools": tools,
        "by_category": by_cat,
        "tools_ready": ready,
        "tools_total": len(tools),
        "wordlist": wl,
        "seclists": seclists_ok,
        "paths": [str(p) for p in _EXTRA_PATHS if p.is_dir()],
    }


def _wordlist() -> Optional[str]:
    home = Path.home()
    candidates = [
        # SecLists (apt Kali, or git clone user-local)
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
        str(home / "tools/SecLists/Discovery/Web-Content/common.txt"),
        str(home / ".local/share/seclists/Discovery/Web-Content/common.txt"),
        str(Path(__file__).resolve().parents[1] / "wordlists" / "seclists" / "Discovery" / "Web-Content" / "common.txt"),
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
        str(Path(__file__).resolve().parents[1] / "wordlists" / "common-paths.txt"),
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
    return None


def ensure_local_wordlist() -> str:
    wl_dir = Path(__file__).resolve().parents[1] / "wordlists"
    wl_dir.mkdir(parents=True, exist_ok=True)
    path = wl_dir / "common-paths.txt"
    # Prefer SecLists common if available and richer
    seclists_common = Path.home() / "tools" / "SecLists" / "Discovery" / "Web-Content" / "common.txt"
    if seclists_common.is_file() and seclists_common.stat().st_size > 1000:
        if not path.exists() or path.stat().st_size < seclists_common.stat().st_size // 2:
            try:
                # Keep a working copy for offline dirbust
                text = seclists_common.read_text(encoding="utf-8", errors="replace")
                path.write_text(text[:800_000], encoding="utf-8")
            except Exception:
                pass
    if not path.exists() or path.stat().st_size < 50:
        paths = [
            "admin", "login", "wp-admin", "wp-login.php", "api", "api/v1", "graphql",
            "swagger", "swagger-ui", "docs", "openapi.json", ".git/HEAD", ".env",
            "backup", "phpinfo.php", "server-status", "actuator", "actuator/health",
            "console", "manager/html", "robots.txt", "sitemap.xml", "config",
            "debug", "test", "staging", "upload", "uploads", "files", "static",
            "assets", "images", "js", "css", "vendor", "node_modules",
            "phpmyadmin", "adminer", "dashboard", "panel", "user", "users",
            "auth", "oauth", "token", "health", "status", "metrics", "version",
            "v1", "v2", "internal", "private", "secret", "secrets", "key",
            "backup.zip", "backup.sql", "dump.sql", "db.sql", "web.config",
            "crossdomain.xml", "security.txt", ".well-known/security.txt",
        ]
        path.write_text("\n".join(paths) + "\n", encoding="utf-8")
    # Ensure companion lists exist
    for name, lines in (
        ("users-common.txt", ["admin", "administrator", "root", "user", "test", "guest", "sa", "oracle"]),
        ("passwords-common.txt", ["admin", "password", "Password1", "123456", "admin123", "root", "toor"]),
        ("shares-common.txt", ["C$", "ADMIN$", "IPC$", "share", "public", "users", "data", "backup", "SYSVOL", "NETLOGON"]),
        ("snmp-communities.txt", ["public", "private", "community", "snmp", "cisco", "manager"]),
    ):
        p = wl_dir / name
        if not p.exists() or p.stat().st_size < 10:
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def dirbust(
    url: str,
    *,
    tool: str = "auto",
    progress: Optional[Callable] = None,
) -> dict:
    """Directory discovery with gobuster or ffuf (safe wordlist)."""
    started = datetime.now().isoformat(timespec="seconds")
    try:
        url = validate_url(url)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}

    wl = _wordlist() or ensure_local_wordlist()
    gob = _which("gobuster")
    ff = _which("ffuf")
    chosen = tool
    if chosen == "auto":
        chosen = "gobuster" if gob else ("ffuf" if ff else "")
    if chosen == "gobuster" and not gob:
        chosen = "ffuf" if ff else ""
    if chosen == "ffuf" and not ff:
        chosen = "gobuster" if gob else ""
    if not chosen:
        return {
            "error": "tool_missing",
            "message": "Installez gobuster ou ffuf",
            "findings": [],
            "paths": [],
        }

    if progress:
        progress(20, f"{chosen} dirbust…")

    found = []
    try:
        if chosen == "gobuster":
            cmd = [
                gob, "dir", "-u", url, "-w", wl,
                "-q", "-t", "20", "-k", "--no-error",
                "-b", "404,403,400,500,502,503",
            ]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            for line in (r.stdout or "").splitlines():
                # /admin                (Status: 200) [Size: 1234]
                m = re.search(r"(/\S+)\s+\(Status:\s*(\d+)\)", line)
                if m:
                    found.append({"path": m.group(1), "status": int(m.group(2)), "raw": line.strip()})
        else:
            cmd = [
                ff, "-u", url.rstrip("/") + "/FUZZ", "-w", wl,
                "-mc", "200,204,301,302,307,401,405",
                "-t", "20", "-s", "-json",
            ]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            # ffuf -json may output one JSON object or lines
            text = (r.stdout or "").strip()
            try:
                data = json.loads(text) if text.startswith("{") else None
                results = (data or {}).get("results") or []
                for item in results:
                    found.append({
                        "path": "/" + str(item.get("input", {}).get("FUZZ") or item.get("url", "")).lstrip("/"),
                        "status": item.get("status"),
                        "length": item.get("length"),
                    })
            except json.JSONDecodeError:
                for line in text.splitlines():
                    try:
                        item = json.loads(line)
                        found.append({
                            "path": item.get("url") or item.get("input", {}).get("FUZZ"),
                            "status": item.get("status"),
                        })
                    except Exception:
                        pass
    except subprocess.TimeoutExpired:
        return {"error": "timeout", "message": f"{chosen} timeout", "paths": found, "tool": chosen}
    except Exception as e:
        return {"error": "failed", "message": str(e), "paths": found, "tool": chosen}

    findings = []
    interesting = {200, 204, 301, 302, 401, 403, 405}
    sensitive = (".env", ".git", "backup", "phpinfo", "admin", "actuator", "swagger")
    for p in found:
        st = p.get("status") or 0
        path = str(p.get("path") or "")
        if st not in interesting and st != 403:
            continue
        sev = "info"
        title = f"Path {path} → HTTP {st}"
        if any(s in path.lower() for s in sensitive) and st in (200, 301, 302, 401):
            sev = "high"
            title = f"Chemin sensible exposé: {path}"
        elif st == 200:
            sev = "low"
        findings.append({
            "severity": sev,
            "title": title,
            "description": f"Découvert via {chosen}",
            "phase": "web",
            "target": url,
            "evidence": json.dumps(p)[:300],
            "remediation": "Restreindre l'accès, retirer fichiers sensibles, durcir 404.",
        })

    if progress:
        progress(100, f"{len(found)} paths")
    return {
        "url": url,
        "started": started,
        "tool": chosen,
        "wordlist": wl,
        "count": len(found),
        "paths": found[:200],
        "findings": findings,
    }


def nikto_scan(url: str, progress: Optional[Callable] = None) -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    try:
        url = validate_url(url)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}
    bin_ = _which("nikto")
    if not bin_:
        return {"error": "nikto_missing", "message": "nikto non installé", "findings": []}
    if progress:
        progress(20, "nikto…")
    try:
        # -Format txt for parseable output; keep timeout reasonable
        cmd = [bin_, "-h", url, "-maxtime", "120s", "-Tuning", "123bde"]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        out = (r.stdout or "") + (r.stderr or "")
        findings = []
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("+") and len(line) > 5:
                findings.append({
                    "severity": "medium" if any(x in line.lower() for x in ("osvdb", "cve-", "vulnerable", "outdated")) else "info",
                    "title": line[1:].strip()[:120],
                    "description": line,
                    "phase": "web",
                    "target": url,
                    "evidence": line[:300],
                    "remediation": "Analyser le finding nikto et patcher / configurer.",
                })
        if progress:
            progress(100, f"{len(findings)} items")
        return {
            "url": url,
            "started": started,
            "tool": "nikto",
            "count": len(findings),
            "findings": findings[:80],
            "raw_tail": "\n".join(out.splitlines()[-40:]),
        }
    except subprocess.TimeoutExpired:
        return {"error": "timeout", "message": "nikto timeout", "findings": []}
    except Exception as e:
        return {"error": "failed", "message": str(e), "findings": []}


def whatweb_scan(url: str, progress: Optional[Callable] = None) -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    try:
        url = validate_url(url)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}
    bin_ = _which("whatweb")
    if not bin_:
        return {"error": "whatweb_missing", "message": "whatweb non installé", "tech": []}
    if progress:
        progress(30, "whatweb…")
    try:
        cmd = [bin_, url, "-a", "3", "--log-json=/dev/stdout", "-q"]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        tech = []
        for line in (r.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                plugins = data.get("plugins") or {}
                for name, meta in plugins.items():
                    ver = ""
                    if isinstance(meta, dict):
                        v = meta.get("version")
                        if isinstance(v, list) and v:
                            ver = str(v[0])
                        elif v:
                            ver = str(v)
                    tech.append({"name": name, "version": ver})
            except json.JSONDecodeError:
                # plain text mode
                if line:
                    tech.append({"name": line[:80], "version": ""})
        if progress:
            progress(100, f"{len(tech)} tech")
        return {"url": url, "started": started, "tool": "whatweb", "tech": tech[:100], "count": len(tech)}
    except Exception as e:
        return {"error": "failed", "message": str(e), "tech": []}


def sslscan_target(host: str, port: int = 443, progress: Optional[Callable] = None) -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    try:
        host = validate_target(host.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0])
    except ValidationError as e:
        return {"error": e.code, "message": e.message}
    bin_ = _which("sslscan")
    if not bin_:
        return {"error": "sslscan_missing", "message": "sslscan non installé", "findings": []}
    if progress:
        progress(25, f"sslscan {host}:{port}")
    try:
        cmd = [bin_, "--no-colour", f"{host}:{port}"]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        out = r.stdout or ""
        findings = []
        low = out.lower()
        if "sslv2" in low or "sslv3" in low:
            findings.append({
                "severity": "high",
                "title": "Protocoles SSL obsolètes supportés",
                "description": "SSLv2/SSLv3 détecté",
                "phase": "web",
                "target": f"{host}:{port}",
                "evidence": "sslscan",
                "remediation": "Désactiver SSLv2/v3, forcer TLS 1.2+",
            })
        if "tlsv1.0" in low or "tls 1.0" in low:
            findings.append({
                "severity": "medium",
                "title": "TLSv1.0 encore proposé",
                "description": "Protocole déprécié",
                "phase": "web",
                "target": f"{host}:{port}",
                "evidence": "sslscan",
                "remediation": "Désactiver TLS 1.0/1.1",
            })
        if "rc4" in low or "des-cbc" in low or "export" in low:
            findings.append({
                "severity": "high",
                "title": "Suites de chiffrement faibles",
                "description": "RC4/DES/export possible",
                "phase": "web",
                "target": f"{host}:{port}",
                "evidence": "sslscan",
                "remediation": "Restreindre aux suites modernes (AES-GCM, CHACHA20)",
            })
        if progress:
            progress(100, f"{len(findings)} findings TLS")
        return {
            "host": host,
            "port": port,
            "started": started,
            "tool": "sslscan",
            "findings": findings,
            "raw_tail": "\n".join(out.splitlines()[-50:]),
        }
    except Exception as e:
        return {"error": "failed", "message": str(e), "findings": []}


def subfinder_enum(domain: str, progress: Optional[Callable] = None) -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    try:
        domain = validate_target(domain)
    except ValidationError as e:
        return {"error": e.code, "message": e.message, "hosts": []}
    bin_ = _which("subfinder")
    if not bin_:
        return {"error": "subfinder_missing", "message": "subfinder non installé (go install)", "hosts": []}
    if progress:
        progress(20, "subfinder…")
    try:
        cmd = [bin_, "-d", domain, "-silent", "-timeout", "30"]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        hosts = sorted({ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()})
        if progress:
            progress(100, f"{len(hosts)} subs")
        return {"domain": domain, "started": started, "tool": "subfinder", "count": len(hosts), "hosts": hosts[:500]}
    except Exception as e:
        return {"error": "failed", "message": str(e), "hosts": []}


def smb_enum(host: str, progress: Optional[Callable] = None) -> dict:
    """Light SMB enum via smbclient -L (null session attempt)."""
    started = datetime.now().isoformat(timespec="seconds")
    try:
        host = validate_target(host)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}
    bin_ = _which("smbclient")
    if not bin_:
        return {"error": "smbclient_missing", "message": "smbclient non installé", "shares": []}
    if progress:
        progress(30, "smbclient -L…")
    try:
        cmd = [bin_, "-L", f"//{host}", "-N", "-g"]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        out = (r.stdout or "") + (r.stderr or "")
        shares = []
        for line in out.splitlines():
            # Disk|share|comment
            if "|" in line:
                parts = line.split("|")
                if len(parts) >= 2 and parts[0].lower() in ("disk", "ipc", "printer"):
                    shares.append({"type": parts[0], "name": parts[1], "comment": parts[2] if len(parts) > 2 else ""})
        findings = []
        for s in shares:
            name = (s.get("name") or "").lower()
            if name in ("c$", "admin$", "ipc$"):
                continue
            if name in ("public", "share", "users", "data", "backup"):
                findings.append({
                    "severity": "medium",
                    "title": f"Partage SMB potentiellement accessible: {s.get('name')}",
                    "description": s.get("comment") or "",
                    "phase": "enum",
                    "target": host,
                    "evidence": str(s),
                    "remediation": "Restreindre les partages, désactiver null session, audit ACL.",
                })
        if progress:
            progress(100, f"{len(shares)} shares")
        return {
            "host": host,
            "started": started,
            "tool": "smbclient",
            "shares": shares,
            "findings": findings,
            "raw_tail": "\n".join(out.splitlines()[-30:]),
        }
    except Exception as e:
        return {"error": "failed", "message": str(e), "shares": []}


def _parse_enum4linux_findings(host: str, text: str) -> list[dict]:
    """Extract high-signal findings from enum4linux / enum4linux-ng text."""
    findings = []
    low = text.lower()
    lines = text.splitlines()

    if "null session" in low and ("success" in low or "allowed" in low or "mapping:" in low):
        findings.append({
            "severity": "high",
            "title": "SMB null session possible",
            "description": "Session anonyme SMB/IPC autorisée ou mappage réussi",
            "phase": "enum",
            "target": host,
            "evidence": "enum4linux",
            "remediation": "Désactiver les null sessions, restreindre IPC$, restrict anonymous.",
        })

    users = []
    for line in lines:
        # classic: user:[Administrator] rid:[0x1f4]
        m = re.search(r"user:\[([^\]]+)\]", line, re.I)
        if m:
            users.append(m.group(1))
        # ng yaml-ish: username: Administrator
        m2 = re.search(r"^\s*username:\s*['\"]?([A-Za-z0-9._$-]+)", line, re.I)
        if m2:
            users.append(m2.group(1))
    users = sorted(set(users))[:50]
    if users:
        findings.append({
            "severity": "medium" if len(users) >= 3 else "low",
            "title": f"{len(users)} compte(s) Windows énuméré(s)",
            "description": ", ".join(users[:15]) + ("…" if len(users) > 15 else ""),
            "phase": "enum",
            "target": host,
            "evidence": "enum4linux users",
            "remediation": "Limiter l'énumération SAM/RID, activer LSA protection, monitoring.",
        })

    shares = []
    for line in lines:
        m = re.search(r"//[^\s]+/([^\s]+)\s+Mapping:\s*OK", line, re.I)
        if m:
            shares.append(m.group(1))
        m2 = re.search(r"Sharename\s*:\s*(\S+)", line, re.I)
        if m2:
            shares.append(m2.group(1))
        if re.search(r"\|\s*Disk\s*\|", line) or line.strip().startswith("Disk|"):
            parts = [p for p in re.split(r"[|\s]+", line) if p]
            for p in parts:
                if p.lower() not in ("disk", "ipc", "printer", "type", "comment"):
                    shares.append(p)
    shares = sorted({s for s in shares if s and s not in ("Mapping:", "OK", "Listing")})[:40]
    interesting = [s for s in shares if s.rstrip("$").lower() in (
        "public", "share", "users", "data", "backup", "homes", "transfer", "ipc$", "c$", "admin$"
    ) or not s.endswith("$")]
    if interesting:
        findings.append({
            "severity": "medium",
            "title": f"Partages SMB visibles ({len(interesting)})",
            "description": ", ".join(interesting[:20]),
            "phase": "enum",
            "target": host,
            "evidence": "enum4linux shares",
            "remediation": "ACL strictes, retirer partages inutiles, audit d'accès.",
        })

    if "password policy" in low or "min password length" in low or "passwordhistorylength" in low:
        findings.append({
            "severity": "info",
            "title": "Politique de mots de passe lue",
            "description": "Password policy exposée via RPC/SAMR",
            "phase": "enum",
            "target": host,
            "evidence": "enum4linux policy",
            "remediation": "Vérifier longueur min, lockout, complexité (benchmark CIS).",
        })

    if re.search(r"domain\s*(name|sid)|workgroup", low):
        findings.append({
            "severity": "info",
            "title": "Domaine / workgroup identifié",
            "description": "Métadonnées NetBIOS/SMB récupérées",
            "phase": "enum",
            "target": host,
            "evidence": "enum4linux domain",
            "remediation": "Réduire les infos NetBIOS exposées si non nécessaires.",
        })

    return findings


def enum4linux_scan(
    host: str,
    *,
    mode: str = "auto",
    progress: Optional[Callable] = None,
) -> dict:
    """
    SMB/Windows enumeration via enum4linux-ng (preferred) or classic enum4linux.
    mode: auto | ng | classic
    Safe default: full-ish enum without password spray.
    """
    started = datetime.now().isoformat(timespec="seconds")
    try:
        host = validate_target(host.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0])
    except ValidationError as e:
        return {"error": e.code, "message": e.message, "findings": []}

    ng = _which("enum4linux-ng")
    classic = _which("enum4linux")
    chosen = mode
    if chosen == "auto":
        chosen = "ng" if ng else ("classic" if classic else "")
    if chosen == "ng" and not ng:
        chosen = "classic" if classic else ""
    if chosen == "classic" and not classic:
        chosen = "ng" if ng else ""
    if not chosen:
        return {
            "error": "enum4linux_missing",
            "message": "Installez enum4linux-ng (pip/git) ou enum4linux — voir scripts/install-pt-tools.sh",
            "findings": [],
        }

    if progress:
        progress(15, f"enum4linux ({chosen}) → {host}")

    try:
        if chosen == "ng":
            # -A all simple enumerations; -oJ - for JSON to stdout not always supported → text
            cmd = [ng, "-A", "-d", host]
            timeout = 240
        else:
            # -a all simple enumeration
            cmd = [classic, "-a", host]
            timeout = 240
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (r.stdout or "") + ("\n" + r.stderr if r.stderr else "")
        findings = _parse_enum4linux_findings(host, out)
        if progress:
            progress(100, f"{len(findings)} findings enum4linux")
        return {
            "host": host,
            "started": started,
            "tool": "enum4linux-ng" if chosen == "ng" else "enum4linux",
            "mode": chosen,
            "returncode": r.returncode,
            "findings": findings,
            "raw_tail": "\n".join(out.splitlines()[-80:]),
            "raw_len": len(out),
        }
    except subprocess.TimeoutExpired:
        return {"error": "timeout", "message": "enum4linux timeout", "host": host, "findings": []}
    except Exception as e:
        log.exception("enum4linux failed")
        return {"error": "failed", "message": str(e), "host": host, "findings": []}


def smbmap_scan(host: str, progress: Optional[Callable] = None) -> dict:
    """List share permissions with smbmap (null session attempt)."""
    started = datetime.now().isoformat(timespec="seconds")
    try:
        host = validate_target(host.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0])
    except ValidationError as e:
        return {"error": e.code, "message": e.message, "findings": []}
    bin_ = _which("smbmap")
    if not bin_:
        return {"error": "smbmap_missing", "message": "smbmap non installé", "findings": []}
    if progress:
        progress(25, f"smbmap → {host}")
    try:
        cmd = [bin_, "-H", host]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        out = (r.stdout or "") + (r.stderr or "")
        findings = []
        for line in out.splitlines():
            low = line.lower()
            if "read only" in low or "read/write" in low or "\trw" in low or "\tr" in low:
                sev = "high" if "write" in low or "\trw" in low else "medium"
                findings.append({
                    "severity": sev,
                    "title": f"SMB share access: {line.strip()[:100]}",
                    "description": line.strip(),
                    "phase": "enum",
                    "target": host,
                    "evidence": line.strip()[:300],
                    "remediation": "Réduire les droits de partage, auth obligatoire, audit.",
                })
        if progress:
            progress(100, f"{len(findings)} share lines")
        return {
            "host": host,
            "started": started,
            "tool": "smbmap",
            "findings": findings[:50],
            "raw_tail": "\n".join(out.splitlines()[-40:]),
        }
    except subprocess.TimeoutExpired:
        return {"error": "timeout", "message": "smbmap timeout", "findings": []}
    except Exception as e:
        return {"error": "failed", "message": str(e), "findings": []}


def nbtscan_host(host: str, progress: Optional[Callable] = None) -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    try:
        host = validate_target(host)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}
    bin_ = _which("nbtscan")
    if not bin_:
        return {"error": "nbtscan_missing", "message": "nbtscan non installé (apt install nbtscan)", "raw": ""}
    if progress:
        progress(40, "nbtscan…")
    try:
        r = subprocess.run([bin_, "-v", host], capture_output=True, text=True, timeout=30)
        out = (r.stdout or "") + (r.stderr or "")
        if progress:
            progress(100, "nbtscan done")
        return {"host": host, "started": started, "tool": "nbtscan", "raw_tail": out[:4000]}
    except Exception as e:
        return {"error": "failed", "message": str(e)}


def snmp_check(host: str, community: str = "public", progress: Optional[Callable] = None) -> dict:
    """Light SNMP probe (public community) — authorized testing only."""
    started = datetime.now().isoformat(timespec="seconds")
    try:
        host = validate_target(host)
    except ValidationError as e:
        return {"error": e.code, "message": e.message, "findings": []}
    findings = []
    raw_parts = []
    onesixty = _which("onesixtyone")
    snmpwalk = _which("snmpwalk")
    if progress:
        progress(20, "SNMP probe…")
    try:
        if onesixty:
            r = subprocess.run(
                [onesixty, "-c", community, host],
                capture_output=True, text=True, timeout=20,
            )
            out = (r.stdout or "") + (r.stderr or "")
            raw_parts.append(out)
            if host in out or "public" in out.lower() or len(out.strip()) > 5:
                if "timeout" not in out.lower() and out.strip():
                    findings.append({
                        "severity": "high",
                        "title": f"SNMP community '{community}' répond",
                        "description": out.strip()[:300],
                        "phase": "enum",
                        "target": host,
                        "evidence": "onesixtyone",
                        "remediation": "Désactiver SNMPv1/v2c public, migrer v3, filtrer UDP/161.",
                    })
        if snmpwalk and not findings:
            r = subprocess.run(
                [snmpwalk, "-v2c", "-c", community, "-t", "2", "-r", "1", host, "system"],
                capture_output=True, text=True, timeout=20,
            )
            out = (r.stdout or "")
            raw_parts.append(out)
            if "SNMPv2-MIB" in out or "iso." in out or "sysDescr" in out:
                findings.append({
                    "severity": "high",
                    "title": f"SNMP walk OK (community {community})",
                    "description": out.splitlines()[0][:200] if out else "",
                    "phase": "enum",
                    "target": host,
                    "evidence": "snmpwalk",
                    "remediation": "SNMPv3 + ACL + communautés non triviales.",
                })
        if not onesixty and not snmpwalk:
            return {
                "error": "snmp_tools_missing",
                "message": "apt install snmp onesixtyone",
                "findings": [],
            }
        if progress:
            progress(100, f"SNMP {len(findings)} findings")
        return {
            "host": host,
            "started": started,
            "community": community,
            "findings": findings,
            "raw_tail": "\n".join("\n".join(raw_parts).splitlines()[-30:]),
        }
    except Exception as e:
        return {"error": "failed", "message": str(e), "findings": []}


def windows_enum_bundle(host: str, progress: Optional[Callable] = None) -> dict:
    """Combined Windows/SMB enum: enum4linux + smbclient + smbmap (+ nbtscan)."""
    started = datetime.now().isoformat(timespec="seconds")
    try:
        host = validate_target(host.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0])
    except ValidationError as e:
        return {"error": e.code, "message": e.message}

    out: dict = {"host": host, "started": started, "steps": {}, "findings": []}

    if progress:
        progress(10, "enum4linux…")
    e4 = enum4linux_scan(host, progress=progress)
    out["steps"]["enum4linux"] = {k: e4.get(k) for k in ("tool", "mode", "error", "message", "raw_len") if k in e4 or True}
    out["steps"]["enum4linux"]["findings_count"] = len(e4.get("findings") or [])
    out["findings"].extend(e4.get("findings") or [])
    if e4.get("raw_tail"):
        out["steps"]["enum4linux"]["raw_tail"] = e4["raw_tail"]

    if progress:
        progress(45, "smbclient…")
    smb = smb_enum(host, progress=progress)
    out["steps"]["smbclient"] = smb
    out["findings"].extend(smb.get("findings") or [])

    if progress:
        progress(70, "smbmap…")
    sm = smbmap_scan(host, progress=progress)
    out["steps"]["smbmap"] = sm
    out["findings"].extend(sm.get("findings") or [])

    if _which("nbtscan"):
        if progress:
            progress(90, "nbtscan…")
        out["steps"]["nbtscan"] = nbtscan_host(host, progress=progress)

    if progress:
        progress(100, f"Windows enum {len(out['findings'])} findings")
    out["count"] = len(out["findings"])
    return out
