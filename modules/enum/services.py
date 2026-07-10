"""
Service enumeration helpers (banner grab, SMB light, SNMP light).
Safe / non-destructive checks only.
"""
from __future__ import annotations

import socket
import subprocess
from datetime import datetime
from typing import Callable, Optional

from core.validation import ValidationError, validate_port, validate_target


def enumerate_target(
    target: str,
    ports: Optional[list[int]] = None,
    progress: Optional[Callable] = None,
) -> dict:
    try:
        target = validate_target(target)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}

    ports = ports or [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 8080, 8443]
    started = datetime.now().isoformat(timespec="seconds")
    if progress:
        progress(5, f"Enum {target}")

    open_services = []
    total = len(ports)
    for i, port in enumerate(ports):
        if progress and i % 3 == 0:
            progress(5 + int(70 * i / total), f"Port {port}")
        banner = grab_banner(target, port)
        if banner.get("open"):
            open_services.append(banner)

    smb = None
    enum4 = None
    smb_open = any(s["port"] in (139, 445) for s in open_services)
    if smb_open:
        if progress:
            progress(80, "SMB info…")
        smb = smb_info(target)
        if progress:
            progress(88, "enum4linux…")
        try:
            from modules.tools_ext import enum4linux_scan

            enum4 = enum4linux_scan(target, progress=progress)
        except Exception as e:
            enum4 = {"error": str(e)}

    if progress:
        progress(100, f"{len(open_services)} services")
    return {
        "target": target,
        "started": started,
        "services": open_services,
        "smb": smb,
        "enum4linux": enum4,
        "count": len(open_services),
        "findings": (enum4 or {}).get("findings") or [],
    }


def grab_banner(ip: str, port: int, timeout: float = 2.5) -> dict:
    try:
        port = validate_port(port)
        ip = validate_target(ip)
    except ValidationError as e:
        return {"port": port, "open": False, "error": e.message}

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if sock.connect_ex((ip, port)) != 0:
            sock.close()
            return {"port": port, "open": False}
        data = b""
        if port in (80, 8080, 8000, 8888):
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
        elif port in (443, 8443):
            sock.close()
            return {"port": port, "open": True, "service": "https/tls", "banner": "(TLS — use web/TLS module)"}
        else:
            try:
                sock.sendall(b"\r\n")
            except Exception:
                pass
        try:
            data = sock.recv(1024)
        except Exception:
            pass
        sock.close()
        banner = data.decode("utf-8", errors="replace").strip()[:500]
        return {
            "port": port,
            "open": True,
            "service": _guess_service(port),
            "banner": banner,
        }
    except Exception as e:
        return {"port": port, "open": False, "error": str(e)}


def _guess_service(port: int) -> str:
    return {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
        80: "http", 110: "pop3", 139: "netbios", 143: "imap", 443: "https",
        445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql", 3306: "mysql",
        3389: "rdp", 5432: "postgres", 5900: "vnc", 8080: "http-alt", 8443: "https-alt",
    }.get(port, "unknown")


def smb_info(target: str) -> dict:
    """Best-effort smbclient -L if available."""
    try:
        r = subprocess.run(
            ["smbclient", "-L", f"//{target}", "-N", "-g"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        return {
            "available": True,
            "returncode": r.returncode,
            "output": (r.stdout or r.stderr or "")[:3000],
        }
    except FileNotFoundError:
        return {"available": False, "message": "smbclient non installé (apt install smbclient)"}
    except Exception as e:
        return {"available": False, "error": str(e)}
