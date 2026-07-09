"""Safe nmap wrapper with profile library."""
from __future__ import annotations

import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Callable, Optional

from core.config import NMAP_TIMEOUT
from core.logging_setup import get_logger
from core.validation import ValidationError, validate_target

log = get_logger("hpt.nmap")

PROFILES = {
    "ping": {
        "args": ["-sn"],
        "label": "Host discovery (ping)",
        "eta": "30s–2min",
    },
    "quick": {
        "args": ["-T4", "-F"],
        "label": "Quick ports (top 100)",
        "eta": "1–3min",
    },
    "top1000": {
        "args": ["-T4", "--top-ports", "1000"],
        "label": "Top 1000 ports",
        "eta": "3–10min",
    },
    "service": {
        "args": ["-T4", "-sV", "-sC"],
        "label": "Service + default scripts",
        "eta": "5–15min",
    },
    "full_tcp": {
        "args": ["-T4", "-p-"],
        "label": "All TCP ports",
        "eta": "10–60min",
    },
    "udp_top": {
        "args": ["-T4", "-sU", "--top-ports", "50"],
        "label": "UDP top 50",
        "eta": "10–30min",
    },
    "vuln": {
        "args": ["-T4", "-sV", "--script", "vuln"],
        "label": "NSE vuln scripts",
        "eta": "10–30min",
    },
    "safe_scripts": {
        "args": ["-T4", "-sV", "--script", "safe,default"],
        "label": "Safe NSE scripts",
        "eta": "5–15min",
    },
    "smb_enum": {
        "args": ["-T4", "-p", "139,445", "--script", "smb-enum-shares,smb-os-discovery,smb-security-mode"],
        "label": "SMB enumeration",
        "eta": "1–5min",
    },
    "ssl": {
        "args": ["-T4", "-p", "443,8443", "--script", "ssl-enum-ciphers,ssl-cert"],
        "label": "SSL/TLS ciphers",
        "eta": "1–5min",
    },
}


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def list_profiles() -> list[dict]:
    return [{"id": k, **{kk: vv for kk, vv in v.items() if kk != "args"}} for k, v in PROFILES.items()]


def run_nmap(
    target: str,
    profile: str = "quick",
    extra_ports: str = "",
    progress: Optional[Callable] = None,
) -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    t0 = time.time()
    try:
        target = validate_target(target)
    except ValidationError as e:
        return {"error": e.code, "message": e.message, "hosts": []}

    if not nmap_available():
        return {
            "error": "nmap_missing",
            "message": "nmap non installé (sudo apt install nmap)",
            "hosts": [],
        }

    if profile not in PROFILES:
        profile = "quick"
    args = list(PROFILES[profile]["args"])
    if extra_ports:
        # only digits, commas, dashes
        import re
        if not re.match(r"^[\d,\-]+$", extra_ports):
            return {"error": "invalid_ports", "message": "Ports invalides", "hosts": []}
        args += ["-p", extra_ports]

    cmd = ["nmap", "-oX", "-"] + args + [target]
    log.info("nmap %s", " ".join(cmd))
    if progress:
        progress(10, f"nmap {profile} → {target}")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=NMAP_TIMEOUT)
        if result.returncode != 0 and not result.stdout:
            return {"error": "scan_failed", "message": (result.stderr or "")[:500], "hosts": []}
        if progress:
            progress(85, "Parse XML…")
        parsed = _parse(result.stdout, started, profile, target)
        parsed["duration_s"] = round(time.time() - t0, 2)
        parsed["command"] = " ".join(cmd)
        if progress:
            progress(100, "Scan terminé")
        return parsed
    except subprocess.TimeoutExpired:
        return {"error": "timeout", "message": f"Timeout {NMAP_TIMEOUT}s", "hosts": []}
    except Exception as e:
        return {"error": "scan_failed", "message": str(e), "hosts": []}


def _parse(xml_data: str, started: str, profile: str, target: str) -> dict:
    hosts = []
    try:
        root = ET.fromstring(xml_data)
    except ET.ParseError as e:
        return {"error": "parse_failed", "message": str(e), "hosts": []}

    for host_el in root.findall("host"):
        st = host_el.find("status")
        if st is None or st.get("state") != "up":
            continue
        ip = None
        mac = None
        for a in host_el.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr")
            if a.get("addrtype") == "mac":
                mac = a.get("addr")
        hostnames = [h.get("name") for h in host_el.findall("hostnames/hostname") if h.get("name")]
        os_matches = []
        os_el = host_el.find("os")
        if os_el is not None:
            for m in os_el.findall("osmatch")[:3]:
                os_matches.append({"name": m.get("name"), "accuracy": m.get("accuracy")})
        ports = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for p in ports_el.findall("port"):
                state_el = p.find("state")
                if state_el is None:
                    continue
                svc = p.find("service")
                scripts = [
                    {"id": s.get("id"), "output": (s.get("output") or "")[:1500]}
                    for s in p.findall("script")
                ]
                ports.append({
                    "port": p.get("portid"),
                    "protocol": p.get("protocol"),
                    "state": state_el.get("state"),
                    "service": svc.get("name") if svc is not None else "",
                    "product": svc.get("product", "") if svc is not None else "",
                    "version": svc.get("version", "") if svc is not None else "",
                    "scripts": scripts,
                })
        hosts.append({
            "ip": ip or "?",
            "mac": mac,
            "hostnames": hostnames,
            "os_matches": os_matches,
            "ports": ports,
            "open_ports": [int(p["port"]) for p in ports if p["state"] == "open"],
        })

    return {
        "target": target,
        "profile": profile,
        "started": started,
        "count": len(hosts),
        "hosts": hosts,
    }
