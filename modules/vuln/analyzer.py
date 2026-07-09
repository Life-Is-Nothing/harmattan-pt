"""Vulnerability analysis: CVE correlation + misconfiguration heuristics."""
from __future__ import annotations

import time
from datetime import datetime
from typing import Callable, Optional

import requests

from core.config import NVD_API_KEY
from core.logging_setup import get_logger

log = get_logger("hpt.vuln")
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

SENSITIVE = {
    21: ("high", "FTP en clair — vol de credentials possible"),
    23: ("critical", "Telnet non chiffré — désactiver"),
    69: ("medium", "TFTP souvent sans auth"),
    111: ("medium", "RPCBind / portmapper exposé"),
    135: ("high", "MSRPC exposé"),
    139: ("high", "NetBIOS exposé"),
    161: ("high", "SNMP — community strings faibles fréquentes"),
    445: ("critical", "SMB exposé — EternalBlue/relay risks"),
    512: ("high", "rexec legacy"),
    513: ("high", "rlogin legacy"),
    514: ("high", "rsh legacy"),
    1433: ("high", "MSSQL exposé"),
    1521: ("high", "Oracle DB exposé"),
    3306: ("high", "MySQL exposé"),
    3389: ("critical", "RDP exposé Internet = risque critique"),
    5432: ("high", "PostgreSQL exposé"),
    5900: ("critical", "VNC souvent faible/sans auth"),
    6379: ("high", "Redis souvent sans auth"),
    9200: ("high", "Elasticsearch exposé"),
    27017: ("high", "MongoDB exposé"),
}


def _sev(score):
    if score is None:
        return "info"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def lookup_cves(product: str, version: str = "", max_results: int = 5) -> list[dict]:
    if not product:
        return []
    keyword = f"{product} {version}".strip()
    headers = {"User-Agent": "HARMATTAN-PT/2.0"}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
    try:
        resp = requests.get(
            NVD_API,
            params={"keywordSearch": keyword, "resultsPerPage": max_results},
            timeout=20,
            headers=headers,
        )
        if resp.status_code == 429:
            time.sleep(6)
            resp = requests.get(
                NVD_API,
                params={"keywordSearch": keyword, "resultsPerPage": max_results},
                timeout=20,
                headers=headers,
            )
        if resp.status_code != 200:
            return []
        cves = []
        for item in resp.json().get("vulnerabilities", []):
            cve = item.get("cve", {})
            score = None
            metrics = cve.get("metrics", {})
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if key in metrics and metrics[key]:
                    score = metrics[key][0]["cvssData"].get("baseScore")
                    break
            desc = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")[:350]
                    break
            cves.append({
                "id": cve.get("id"),
                "score": score,
                "severity": _sev(score),
                "description": desc,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}",
            })
        return cves
    except Exception as e:
        log.warning("NVD error: %s", e)
        return []


def misconfig_from_nmap(nmap_hosts: list) -> list[dict]:
    findings = []
    for h in nmap_hosts or []:
        ip = h.get("ip")
        for p in h.get("ports") or []:
            if p.get("state") != "open":
                continue
            port = int(p.get("port") or 0)
            if port in SENSITIVE:
                sev, desc = SENSITIVE[port]
                findings.append({
                    "severity": sev,
                    "title": f"Service sensible exposé :{port} ({p.get('service')}) sur {ip}",
                    "description": f"{desc}. Produit: {p.get('product')} {p.get('version')}",
                    "phase": "vuln",
                    "target": ip,
                    "remediation": "Restreindre l'accès réseau, patcher, authentification forte.",
                })
            for s in p.get("scripts") or []:
                out = (s.get("output") or "").lower()
                if any(x in out for x in ("vuln", "cve-", "vulnerable", "exploit")):
                    findings.append({
                        "severity": "high",
                        "title": f"NSE {s.get('id')} sur {ip}:{port}",
                        "description": (s.get("output") or "")[:400],
                        "phase": "vuln",
                        "target": ip,
                        "remediation": "Analyser la sortie NSE et patcher.",
                    })
    return findings


def correlate_vulns(
    nmap_hosts: list,
    progress: Optional[Callable] = None,
    max_per_service: int = 4,
) -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    findings = misconfig_from_nmap(nmap_hosts)
    services = []
    work = []
    for h in nmap_hosts or []:
        for p in h.get("ports") or []:
            if p.get("state") != "open":
                continue
            product = (p.get("product") or "").strip()
            if product:
                work.append((h.get("ip"), p, product, (p.get("version") or "").strip()))

    total = max(len(work), 1)
    for i, (ip, p, product, version) in enumerate(work):
        if progress:
            progress(10 + int(80 * i / total), f"CVE {product}")
        cves = lookup_cves(product, version, max_per_service)
        if cves:
            services.append({
                "ip": ip,
                "port": p.get("port"),
                "service": p.get("service"),
                "product": product,
                "version": version,
                "cves": cves,
            })
            for c in cves:
                findings.append({
                    "severity": c["severity"],
                    "title": f"{c['id']} — {product} {version} @ {ip}:{p.get('port')}",
                    "description": c.get("description", ""),
                    "phase": "vuln",
                    "target": ip,
                    "evidence": c.get("url", ""),
                    "remediation": "Mettre à jour le composant / appliquer le correctif vendor.",
                    "cvss": c.get("score"),
                })
        if not NVD_API_KEY:
            time.sleep(1.0)
        else:
            time.sleep(0.4)

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: order.get(f.get("severity", "info"), 9))
    if progress:
        progress(100, f"{len(findings)} findings")
    return {
        "started": started,
        "services": services,
        "findings": findings,
        "total_findings": len(findings),
        "by_severity": {
            s: sum(1 for f in findings if f.get("severity") == s)
            for s in ("critical", "high", "medium", "low", "info")
        },
    }
