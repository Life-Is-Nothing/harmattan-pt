"""
Passive & active reconnaissance (authorized targets only).
DNS, WHOIS, HTTP headers, subdomains (bruteforce light), IP intel.
"""
from __future__ import annotations

import concurrent.futures
import socket
import subprocess
from datetime import datetime
from typing import Callable, Optional

import requests

from core.logging_setup import get_logger
from core.validation import ValidationError, validate_domain, validate_ip, validate_target

log = get_logger("hpt.recon")

COMMON_SUBS = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2",
    "vpn", "remote", "portal", "api", "dev", "staging", "test", "admin",
    "intranet", "extranet", "cdn", "static", "app", "m", "mobile",
    "git", "gitlab", "jenkins", "ci", "monitor", "grafana", "status",
    "shop", "store", "blog", "docs", "support", "help", "secure",
    "owa", "autodiscover", "lyncdiscover", "sip", "vpn2", "backup",
]


def _dns_records(host: str) -> dict:
    out = {"A": [], "AAAA": [], "PTR": None}
    try:
        for info in socket.getaddrinfo(host, None):
            addr = info[4][0]
            if ":" in addr:
                if addr not in out["AAAA"]:
                    out["AAAA"].append(addr)
            elif addr not in out["A"]:
                out["A"].append(addr)
    except Exception as e:
        out["error"] = str(e)
    try:
        validate_ip(host)
        out["PTR"] = socket.gethostbyaddr(host)[0]
    except Exception:
        pass
    return out


def _whois(domain: str) -> dict:
    try:
        r = subprocess.run(
            ["whois", domain],
            capture_output=True,
            text=True,
            timeout=15,
        )
        text = (r.stdout or r.stderr or "")[:4000]
        return {"raw": text, "available": True}
    except FileNotFoundError:
        return {"available": False, "message": "whois non installé (apt install whois)"}
    except Exception as e:
        return {"available": False, "error": str(e)}


def _http_probe(host: str) -> list[dict]:
    results = []
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            resp = requests.get(
                url,
                timeout=8,
                allow_redirects=True,
                headers={"User-Agent": "HARMATTAN-PT/1.0 (authorized pentest)"},
                verify=False,
            )
            results.append({
                "url": url,
                "final_url": str(resp.url),
                "status": resp.status_code,
                "server": resp.headers.get("Server"),
                "powered_by": resp.headers.get("X-Powered-By"),
                "title": _extract_title(resp.text[:5000]),
                "headers": {k: v for k, v in list(resp.headers.items())[:30]},
                "cookies": list(resp.cookies.keys()),
            })
        except Exception as e:
            results.append({"url": url, "error": str(e)})
    return results


def _extract_title(html: str) -> str:
    import re
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return m.group(1).strip()[:200] if m else ""


def _bruteforce_subs(domain: str, wordlist: Optional[list[str]] = None, progress=None) -> list[dict]:
    words = wordlist or COMMON_SUBS
    found = []
    total = len(words)

    def resolve(sub: str) -> Optional[dict]:
        fqdn = f"{sub}.{domain}"
        try:
            infos = socket.getaddrinfo(fqdn, None)
            ips = sorted({i[4][0] for i in infos})
            return {"host": fqdn, "ips": ips}
        except Exception:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        futs = {pool.submit(resolve, w): w for w in words}
        done = 0
        for fut in concurrent.futures.as_completed(futs):
            done += 1
            if progress and done % 5 == 0:
                progress(20 + int(50 * done / total), f"Subdomains {done}/{total}")
            res = fut.result()
            if res:
                found.append(res)
    return sorted(found, key=lambda x: x["host"])


def _crtsh_subs(domain: str) -> list[dict]:
    """Certificate Transparency subdomains via crt.sh"""
    found = {}
    try:
        resp = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            timeout=25,
            headers={"User-Agent": "HARMATTAN-PT/2.0"},
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        for row in data[:500]:
            name = (row.get("name_value") or "").strip().lower()
            for part in name.split("\n"):
                part = part.strip().lstrip("*.")
                if part.endswith(domain) and part not in found:
                    found[part] = True
    except Exception:
        return []
    results = []
    for host in sorted(found.keys())[:80]:
        try:
            infos = socket.getaddrinfo(host, None)
            ips = sorted({i[4][0] for i in infos})
            results.append({"host": host, "ips": ips, "source": "crt.sh"})
        except Exception:
            results.append({"host": host, "ips": [], "source": "crt.sh"})
    return results


def run_recon(
    target: str,
    *,
    do_whois: bool = True,
    do_http: bool = True,
    do_subs: bool = True,
    do_crtsh: bool = True,
    progress: Optional[Callable] = None,
) -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    if progress:
        progress(5, "Validation cible…")

    target = target.strip()
    kind = "host"
    domain = None
    try:
        try:
            validate_ip(target)
            kind = "ip"
        except ValidationError:
            domain = validate_domain(target) if "." in target else validate_target(target)
            target = domain
            kind = "domain"
    except ValidationError as e:
        return {"error": e.code, "message": e.message}

    report = {
        "target": target,
        "kind": kind,
        "started": started,
        "dns": {},
        "whois": None,
        "http": [],
        "subdomains": [],
        "notes": [],
    }

    if progress:
        progress(15, "DNS…")
    report["dns"] = _dns_records(target)

    if do_whois and kind == "domain":
        if progress:
            progress(30, "WHOIS…")
        report["whois"] = _whois(target)

    if do_subs and kind == "domain":
        if progress:
            progress(40, "Sous-domaines brute…")
        report["subdomains"] = _bruteforce_subs(target, progress=progress)

    if do_crtsh and kind == "domain":
        if progress:
            progress(65, "Certificate Transparency…")
        ct = _crtsh_subs(target)
        # merge unique
        seen = {s["host"] for s in report["subdomains"]}
        for s in ct:
            if s["host"] not in seen:
                report["subdomains"].append(s)
                seen.add(s["host"])
        report["crtsh_count"] = len(ct)

    # MX / NS / TXT via dig if available
    if kind == "domain":
        if progress:
            progress(75, "DNS records dig…")
        report["dns_extra"] = _dig_records(target)

    if do_http:
        if progress:
            progress(85, "HTTP probe…")
        hosts = [target] + [s["host"] for s in report["subdomains"][:15]]
        # unique
        seen = set()
        for h in hosts:
            if h in seen:
                continue
            seen.add(h)
            report["http"].extend(_http_probe(h))

    if progress:
        progress(100, "Recon terminé")
    report["finished"] = datetime.now().isoformat(timespec="seconds")
    report["summary"] = {
        "ips": report["dns"].get("A", []),
        "subdomains_found": len(report["subdomains"]),
        "http_alive": sum(1 for h in report["http"] if h.get("status")),
        "crtsh": report.get("crtsh_count", 0),
    }
    # auto findings
    report["findings"] = []
    for h in report.get("http") or []:
        if h.get("status") and "/.git" in str(h.get("url", "")):
            pass
        srv = (h.get("server") or "")
        if any(x in srv.lower() for x in ("apache/2.2", "iis/6", "openssl/0.")):
            report["findings"].append({
                "severity": "medium",
                "title": f"Serveur potentiellement obsolète: {srv}",
                "description": h.get("url", ""),
                "phase": "recon",
                "target": target,
            })
    return report


def _dig_records(domain: str) -> dict:
    out = {}
    for rtype in ("MX", "NS", "TXT", "SOA", "CAA"):
        try:
            r = subprocess.run(
                ["dig", "+short", domain, rtype],
                capture_output=True,
                text=True,
                timeout=8,
            )
            lines = [l.strip() for l in (r.stdout or "").splitlines() if l.strip()]
            out[rtype] = lines
        except Exception:
            out[rtype] = []
    return out


# silence insecure request warnings for lab scans
try:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass
