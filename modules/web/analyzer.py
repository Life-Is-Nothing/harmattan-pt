"""
Web application security analyzer (passive + light active checks).
Headers, cookies, TLS, tech fingerprint, path discovery, forms.
NO automated exploitation.
"""
from __future__ import annotations

import concurrent.futures
import re
import socket
import ssl
from datetime import datetime
from typing import Callable, Optional
from urllib.parse import urljoin, urlparse

import requests

from core.config import HTTP_TIMEOUT
from core.logging_setup import get_logger
from core.validation import ValidationError, validate_url

log = get_logger("hpt.web")

try:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
]

COMMON_PATHS = [
    "/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/admin", "/login", "/wp-admin", "/wp-login.php", "/administrator",
    "/api", "/api/v1", "/graphql", "/swagger", "/swagger-ui", "/docs",
    "/openapi.json", "/.git/HEAD", "/.env", "/backup", "/phpinfo.php",
    "/server-status", "/actuator", "/actuator/health", "/console",
    "/manager/html", "/jmx-console", "/webmail", "/remote", "/vpn",
    "/debug", "/test", "/staging", "/config", "/package.json",
]


def analyze_web(
    url: str,
    *,
    dirbust: bool = True,
    progress: Optional[Callable] = None,
) -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    try:
        url = validate_url(url)
    except ValidationError as e:
        return {"error": e.code, "message": e.message}

    if progress:
        progress(10, f"Fetch {url}")

    session = requests.Session()
    session.headers["User-Agent"] = "HARMATTAN-PT/1.0 (authorized web pentest)"
    session.verify = False

    report = {
        "url": url,
        "started": started,
        "fetch": None,
        "headers_analysis": {},
        "cookies": [],
        "tech": [],
        "tls": None,
        "paths": [],
        "forms": [],
        "findings": [],
    }

    try:
        resp = session.get(url, timeout=HTTP_TIMEOUT, allow_redirects=True)
        report["fetch"] = {
            "status": resp.status_code,
            "final_url": str(resp.url),
            "size": len(resp.content),
            "elapsed_ms": int(resp.elapsed.total_seconds() * 1000),
        }
        report["headers_analysis"] = _analyze_headers(dict(resp.headers), url)
        report["cookies"] = _analyze_cookies(resp)
        report["tech"] = _fingerprint(resp)
        report["forms"] = _find_forms(resp.text[:100000], str(resp.url))
        report["findings"].extend(_gen_header_findings(report["headers_analysis"]))
        report["findings"].extend(_gen_cookie_findings(report["cookies"]))
    except Exception as e:
        report["fetch"] = {"error": str(e)}
        return report

    host = urlparse(url).hostname
    port = urlparse(url).port or (443 if urlparse(url).scheme == "https" else 80)
    if urlparse(url).scheme == "https" or port == 443:
        if progress:
            progress(40, "TLS inspect…")
        report["tls"] = _tls_inspect(host, port if port != 80 else 443)
        if report["tls"] and report["tls"].get("findings"):
            report["findings"].extend(report["tls"]["findings"])

    if dirbust:
        if progress:
            progress(55, "Path discovery…")
        report["paths"] = _path_discovery(session, url, progress=progress)
        for p in report["paths"]:
            if p.get("interesting"):
                report["findings"].append({
                    "severity": p.get("severity", "medium"),
                    "title": f"Path sensible exposé: {p['path']}",
                    "description": f"HTTP {p['status']} — {p.get('note', '')}",
                    "phase": "web",
                })

    # severity sort findings
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    report["findings"].sort(key=lambda f: order.get(f.get("severity", "info"), 9))
    if progress:
        progress(100, f"{len(report['findings'])} finding(s)")
    report["finished"] = datetime.now().isoformat(timespec="seconds")
    return report


def _analyze_headers(headers: dict, url: str) -> dict:
    present = {}
    missing = []
    for h in SECURITY_HEADERS:
        if h in headers:
            present[h] = headers[h]
        else:
            missing.append(h)
    return {
        "all": headers,
        "security_present": present,
        "security_missing": missing,
        "server": headers.get("Server"),
        "powered_by": headers.get("X-Powered-By"),
    }


def _analyze_cookies(resp) -> list[dict]:
    out = []
    for c in resp.cookies:
        # requests cookie jar doesn't always expose flags from Set-Cookie well
        out.append({
            "name": c.name,
            "secure": bool(c.secure),
            "domain": c.domain,
            "path": c.path,
        })
    # parse Set-Cookie flags from raw headers
    raw = resp.headers.get("Set-Cookie", "")
    flags = {
        "httponly": "httponly" in raw.lower(),
        "samesite": "samesite" in raw.lower(),
    }
    for o in out:
        o.update(flags)
    return out


def _fingerprint(resp) -> list[str]:
    tech = []
    h = resp.headers
    if h.get("Server"):
        tech.append(f"Server: {h['Server']}")
    if h.get("X-Powered-By"):
        tech.append(f"X-Powered-By: {h['X-Powered-By']}")
    body = resp.text[:50000].lower()
    signatures = {
        "WordPress": ["wp-content", "wp-includes"],
        "Drupal": ["drupal", "sites/default"],
        "Joomla": ["joomla", "/components/com_"],
        "Laravel": ["laravel_session", "XSRF-TOKEN"],
        "Django": ["csrfmiddlewaretoken", "django"],
        "React": ["react", "root\" id=\"root"],
        "Angular": ["ng-version", "angular"],
        "jQuery": ["jquery"],
        "PHP": [".php"],
        "ASP.NET": ["aspnet", "__viewstate"],
        "nginx": ["nginx"],
        "Apache": ["apache"],
    }
    for name, needles in signatures.items():
        if any(n in body or n.lower() in str(h).lower() for n in needles):
            if name not in tech:
                tech.append(name)
    return tech


def _find_forms(html: str, base: str) -> list[dict]:
    forms = []
    for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", html, re.I | re.S):
        attrs, inner = m.group(1), m.group(2)
        action = re.search(r'action=["\']([^"\']*)["\']', attrs, re.I)
        method = re.search(r'method=["\']([^"\']*)["\']', attrs, re.I)
        inputs = re.findall(r'<input\b[^>]*name=["\']([^"\']+)["\']', inner, re.I)
        forms.append({
            "action": urljoin(base, action.group(1) if action else ""),
            "method": (method.group(1) if method else "GET").upper(),
            "inputs": inputs[:30],
        })
    return forms[:20]


def _path_discovery(session, base_url: str, progress=None) -> list[dict]:
    results = []
    total = len(COMMON_PATHS)

    def check(path: str) -> Optional[dict]:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            r = session.get(url, timeout=HTTP_TIMEOUT, allow_redirects=False)
            if r.status_code in (404, 400):
                return None
            interesting = path in (
                "/.git/HEAD", "/.env", "/phpinfo.php", "/server-status",
                "/actuator", "/manager/html", "/backup",
            )
            severity = "high" if interesting and r.status_code < 400 else "info"
            if path == "/.git/HEAD" and r.status_code == 200:
                severity = "critical"
            if path == "/.env" and r.status_code == 200:
                severity = "critical"
            return {
                "path": path,
                "url": url,
                "status": r.status_code,
                "size": len(r.content),
                "interesting": interesting or r.status_code in (200, 301, 302, 401, 403),
                "severity": severity,
                "note": "Accès potentiellement sensible" if interesting else "",
            }
        except Exception:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futs = {pool.submit(check, p): p for p in COMMON_PATHS}
        done = 0
        for fut in concurrent.futures.as_completed(futs):
            done += 1
            if progress and done % 5 == 0:
                progress(55 + int(40 * done / total), f"paths {done}/{total}")
            res = fut.result()
            if res:
                results.append(res)
    results.sort(key=lambda x: (0 if x.get("interesting") else 1, x["path"]))
    return results


def _tls_inspect(host: str, port: int = 443) -> dict:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version()
                cipher = ssock.cipher()
                findings = []
                if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append({
                        "severity": "high",
                        "title": f"Protocole TLS obsolète: {version}",
                        "description": "Désactiver TLS < 1.2",
                        "phase": "web",
                    })
                subject = issuer = not_after = None
                if cert:
                    subject = dict(x[0] for x in cert.get("subject", ()))
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    not_after = cert.get("notAfter")
                return {
                    "version": version,
                    "cipher": cipher[0] if cipher else None,
                    "subject": subject,
                    "issuer": issuer,
                    "not_after": not_after,
                    "findings": findings,
                }
    except Exception as e:
        return {"error": str(e), "findings": []}


def _gen_header_findings(ha: dict) -> list[dict]:
    findings = []
    critical_missing = {
        "Strict-Transport-Security": ("medium", "HSTS absent — risque SSL stripping"),
        "Content-Security-Policy": ("medium", "CSP absente — XSS plus impactant"),
        "X-Content-Type-Options": ("low", "MIME sniffing possible"),
        "X-Frame-Options": ("low", "Clickjacking possible (ou CSP frame-ancestors)"),
    }
    for h in ha.get("security_missing", []):
        if h in critical_missing:
            sev, desc = critical_missing[h]
            findings.append({
                "severity": sev,
                "title": f"Header manquant: {h}",
                "description": desc,
                "phase": "web",
            })
    if ha.get("server"):
        findings.append({
            "severity": "info",
            "title": f"Server header exposé: {ha['server']}",
            "description": "Réduire les fuites d'information de version.",
            "phase": "web",
        })
    if ha.get("powered_by"):
        findings.append({
            "severity": "low",
            "title": f"X-Powered-By: {ha['powered_by']}",
            "description": "Masquer la stack applicative.",
            "phase": "web",
        })
    return findings


def _gen_cookie_findings(cookies: list[dict]) -> list[dict]:
    findings = []
    for c in cookies:
        if not c.get("secure"):
            findings.append({
                "severity": "medium",
                "title": f"Cookie sans flag Secure: {c['name']}",
                "description": "Le cookie peut transiter en clair sur HTTP.",
                "phase": "web",
            })
        if not c.get("httponly"):
            findings.append({
                "severity": "medium",
                "title": f"Cookie sans HttpOnly: {c['name']}",
                "description": "Accessible via JavaScript (vol XSS).",
                "phase": "web",
            })
    return findings
