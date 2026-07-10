"""Cloud footprinting passif / semi-passif (autorisé). Pas de brute force buckets massif."""
from __future__ import annotations

import socket
import urllib.error
import urllib.request
from datetime import datetime
from typing import Callable, Optional

from core.validation import ValidationError, validate_target


def cloud_recon(domain: str, progress: Optional[Callable] = None) -> dict:
    try:
        domain = validate_target(domain.replace("https://", "").replace("http://", "").split("/")[0])
    except ValidationError as e:
        return {"error": e.code, "message": e.message}

    base = domain.lower().strip(".")
    org = base.split(".")[0]
    started = datetime.now().isoformat(timespec="seconds")
    findings = []
    hits = []

    # DNS candidates for cloud services
    candidates = [
        f"mail.{base}",
        f"autodiscover.{base}",
        f"lyncdiscover.{base}",
        f"sip.{base}",
        f"enterpriseenrollment.{base}",
        f"enterpriseregistration.{base}",
        f"login.{base}",
        f"vpn.{base}",
        f"remote.{base}",
        f"owa.{base}",
        f"outlook.{base}",
        f"sts.{base}",
        f"adfs.{base}",
        f"sso.{base}",
        f"dev.{base}",
        f"staging.{base}",
        f"api.{base}",
        f"cdn.{base}",
        f"static.{base}",
        f"assets.{base}",
    ]
    # Common bucket/host patterns (HEAD only, small list — not a wordlist attack)
    bucket_hosts = [
        f"{org}.s3.amazonaws.com",
        f"{org}-backup.s3.amazonaws.com",
        f"{org}-dev.s3.amazonaws.com",
        f"{org}.blob.core.windows.net",
        f"{org}.azurewebsites.net",
        f"{org}.cloudapp.azure.com",
        f"{org}.appspot.com",
        f"storage.googleapis.com/{org}",
    ]

    if progress:
        progress(10, "DNS cloud markers…")
    resolved = []
    for i, host in enumerate(candidates):
        if progress and i % 4 == 0:
            progress(10 + int(40 * i / len(candidates)), host)
        ip = _resolve(host)
        if ip:
            resolved.append({"host": host, "ip": ip})
            hits.append(host)

    if progress:
        progress(55, "Cloud storage probes…")
    storage = []
    for i, url_host in enumerate(bucket_hosts):
        if progress and i % 2 == 0:
            progress(55 + int(30 * i / max(1, len(bucket_hosts))), url_host)
        if url_host.startswith("storage.googleapis.com/"):
            url = "https://" + url_host
        else:
            url = "https://" + url_host
        st = _http_probe(url)
        if st.get("interesting"):
            storage.append(st)
            hits.append(url_host)

    # Findings
    m365 = [h for h in hits if any(x in h for x in ("autodiscover", "lyncdiscover", "enterpriseenrollment", "outlook", "owa"))]
    if m365:
        findings.append({
            "severity": "info",
            "title": f"Empreinte Microsoft 365 / Exchange possible ({len(m365)})",
            "description": ", ".join(m365[:10]),
            "phase": "recon",
            "target": base,
            "remediation": "Durcir federation/SSO, MFA, conditional access.",
        })
    for s in storage:
        code = s.get("status")
        sev = "high" if code in (200, 403) else "medium"
        findings.append({
            "severity": sev,
            "title": f"Stockage cloud répond: {s.get('url')}",
            "description": f"HTTP {code} — vérifier exposition publique / listing",
            "phase": "recon",
            "target": s.get("url"),
            "evidence": str(s)[:300],
            "remediation": "Buckets privés, block public access, logging, IAM least privilege.",
        })
    if resolved and not findings:
        findings.append({
            "severity": "info",
            "title": f"{len(resolved)} sous-domaines cloud-related résolus",
            "description": ", ".join(r["host"] for r in resolved[:15]),
            "phase": "recon",
            "target": base,
        })

    if progress:
        progress(100, f"{len(hits)} hits cloud")
    return {
        "domain": base,
        "started": started,
        "tool": "cloud-recon",
        "dns_hits": resolved,
        "storage": storage,
        "findings": findings,
        "count": len(hits),
        "note": "Probes limités et non destructifs — élargir manuellement si ROE.",
    }


def _resolve(host: str) -> Optional[str]:
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def _http_probe(url: str) -> dict:
    try:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "HARMATTAN-PT-cloud-recon/2.2"})
        with urllib.request.urlopen(req, timeout=6) as resp:
            code = getattr(resp, "status", 200)
            return {"url": url, "status": code, "interesting": code < 500}
    except urllib.error.HTTPError as e:
        # 403 on S3 often means bucket exists
        interesting = e.code in (200, 301, 302, 403)
        return {"url": url, "status": e.code, "interesting": interesting}
    except Exception as e:
        return {"url": url, "error": str(e)[:80], "interesting": False}
