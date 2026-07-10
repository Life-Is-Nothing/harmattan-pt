"""Templates de tests manuels OWASP WSTG — à cocher / transformer en findings."""
from __future__ import annotations

from typing import Any


def owasp_manual_pack() -> dict:
    cats = [
        {
            "id": "info",
            "name": "Information Gathering",
            "tests": [
                "WSTG-INFO-01 Search engine recon",
                "WSTG-INFO-02 Fingerprint web server",
                "WSTG-INFO-03 Review metafiles (robots, sitemap)",
                "WSTG-INFO-08 Fingerprint framework",
            ],
        },
        {
            "id": "conf",
            "name": "Configuration",
            "tests": [
                "WSTG-CONF-01 Network infrastructure config",
                "WSTG-CONF-02 App platform config",
                "WSTG-CONF-04 Backup files",
                "WSTG-CONF-05 Enumerate admin interfaces",
            ],
        },
        {
            "id": "idnt",
            "name": "Identity / Auth",
            "tests": [
                "WSTG-IDNT-01 Role definitions",
                "WSTG-ATHN-01 Credentials over encrypted channel",
                "WSTG-ATHN-02 Default credentials",
                "WSTG-ATHN-03 Weak lockout",
                "WSTG-ATHN-06 Browser cache credentials",
                "WSTG-ATHZ-01 Directory traversal",
                "WSTG-ATHZ-02 Bypass auth schema",
                "WSTG-ATHZ-03 Privilege escalation",
                "WSTG-ATHZ-04 IDOR",
            ],
        },
        {
            "id": "sess",
            "name": "Session",
            "tests": [
                "WSTG-SESS-01 Session management schema",
                "WSTG-SESS-02 Cookie attributes",
                "WSTG-SESS-03 Session fixation",
                "WSTG-SESS-05 CSRF",
            ],
        },
        {
            "id": "inpv",
            "name": "Input Validation",
            "tests": [
                "WSTG-INPV-01 Reflected XSS",
                "WSTG-INPV-02 Stored XSS",
                "WSTG-INPV-05 SQL injection",
                "WSTG-INPV-07 HTTP splitting/smuggling",
                "WSTG-INPV-12 SSI injection",
                "WSTG-INPV-19 SSTI",
            ],
        },
        {
            "id": "err",
            "name": "Error Handling",
            "tests": [
                "WSTG-ERRH-01 Improper error handling",
                "WSTG-ERRH-02 Stack traces",
            ],
        },
        {
            "id": "cryp",
            "name": "Cryptography",
            "tests": [
                "WSTG-CRYP-01 Weak TLS",
                "WSTG-CRYP-03 Sensitive data over HTTP",
                "WSTG-CRYP-04 Padding oracle",
            ],
        },
        {
            "id": "busl",
            "name": "Business Logic",
            "tests": [
                "WSTG-BUSL-01 Business logic data validation",
                "WSTG-BUSL-05 Circumvention workflows",
                "WSTG-BUSL-06 Upload of unexpected file types",
                "WSTG-BUSL-07 Integrity of transactions",
            ],
        },
        {
            "id": "apit",
            "name": "API",
            "tests": [
                "API auth (JWT, keys, OAuth)",
                "Mass assignment / BOLA",
                "Rate limiting",
                "GraphQL introspection / depth",
            ],
        },
    ]
    return {
        "standard": "OWASP WSTG",
        "warning": "Tests manuels — Burp/ZAP requis. Cocher dans checklist + créer findings.",
        "categories": cats,
        "total_tests": sum(len(c["tests"]) for c in cats),
    }


def seed_manual_findings(target: str = "", as_templates: bool = True) -> list[dict[str, Any]]:
    """Return finding *templates* (info) for top manual checks — analyst marks real ones."""
    pack = owasp_manual_pack()
    out = []
    priority = [
        ("high", "WSTG-ATHZ-04 IDOR", "Tester l'accès horizontal/vertical aux objets"),
        ("high", "WSTG-INPV-05 SQL injection", "Tester paramètres GET/POST/JSON"),
        ("high", "WSTG-INPV-01 Reflected XSS", "Reflect dans HTML/JS context"),
        ("high", "WSTG-ATHN-02 Default credentials", "Comptes constructeur / admin:admin"),
        ("medium", "WSTG-SESS-05 CSRF", "State-changing requests sans token"),
        ("medium", "WSTG-SESS-02 Cookie attributes", "Secure, HttpOnly, SameSite"),
        ("medium", "WSTG-CRYP-01 Weak TLS", "sslscan / testssl"),
        ("medium", "API BOLA / mass assignment", "IDs prédictibles, champs cachés"),
        ("low", "WSTG-INFO-03 robots.txt / sitemap", "Chemins sensibles exposés"),
        ("info", "WSTG-BUSL-06 File upload", "Type MIME, double extension, path"),
    ]
    for sev, title, desc in priority:
        out.append({
            "severity": sev if not as_templates else "info",
            "title": f"[MANUEL] {title}",
            "description": desc + (f" · cible {target}" if target else ""),
            "phase": "web",
            "target": target,
            "evidence": "template-manuel — remplacer après test Burp",
            "remediation": "Corriger selon OWASP Cheat Sheet associé.",
            "status": "open",
            "template": True,
        })
    out.append({
        "severity": "info",
        "title": f"[MANUEL] Pack OWASP: {pack['total_tests']} tests WSTG",
        "description": "Voir /api/guides/owasp — cocher checklist web_*",
        "phase": "web",
        "target": target,
        "template": True,
    })
    return out
