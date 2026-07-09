"""Pentest methodology maps: kill chain, SE, full PTES."""
from __future__ import annotations


def kill_chain() -> dict:
    return {
        "model": "Cyber Kill Chain + PTES mapping",
        "stages": [
            {"id": "recon", "name": "Reconnaissance", "pt": "OSINT, DNS, ports", "mitre": "TA0043"},
            {"id": "weaponize", "name": "Weaponization", "pt": "Préparer PoC / payload lab", "mitre": "TA0001"},
            {"id": "delivery", "name": "Delivery", "pt": "Phishing simu, exploit service", "mitre": "TA0001"},
            {"id": "exploit", "name": "Exploitation", "pt": "RCE, auth bypass", "mitre": "TA0002"},
            {"id": "install", "name": "Installation", "pt": "Agent/session (si ROE)", "mitre": "TA0003"},
            {"id": "c2", "name": "Command & Control", "pt": "Canal C2 lab", "mitre": "TA0011"},
            {"id": "actions", "name": "Actions on Objectives", "pt": "Accès data, DA, objectifs métier", "mitre": "TA0009"},
        ],
    }


def social_engineering_guide() -> dict:
    return {
        "title": "Social Engineering (campagne autorisée)",
        "warning": "Uniquement avec ROE + liste d'employés fournie par le client. Pas de harcèlement.",
        "types": [
            {"name": "Phishing email", "detail": "Landing page + tracking opens/clicks (GoPhish, etc.)"},
            {"name": "Vishing", "detail": "Appels scénarisés — scripts validés client"},
            {"name": "USB drop", "detail": "Si ROE — payloads non destructifs / canary"},
            {"name": "Pretexting on-site", "detail": "Tailgating, badge cloning (si phys. inclus)"},
        ],
        "metrics": ["Taux ouverture", "Taux clic", "Credentials soumis", "Signalements SOC"],
        "deliverables": ["Scénarios", "Stats anonymisées", "Reco formation", "Exemples emails"],
        "checklist": [
            "Liste cibles fournie par client",
            "Domaines d'envoi autorisés / allowlist",
            "Page de landing hors production réelle",
            "Stop-list (personnes exclues)",
            "Debrief RH/sécurité prévu",
        ],
    }


def full_methodology() -> dict:
    return {
        "frameworks": ["PTES", "OWASP WSTG", "OSSTMM", "NIST SP 800-115", "MITRE ATT&CK"],
        "phases": [
            {
                "id": "pre",
                "name": "Pré-engagement",
                "tasks": ["Scope", "ROE", "NDA", "Contacts urgence", "Fenêtres horaires", "Exclusions"],
            },
            {
                "id": "intel",
                "name": "Intelligence Gathering",
                "tasks": ["OSINT", "DNS/subs", "Cloud assets", "Email formats", "Tech stack", "LinkedIn/employees"],
            },
            {
                "id": "threat",
                "name": "Threat Modeling",
                "tasks": ["Assets critiques", "Attack paths", "Hypothèses adverses", "Priorisation"],
            },
            {
                "id": "vuln",
                "name": "Vulnerability Analysis",
                "tasks": ["Scan", "Manual review", "CVE", "Misconfig", "Logic flaws"],
            },
            {
                "id": "exploit",
                "name": "Exploitation",
                "tasks": ["PoC", "Chaînage", "Preuves", "Impact métier"],
            },
            {
                "id": "post",
                "name": "Post-Exploitation",
                "tasks": ["Privesc", "Latéral", "Persistence (si ROE)", "Loot", "Cleanup"],
            },
            {
                "id": "report",
                "name": "Reporting",
                "tasks": ["Exec summary", "Tech details", "CVSS", "Remediation", "Retest plan"],
            },
        ],
        "owasp_top10": [
            "A01 Broken Access Control",
            "A02 Cryptographic Failures",
            "A03 Injection",
            "A04 Insecure Design",
            "A05 Security Misconfiguration",
            "A06 Vulnerable Components",
            "A07 Identification & Auth Failures",
            "A08 Software & Data Integrity Failures",
            "A09 Security Logging Failures",
            "A10 SSRF",
        ],
    }
