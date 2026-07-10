"""Mission profiles, scope wizard, pipeline profiles."""
from __future__ import annotations

from typing import Any

# Scan depth profiles for full pipeline
SCAN_PROFILES: dict[str, dict[str, Any]] = {
    "quick": {
        "label": "Quick (≈5–15 min)",
        "nmap_profile": "quick",
        "do_web_deep": False,
        "do_nuclei": False,
        "do_nikto": False,
        "do_dirbust": False,
        "do_cloud": False,
        "do_windows_enum": True,
        "do_snmp": False,
        "do_nfs": False,
        "do_db": False,
        "light_ram": True,
        "desc": "Recon + nmap rapide + enum basique + SMB light",
    },
    "standard": {
        "label": "Standard (≈20–45 min)",
        "nmap_profile": "service",
        "do_web_deep": True,
        "do_nuclei": True,
        "do_nikto": True,
        "do_dirbust": True,
        "do_cloud": True,
        "do_windows_enum": True,
        "do_snmp": True,
        "do_nfs": True,
        "do_db": True,
        "light_ram": False,
        "desc": "Pipeline complet équilibré",
    },
    "deep": {
        "label": "Deep (≈1–3 h)",
        "nmap_profile": "full",
        "do_web_deep": True,
        "do_nuclei": True,
        "do_nikto": True,
        "do_dirbust": True,
        "do_cloud": True,
        "do_windows_enum": True,
        "do_snmp": True,
        "do_nfs": True,
        "do_db": True,
        "light_ram": False,
        "desc": "Nmap full + web stack + Windows enum + cloud",
    },
    "stealth": {
        "label": "Stealth",
        "nmap_profile": "stealth",
        "do_web_deep": True,
        "do_nuclei": False,
        "do_nikto": False,
        "do_dirbust": False,
        "do_cloud": True,
        "do_windows_enum": True,
        "do_snmp": False,
        "do_nfs": False,
        "do_db": False,
        "light_ram": True,
        "desc": "Moins bruyant — pas de nuclei/nikto/dirbust massif",
    },
    "light": {
        "label": "Light RAM (machine 4 Go)",
        "nmap_profile": "quick",
        "do_web_deep": True,
        "do_nuclei": False,
        "do_nikto": False,
        "do_dirbust": True,
        "do_cloud": False,
        "do_windows_enum": True,
        "do_snmp": False,
        "do_nfs": False,
        "do_db": True,
        "light_ram": True,
        "desc": "Économise CPU/RAM — idéal lab ASUS 4 Go",
    },
}

# Mission types for scope wizard
MISSION_TYPES: dict[str, dict[str, Any]] = {
    "web": {
        "label": "Application web / API",
        "description": "OWASP WSTG focus — headers, TLS, dirbust, nuclei",
        "scan_profile": "standard",
        "suggested_targets": ["url", "domain"],
        "checklist_keys": [
            "pre_scope", "pre_roe", "pre_auth",
            "recon_osint", "recon_dns",
            "web_tech", "web_dirs", "web_headers", "web_ssl", "web_auth",
            "web_access", "web_inject", "web_api",
            "vuln_nuclei", "rep_exec", "rep_tech", "rep_retest",
        ],
        "modules": ["recon", "nmap", "web", "whatweb", "dirbust", "nikto", "sslscan", "nuclei", "vuln"],
    },
    "interne": {
        "label": "Réseau interne / LAN",
        "description": "Découverte hosts, nmap, SMB, SNMP, DB ports",
        "scan_profile": "standard",
        "suggested_targets": ["host", "cidr"],
        "checklist_keys": [
            "pre_scope", "pre_roe", "pre_auth",
            "scan_hosts", "scan_ports", "scan_services",
            "enum_smb", "enum_snmp", "enum_db", "enum_banners",
            "vuln_cve", "vuln_misconfig",
            "rep_exec", "rep_remed", "rep_retest",
        ],
        "modules": ["discover", "nmap", "enum", "windows-enum", "snmp", "db-ports", "nfs", "vuln", "creds"],
    },
    "ad": {
        "label": "Active Directory",
        "description": "DC ports, LDAP, enum4linux, BloodHound import",
        "scan_profile": "deep",
        "suggested_targets": ["host", "domain"],
        "checklist_keys": [
            "pre_scope", "pre_roe", "pre_auth",
            "ad_dc", "ad_ldap", "ad_users", "ad_kerb", "ad_blood", "ad_adcs",
            "enum_smb", "creds_default", "creds_policy",
            "post_privesc", "post_lateral",
            "rep_exec", "rep_tech", "rep_retest",
        ],
        "modules": ["nmap", "ad", "enum4linux", "windows-enum", "smb", "smbmap", "creds"],
    },
    "mixte": {
        "label": "Mixte (web + interne + AD)",
        "description": "Couverture large — pipeline standard complet",
        "scan_profile": "standard",
        "suggested_targets": ["url", "host", "domain", "cidr"],
        "checklist_keys": [
            "pre_scope", "pre_roe", "pre_auth", "pre_contacts",
            "recon_osint", "scan_ports", "enum_smb",
            "web_headers", "web_ssl", "ad_dc", "ad_ldap",
            "vuln_cve", "vuln_nuclei",
            "rep_exec", "rep_tech", "rep_remed", "rep_retest", "rep_deliver",
        ],
        "modules": ["full"],
    },
}


def list_scan_profiles() -> list[dict]:
    return [{"id": k, **v} for k, v in SCAN_PROFILES.items()]


def list_mission_types() -> list[dict]:
    return [{"id": k, **{kk: vv for kk, vv in v.items() if kk != "checklist_keys"}} | {"checklist_count": len(v.get("checklist_keys") or [])} for k, v in MISSION_TYPES.items()]


def get_scan_profile(pid: str) -> dict:
    return dict(SCAN_PROFILES.get(pid) or SCAN_PROFILES["standard"])


def get_mission_type(mid: str) -> dict:
    return dict(MISSION_TYPES.get(mid) or MISSION_TYPES["mixte"])
