"""Engagement coverage score — checklist + modules run."""
from __future__ import annotations

from typing import Any


# Modules that count toward technical coverage
TECH_MODULES = [
    "recon", "nmap", "enum", "vuln", "web", "whatweb", "dirbust", "nikto",
    "sslscan", "nuclei", "ad", "smb", "enum4linux", "smbmap", "windows_enum",
    "snmp", "cloud", "nfs", "db_ports", "creds", "wireless", "bloodhound",
]


def coverage_report(eng: dict, checklist: list[dict], results: list[dict], findings: list[dict]) -> dict:
    done_cl = sum(1 for c in checklist if c.get("done"))
    total_cl = len(checklist) or 1
    cl_pct = round(100 * done_cl / total_cl, 1)

    run_mods = {r.get("module") for r in results if r.get("module")}
    tech_done = [m for m in TECH_MODULES if m in run_mods]
    tech_pct = round(100 * len(tech_done) / len(TECH_MODULES), 1)

    by_sev = {}
    for f in findings:
        s = (f.get("severity") or "info").lower()
        by_sev[s] = by_sev.get(s, 0) + 1
    open_f = sum(1 for f in findings if (f.get("status") or "open") in ("open", "retest", "confirmed"))
    fixed_f = sum(1 for f in findings if (f.get("status") or "") in ("fixed", "accepted", "false_positive"))

    # Phase checklist breakdown
    by_phase: dict[str, dict[str, int]] = {}
    for c in checklist:
        ph = c.get("phase") or "?"
        by_phase.setdefault(ph, {"done": 0, "total": 0})
        by_phase[ph]["total"] += 1
        if c.get("done"):
            by_phase[ph]["done"] += 1

    missing_tech = [m for m in TECH_MODULES if m not in run_mods]
    missing_cl = [c for c in checklist if not c.get("done")][:25]

    overall = round(0.45 * cl_pct + 0.40 * tech_pct + 0.15 * min(100, len(findings) * 5), 1)

    grade = (
        "A" if overall >= 85 else
        "B" if overall >= 70 else
        "C" if overall >= 50 else
        "D" if overall >= 30 else
        "E"
    )

    return {
        "engagement": eng.get("name") if eng else None,
        "authorized": bool(eng and eng.get("authorized")),
        "overall_score": overall,
        "grade": grade,
        "checklist": {"done": done_cl, "total": total_cl, "pct": cl_pct, "by_phase": by_phase},
        "modules": {
            "run": sorted(run_mods),
            "tech_done": tech_done,
            "tech_total": len(TECH_MODULES),
            "pct": tech_pct,
            "missing": missing_tech,
        },
        "findings": {
            "total": len(findings),
            "open": open_f,
            "closed": fixed_f,
            "by_severity": by_sev,
        },
        "next_actions": _next_actions(missing_tech, missing_cl, eng, findings),
        "complete_enough_for_report": overall >= 50 and bool(eng and eng.get("authorized")),
    }


def _next_actions(missing_tech, missing_cl, eng, findings) -> list[str]:
    acts = []
    if not eng or not eng.get("authorized"):
        acts.append("Valider l'autorisation légale de l'engagement")
    priority_mods = ["nmap", "enum4linux", "web", "vuln", "recon"]
    for m in priority_mods:
        if m in missing_tech:
            acts.append(f"Lancer le module « {m} »")
    if any((f.get("status") or "open") == "open" and f.get("severity") in ("critical", "high") for f in findings):
        acts.append("Traiter / documenter findings critical/high ouverts")
    if missing_cl:
        acts.append(f"Cocher checklist: {missing_cl[0].get('label')} (+{len(missing_cl)-1})")
    if not acts:
        acts.append("Préparer le rapport et plan de retest")
    return acts[:8]
