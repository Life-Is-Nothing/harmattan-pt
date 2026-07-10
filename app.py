#!/usr/bin/env python3
"""
HARMATTAN-PT — Full-Spectrum Penetration Testing Platform
==========================================================
Orchestrateur de pentest professionnel : engagements, scope, recon,
scanning, énumération, web, vulns, creds surface, post-exploit guide,
findings, checklist méthodologique, rapports.

Usage STRICTEMENT réservé aux tests autorisés.

Auteur : Mohamed Adoungouss Ibrahim / NACF
"""
from __future__ import annotations

import json
import secrets
from functools import wraps
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

from core import db
from core.config import (
    API_TOKEN,
    AUTO_TOKEN,
    EVIDENCE_DIR,
    HOST,
    LEGAL_ACK,
    PHASES,
    PORT,
    SECRET_KEY,
    VERSION,
    ensure_dirs,
)
from core.jobs import manager as jobs
from core.logging_setup import get_logger, setup_logging
from core.validation import ValidationError, validate_cidr, validate_target, validate_url
from modules.ad import ad_enum, ad_methodology, import_bloodhound
from modules.cloud import cloud_recon
from modules.coverage import coverage_report
from modules.creds import default_checks
from modules.enum import enumerate_target
from modules.enum.extra import db_ports_enum, nfs_enum
from modules.exploit import exploit_methodology, exploit_research
from modules.import_nmap import import_nmap_xml
from modules.manual import owasp_manual_pack, seed_manual_findings
from modules.methodo import full_methodology, kill_chain, social_engineering_guide
from modules.nuclei_scan import nuclei_available, run_nuclei
from modules.password import identify_hash, password_methodology
from modules.post import post_exploit_guide
from modules.privesc import lateral_guide, privesc_guide
from modules.recon import run_recon
from modules.report import (
    auto_findings_from_results,
    build_docx_report,
    build_html_report,
    build_json_report,
    build_pdf_report,
)
from modules.scan import host_discovery, list_profiles, nmap_available, run_nmap
from modules.tools_ext import (
    dirbust,
    enum4linux_scan,
    ensure_local_wordlist,
    nbtscan_host,
    nikto_scan,
    smb_enum,
    smbmap_scan,
    snmp_check,
    sslscan_target,
    subfinder_enum,
    tool_inventory,
    tool_inventory_rich,
    whatweb_scan,
    windows_enum_bundle,
)
from modules.vuln import correlate_vulns
from modules.web import analyze_web
from modules.wireless import wireless_assessment

setup_logging()
log = get_logger("hpt.app")
ensure_dirs()
ensure_local_wordlist()
db.init_db()

# PATH: nuclei/subfinder + enum4linux/smbmap/john/nbtscan in ~/.local/bin
import os as _os
from pathlib import Path as _Path
for _extra in (
    _Path.home() / "go" / "bin",
    _Path.home() / ".local" / "bin",
    _Path.home() / "tools" / "pentest",
):
    _s = str(_extra)
    if _extra.is_dir() and _s not in _os.environ.get("PATH", ""):
        _os.environ["PATH"] = _s + ":" + _os.environ.get("PATH", "")
# force tools_ext path refresh
try:
    from modules import tools_ext as _te
    _te._ensure_path()
except Exception:
    pass

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["JSON_SORT_KEYS"] = False

_RUNTIME_TOKEN = API_TOKEN
if not _RUNTIME_TOKEN and AUTO_TOKEN:
    _RUNTIME_TOKEN = secrets.token_urlsafe(24)


def ok(data=None, **extra):
    body = {"ok": True}
    if data is not None:
        body["data"] = data
    body.update(extra)
    return jsonify(body)


def err(code: str, message: str, status: int = 400):
    return jsonify({"ok": False, "error": code, "message": message}), status


@app.before_request
def _auth():
    if request.path == "/" or request.path.startswith("/static"):
        return None
    if request.path == "/api/health":
        return None
    if not request.path.startswith("/api"):
        return None
    if not _RUNTIME_TOKEN:
        return None
    token = (
        request.headers.get("X-HPT-Token")
        or request.headers.get("X-Harmattan-Token")
        or request.args.get("token")
        or request.cookies.get("hpt_token")
    )
    if token != _RUNTIME_TOKEN:
        return err("unauthorized", "Token requis.", 401)
    return None


@app.after_request
def _headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-HPT-Version"] = VERSION
    if _RUNTIME_TOKEN and request.path == "/":
        resp.set_cookie("hpt_token", _RUNTIME_TOKEN, httponly=True, samesite="Strict", max_age=86400 * 14)
    return resp


@app.errorhandler(ValidationError)
def _ve(e: ValidationError):
    return err(e.code, e.message, 400)


@app.errorhandler(PermissionError)
def _pe(e: PermissionError):
    return err("forbidden", str(e), 403)


@app.errorhandler(Exception)
def _ex(e: Exception):
    log.exception("error")
    return err("internal", str(e), 500)


# ---------------------------------------------------------------------------
# UI
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template(
        "index.html",
        version=VERSION,
        token=_RUNTIME_TOKEN or "",
        phases=PHASES,
        legal_ack=LEGAL_ACK,
    )


# ---------------------------------------------------------------------------
# System
# ---------------------------------------------------------------------------
@app.route("/api/health")
def health():
    return jsonify({"ok": True, "version": VERSION})


@app.route("/api/system")
def system():
    rich = tool_inventory_rich()
    # flat bool map for UI compat
    tools = {n: t["ok"] for n, t in rich["tools"].items()}
    tools["nmap"] = nmap_available() or tools.get("nmap", False)
    tools["nuclei"] = nuclei_available() or tools.get("nuclei", False)
    ready = sum(1 for v in tools.values() if v)
    missing = [n for n, ok in tools.items() if not ok]
    return jsonify({
        "version": VERSION,
        "tools": tools,
        "tools_detail": rich["tools"],
        "tools_by_category": rich["by_category"],
        "tools_ready": ready,
        "tools_total": len(tools),
        "tools_missing": missing,
        "wordlist": rich.get("wordlist"),
        "seclists": rich.get("seclists"),
        "tool_paths": rich.get("paths"),
        "nmap": tools.get("nmap"),  # compat UI legacy
        "phases": PHASES,
        "auth_enabled": bool(_RUNTIME_TOKEN),
        "legal_ack": LEGAL_ACK,
        "status": "ready" if ready == len(tools) else ("partial" if ready > len(tools) // 2 else "degraded"),
    })


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------
@app.route("/api/jobs")
def jobs_list():
    eid = request.args.get("engagement_id", type=int)
    return jsonify({"jobs": jobs.list_jobs(engagement_id=eid)})


@app.route("/api/jobs/<job_id>")
def job_get(job_id):
    j = jobs.get(job_id)
    if not j:
        return err("not_found", "Job introuvable", 404)
    return jsonify(j.to_dict(include_result=True))


@app.route("/api/jobs/<job_id>/cancel", methods=["POST"])
def job_cancel(job_id):
    if jobs.cancel(job_id):
        return ok(message="Annulation demandée")
    return err("not_found", "Job introuvable", 404)


# ---------------------------------------------------------------------------
# Engagements
# ---------------------------------------------------------------------------
@app.route("/api/engagements", methods=["GET"])
def eng_list():
    return jsonify({"engagements": db.list_engagements()})


@app.route("/api/engagements", methods=["POST"])
def eng_create():
    data = request.get_json(force=True, silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name:
        return err("missing_name", "Nom d'engagement requis")
    eng = db.create_engagement(name, data.get("client", ""), data.get("description", ""))
    return ok(eng)


@app.route("/api/engagements/<int:eid>")
def eng_get(eid):
    eng = db.get_engagement(eid)
    if not eng:
        return err("not_found", "Engagement introuvable", 404)
    db.ensure_checklist_complete(eid)
    return jsonify({
        "engagement": eng,
        "targets": db.list_targets(eid),
        "findings_summary": db.findings_summary(eid),
        "checklist": db.checklist_progress(eid),
        "activity": db.get_activity(eid, 30),
        "evidence": db.list_evidence(eid),
    })


@app.route("/api/engagements/<int:eid>/authorize", methods=["POST"])
def eng_auth(eid):
    data = request.get_json(force=True, silent=True) or {}
    if not data.get("ack"):
        return err("ack_required", "Vous devez accepter le cadre légal (ack=true).")
    by = (data.get("authorized_by") or "").strip() or "operator"
    eng = db.authorize_engagement(eid, by)
    if not eng:
        return err("not_found", "Engagement introuvable", 404)
    return ok(eng)


@app.route("/api/engagements/<int:eid>/status", methods=["POST"])
def eng_status(eid):
    data = request.get_json(force=True, silent=True) or {}
    status = data.get("status", "active")
    if status not in ("active", "paused", "completed", "archived"):
        return err("invalid_status", "Statut invalide")
    return ok(db.update_engagement_status(eid, status))


# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------
@app.route("/api/engagements/<int:eid>/targets", methods=["GET"])
def targets_list(eid):
    return jsonify({"targets": db.list_targets(eid)})


@app.route("/api/engagements/<int:eid>/targets", methods=["POST"])
def targets_add(eid):
    if not db.get_engagement(eid):
        return err("not_found", "Engagement introuvable", 404)
    data = request.get_json(force=True, silent=True) or {}
    value = (data.get("value") or "").strip()
    kind = (data.get("kind") or "host").strip()
    if not value:
        return err("missing_value", "Cible manquante")
    # soft validate
    if kind == "url":
        value = validate_url(value)
    elif kind == "cidr":
        value = validate_cidr(value)
    elif kind == "domain":
        value = validate_target(value)
    else:
        value = validate_target(value)
        kind = "host"
    t = db.add_target(eid, value, kind, data.get("notes", ""), bool(data.get("in_scope", True)))
    return ok(t)


@app.route("/api/targets/<int:tid>", methods=["DELETE"])
def targets_del(tid):
    db.delete_target(tid)
    return ok(message="deleted")


# ---------------------------------------------------------------------------
# Module runners (async)
# ---------------------------------------------------------------------------
def _persist(eid: int, module: str, payload: dict, target: str = ""):
    db.save_result(eid, module, payload, target=target)
    db.log_activity(eid, module, f"{module} → {target or '—'}")
    # auto-import findings
    for f in auto_findings_from_results(payload, module):
        db.add_finding(
            eid,
            title=f["title"],
            severity=f["severity"],
            phase=f.get("phase", module),
            target=f.get("target", target),
            description=f.get("description", ""),
            evidence=f.get("evidence", ""),
            remediation=f.get("remediation", ""),
            cvss=f.get("cvss"),
        )
    # also accept payload["findings"] already handled by auto_findings
    return payload


@app.route("/api/engagements/<int:eid>/run/recon", methods=["POST"])
def run_mod_recon(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Aucune cible")
    target = validate_target(target)

    def work(progress=None):
        r = run_recon(
            target,
            do_whois=bool(data.get("whois", True)),
            do_http=bool(data.get("http", True)),
            do_subs=bool(data.get("subs", True)),
            progress=progress,
        )
        return _persist(eid, "recon", r, target)

    job = jobs.submit("recon", work, engagement_id=eid, message=f"Recon {target}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/discover", methods=["POST"])
def run_mod_discover(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    cidr = data.get("cidr") or data.get("target")
    if not cidr:
        return err("no_target", "CIDR requis")
    cidr = validate_cidr(cidr)

    def work(progress=None):
        r = host_discovery(cidr, progress=progress)
        return _persist(eid, "discover", r, cidr)

    job = jobs.submit("discover", work, engagement_id=eid, message=f"Discovery {cidr}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/nmap", methods=["POST"])
def run_mod_nmap(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Aucune cible")
    target = validate_target(target)
    profile = data.get("profile", "quick")

    def work(progress=None):
        r = run_nmap(target, profile=profile, extra_ports=data.get("ports", ""), progress=progress)
        return _persist(eid, "nmap", r, target)

    job = jobs.submit("nmap", work, engagement_id=eid, message=f"nmap {profile} {target}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/enum", methods=["POST"])
def run_mod_enum(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Aucune cible")
    target = validate_target(target)
    ports = data.get("ports")

    def work(progress=None):
        r = enumerate_target(target, ports=ports, progress=progress)
        return _persist(eid, "enum", r, target)

    job = jobs.submit("enum", work, engagement_id=eid, message=f"Enum {target}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/web", methods=["POST"])
def run_mod_web(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    url = data.get("url") or data.get("target")
    if not url:
        # try first url target
        for t in db.list_targets(eid, in_scope_only=True):
            if t["kind"] == "url" or t["value"].startswith("http"):
                url = t["value"]
                break
    if not url:
        return err("no_target", "URL requise")
    url = validate_url(url)

    def work(progress=None):
        r = analyze_web(url, dirbust=bool(data.get("dirbust", True)), progress=progress)
        return _persist(eid, "web", r, url)

    job = jobs.submit("web", work, engagement_id=eid, message=f"Web {url}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/creds", methods=["POST"])
def run_mod_creds(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Aucune cible")
    target = validate_target(target)
    ports = data.get("ports") or []
    # enrich ports from last nmap if empty
    if not ports:
        last = db.get_latest_result(eid, "nmap")
        if last and isinstance(last.get("payload"), dict):
            for h in last["payload"].get("hosts") or []:
                if h.get("ip") == target or not data.get("target"):
                    ports = h.get("open_ports") or [
                        int(p["port"]) for p in h.get("ports", []) if p.get("state") == "open"
                    ]
                    break

    def work(progress=None):
        r = default_checks(target, open_ports=ports, progress=progress)
        return _persist(eid, "creds", r, target)

    job = jobs.submit("creds", work, engagement_id=eid, message=f"Auth surface {target}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/vuln", methods=["POST"])
def run_mod_vuln(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    hosts = data.get("hosts")
    if not hosts:
        last = db.get_latest_result(eid, "nmap")
        if last and isinstance(last.get("payload"), dict):
            hosts = last["payload"].get("hosts") or []
    if not hosts:
        return err("no_data", "Lance d'abord un scan nmap (service/vuln).")

    def work(progress=None):
        r = correlate_vulns(hosts, progress=progress)
        return _persist(eid, "vuln", r, "nmap-hosts")

    job = jobs.submit("vuln", work, engagement_id=eid, message="Corrélation CVE…")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/ad", methods=["POST"])
def run_mod_ad(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Aucune cible")
    target = validate_target(target)

    def work(progress=None):
        r = ad_enum(target, progress=progress)
        return _persist(eid, "ad", r, target)

    job = jobs.submit("ad", work, engagement_id=eid, message=f"AD enum {target}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/wireless", methods=["POST"])
def run_mod_wireless(eid):
    db.require_authorized(eid)

    def work(progress=None):
        if progress:
            progress(50, "Survey tools…")
        r = wireless_assessment()
        if progress:
            progress(100, "OK")
        return _persist(eid, "wireless", r, "local")

    job = jobs.submit("wireless", work, engagement_id=eid, message="Wireless assessment")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/exploit-search", methods=["POST"])
def run_mod_exploit(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    query = (data.get("query") or data.get("target") or "").strip()
    if not query:
        return err("missing_query", "Requête searchsploit requise")

    def work(progress=None):
        r = exploit_research(query, progress=progress)
        return _persist(eid, "exploit", r, query)

    job = jobs.submit("exploit", work, engagement_id=eid, message=f"searchsploit {query}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/full", methods=["POST"])
def run_full_pipeline(eid):
    """Full automated pipeline — profile: quick|standard|deep|stealth|light."""
    from modules.mission import get_scan_profile

    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Ajoutez au moins une cible au scope")
    target = validate_target(target)
    url = data.get("url")
    if not url and (target.startswith("http") or "." in target):
        try:
            url = validate_url(target if target.startswith("http") else f"https://{target}")
        except ValidationError:
            url = None
    prof = get_scan_profile(data.get("profile") or data.get("scan_profile") or "standard")
    nmap_profile = data.get("nmap_profile") or prof.get("nmap_profile") or "service"

    def work(progress=None):
        out = {"target": target, "profile": prof.get("label"), "profile_id": data.get("profile") or "standard", "steps": {}}
        if progress:
            progress(3, f"Recon ({prof.get('label')})…")
        out["steps"]["recon"] = _persist(eid, "recon", run_recon(target, progress=progress), target)

        if progress:
            progress(15, f"Nmap {nmap_profile}…")
        nmap_r = run_nmap(target, profile=nmap_profile, progress=progress)
        out["steps"]["nmap"] = _persist(eid, "nmap", nmap_r, target)
        ports = []
        hosts = nmap_r.get("hosts") or []
        for h in hosts:
            ports.extend(h.get("open_ports") or [])

        if progress:
            progress(30, "Enum…")
        out["steps"]["enum"] = _persist(
            eid, "enum", enumerate_target(target, ports=ports or None, progress=progress), target
        )

        if progress:
            progress(42, "Vuln/CVE…")
        out["steps"]["vuln"] = _persist(
            eid, "vuln", correlate_vulns(hosts, progress=progress), target
        )

        host_only = str(target).replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

        if url and prof.get("do_web_deep", True):
            if progress:
                progress(50, "Web OWASP…")
            out["steps"]["web"] = _persist(eid, "web", analyze_web(url, progress=progress), url)
            if progress:
                progress(55, "WhatWeb…")
            out["steps"]["whatweb"] = _persist(eid, "whatweb", whatweb_scan(url, progress=progress), url)
            if prof.get("do_dirbust", True):
                if progress:
                    progress(60, "Dirbust…")
                out["steps"]["dirbust"] = _persist(eid, "dirbust", dirbust(url, progress=progress), url)
            if prof.get("do_nikto", True):
                if progress:
                    progress(66, "Nikto…")
                out["steps"]["nikto"] = _persist(eid, "nikto", nikto_scan(url, progress=progress), url)
            if progress:
                progress(72, "SSLScan…")
            out["steps"]["sslscan"] = _persist(
                eid, "sslscan", sslscan_target(host_only, 443, progress=progress), host_only
            )
            if prof.get("do_nuclei", True) and nuclei_available():
                if progress:
                    progress(78, "Nuclei…")
                out["steps"]["nuclei"] = _persist(
                    eid, "nuclei", run_nuclei(url, progress=progress), url
                )

        if prof.get("do_cloud", True):
            if progress:
                progress(82, "Cloud recon…")
            try:
                out["steps"]["cloud"] = _persist(
                    eid, "cloud", cloud_recon(host_only, progress=progress), host_only
                )
            except Exception as e:
                out["steps"]["cloud"] = {"error": str(e)}

        if prof.get("do_windows_enum", True):
            if progress:
                progress(86, "Windows enum…")
            out["steps"]["windows_enum"] = _persist(
                eid, "windows_enum", windows_enum_bundle(host_only, progress=progress), host_only
            )
            out["steps"]["ad"] = _persist(eid, "ad", ad_enum(target, progress=progress), target)
            out["steps"]["smb"] = _persist(eid, "smb", smb_enum(target, progress=progress), target)

        if progress:
            progress(90, "Services…")
        if prof.get("do_snmp", True):
            out["steps"]["snmp"] = _persist(eid, "snmp", snmp_check(host_only, progress=progress), host_only)
        if prof.get("do_nfs", True):
            out["steps"]["nfs"] = _persist(eid, "nfs", nfs_enum(host_only, progress=progress), host_only)
        if prof.get("do_db", True):
            out["steps"]["db_ports"] = _persist(
                eid, "db_ports", db_ports_enum(host_only, progress=progress), host_only
            )

        if progress:
            progress(95, "Auth surface…")
        out["steps"]["creds"] = _persist(
            eid, "creds", default_checks(target, open_ports=ports, progress=progress), target
        )

        if not prof.get("light_ram"):
            if progress:
                progress(97, "Wireless…")
            out["steps"]["wireless"] = _persist(eid, "wireless", wireless_assessment(), "local")

        try:
            eng = db.get_engagement(eid)
            out["coverage"] = coverage_report(
                eng or {}, db.list_checklist(eid), db.list_results(eid, limit=200), db.list_findings(eid)
            )
        except Exception:
            pass

        # Notify Hub on critical findings
        try:
            _notify_hub_critical(eid)
        except Exception:
            pass

        if progress:
            progress(100, f"Pipeline {prof.get('label')} terminé")
        db.log_activity(eid, "full", f"Pipeline {prof.get('label')} → {target}")
        return out

    job = jobs.submit(
        "full",
        work,
        engagement_id=eid,
        message=f"Pipeline {prof.get('label')} {target}",
    )
    return jsonify({"ok": True, "job_id": job.id, "profile": data.get("profile") or "standard"})


@app.route("/api/nmap-profiles")
def nmap_profiles():
    return jsonify({"profiles": list_profiles()})


@app.route("/api/guides/post")
def post_guide():
    return jsonify(post_exploit_guide(request.args.get("os", "unknown")))


@app.route("/api/guides/privesc")
def guide_privesc():
    return jsonify(privesc_guide(request.args.get("os", "all")))


@app.route("/api/guides/lateral")
def guide_lateral():
    return jsonify(lateral_guide())


@app.route("/api/guides/ad")
def guide_ad():
    return jsonify(ad_methodology())


@app.route("/api/guides/password")
def guide_password():
    return jsonify(password_methodology())


@app.route("/api/guides/exploit")
def guide_exploit():
    return jsonify(exploit_methodology())


@app.route("/api/guides/social")
def guide_social():
    return jsonify(social_engineering_guide())


@app.route("/api/guides/killchain")
def guide_killchain():
    return jsonify(kill_chain())


@app.route("/api/guides/methodology")
def guide_methodology():
    return jsonify(full_methodology())


@app.route("/api/guides/owasp")
def guide_owasp():
    return jsonify(owasp_manual_pack())


@app.route("/api/engagements/<int:eid>/coverage")
def eng_coverage(eid):
    eng = db.get_engagement(eid)
    if not eng:
        return err("not_found", "Engagement introuvable", 404)
    db.ensure_checklist_complete(eid)
    return jsonify(
        coverage_report(
            eng,
            db.list_checklist(eid),
            db.list_results(eid, limit=300),
            db.list_findings(eid),
        )
    )


@app.route("/api/engagements/<int:eid>/run/cloud", methods=["POST"])
def run_mod_cloud(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or data.get("domain") or _first_target(eid)
    if not target:
        return err("no_target", "Domaine/cible requis")
    host = str(target).replace("https://", "").replace("http://", "").split("/")[0]

    def work(progress=None):
        return _persist(eid, "cloud", cloud_recon(host, progress=progress), host)

    job = jobs.submit("cloud", work, engagement_id=eid, message=f"cloud {host}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/nfs", methods=["POST"])
def run_mod_nfs(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Cible requise")
    host = str(target).replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    def work(progress=None):
        return _persist(eid, "nfs", nfs_enum(host, progress=progress), host)

    job = jobs.submit("nfs", work, engagement_id=eid, message=f"nfs {host}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/db-ports", methods=["POST"])
def run_mod_db_ports(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Cible requise")
    host = str(target).replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    def work(progress=None):
        return _persist(eid, "db_ports", db_ports_enum(host, progress=progress), host)

    job = jobs.submit("db-ports", work, engagement_id=eid, message=f"db-ports {host}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/import/bloodhound", methods=["POST"])
def import_bh(eid):
    """Import SharpHound/BloodHound JSON — génère findings chemins."""
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    payload = data.get("data") if "data" in data and not isinstance(data.get("meta"), type(None)) else data
    # if client wraps { json: ... }
    if isinstance(data.get("json"), (dict, list, str)):
        payload = data["json"]
    result = import_bloodhound(payload)
    if result.get("error"):
        return err(result["error"], result.get("message") or "import failed", 400)
    saved = _persist(eid, "bloodhound", result, "AD")
    # auto-add findings
    n = 0
    for f in result.get("findings") or []:
        try:
            db.add_finding(
                eid,
                title=f.get("title") or "BloodHound finding",
                severity=f.get("severity") or "info",
                phase=f.get("phase") or "ad",
                target=f.get("target") or "",
                description=f.get("description") or "",
                evidence=f.get("evidence") or "bloodhound",
                remediation=f.get("remediation") or "",
            )
            n += 1
        except Exception:
            pass
    db.log_activity(eid, "bloodhound", f"Import BH — {n} findings")
    return jsonify({"ok": True, "findings_added": n, "result": saved if isinstance(saved, dict) else result})


@app.route("/api/engagements/<int:eid>/seed/manual-web", methods=["POST"])
def seed_manual_web(eid):
    """Crée des findings templates OWASP manuels pour tests Burp."""
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or data.get("url") or _first_target(eid) or ""
    templates = seed_manual_findings(target)
    n = 0
    for f in templates:
        db.add_finding(
            eid,
            title=f["title"],
            severity=f.get("severity") or "info",
            phase=f.get("phase") or "web",
            target=f.get("target") or target,
            description=f.get("description") or "",
            evidence=f.get("evidence") or "manual-template",
            remediation=f.get("remediation") or "",
        )
        n += 1
    db.log_activity(eid, "manual", f"Seed OWASP templates ×{n}")
    return jsonify({"ok": True, "added": n, "templates": n})


@app.route("/api/engagements/<int:eid>/retest-plan")
def retest_plan(eid):
    """Plan de retest: findings open/retest/confirmed prioritaires."""
    eng = db.get_engagement(eid)
    if not eng:
        return err("not_found", "Introuvable", 404)
    finds = db.list_findings(eid)
    todo = [
        f for f in finds
        if (f.get("status") or "open") in ("open", "confirmed", "retest", "retesting")
    ]
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    todo.sort(key=lambda x: sev_order.get((x.get("severity") or "info").lower(), 9))
    return jsonify({
        "engagement": eng.get("name"),
        "total_open": len(todo),
        "items": [
            {
                "id": f.get("id"),
                "title": f.get("title"),
                "severity": f.get("severity"),
                "status": f.get("status") or "open",
                "target": f.get("target"),
                "phase": f.get("phase"),
            }
            for f in todo
        ],
        "instructions": [
            "1. Reproduire chaque finding open/confirmed",
            "2. Passer en retesting puis fixed ou confirmed",
            "3. Mettre à jour preuves",
            "4. Régénérer le rapport",
        ],
    })


@app.route("/api/tools/hashid", methods=["POST"])
def tool_hashid():
    data = request.get_json(force=True, silent=True) or {}
    return jsonify(identify_hash(data.get("hash") or data.get("sample") or ""))


@app.route("/api/engagements/<int:eid>/evidence", methods=["GET"])
def evidence_list(eid):
    return jsonify({"evidence": db.list_evidence(eid)})


@app.route("/api/engagements/<int:eid>/evidence", methods=["POST"])
def evidence_add(eid):
    data = request.get_json(force=True, silent=True) or {}
    title = (data.get("title") or "").strip()
    if not title:
        return err("missing_title", "Titre requis")
    return ok(db.add_evidence(eid, title, data.get("content", ""), data.get("kind", "note")))


# ---------------------------------------------------------------------------
# Findings / checklist / results
# ---------------------------------------------------------------------------
@app.route("/api/engagements/<int:eid>/findings", methods=["GET"])
def findings_list(eid):
    return jsonify(db.findings_summary(eid))


@app.route("/api/engagements/<int:eid>/findings", methods=["POST"])
def findings_add(eid):
    data = request.get_json(force=True, silent=True) or {}
    title = (data.get("title") or "").strip()
    if not title:
        return err("missing_title", "Titre requis")
    sev = (data.get("severity") or "info").lower()
    if sev not in ("critical", "high", "medium", "low", "info"):
        return err("invalid_severity", "Sévérité invalide")
    f = db.add_finding(
        eid,
        title=title,
        severity=sev,
        phase=data.get("phase", ""),
        target=data.get("target", ""),
        description=data.get("description", ""),
        evidence=data.get("evidence", ""),
        remediation=data.get("remediation", ""),
        cvss=data.get("cvss"),
    )
    return ok(f)


@app.route("/api/findings/<int:fid>/status", methods=["POST"])
def findings_status(fid):
    data = request.get_json(force=True, silent=True) or {}
    try:
        f = db.update_finding_status(fid, data.get("status", "open"), data.get("notes", ""))
    except ValueError as e:
        return err("invalid_status", str(e))
    if not f:
        return err("not_found", "Finding introuvable", 404)
    return ok(f)


@app.route("/api/engagements/<int:eid>/import/nmap", methods=["POST"])
def import_nmap(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    xml_text = data.get("xml") or ""
    if not xml_text and request.data:
        xml_text = request.data.decode("utf-8", errors="replace")
    if not xml_text.strip():
        return err("missing_xml", "Colle le XML nmap (clé xml)")
    label = data.get("target") or "import"
    parsed = import_nmap_xml(xml_text, label)
    if parsed.get("error"):
        return jsonify(parsed), 400
    _persist(eid, "nmap", parsed, label)
    return ok(parsed)


@app.route("/api/engagements/<int:eid>/run/nuclei", methods=["POST"])
def run_mod_nuclei(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or data.get("url") or _first_target(eid)
    if not target:
        return err("no_target", "Cible requise")
    sev = data.get("severity", "critical,high,medium")

    def work(progress=None):
        r = run_nuclei(target, severity=sev, progress=progress)
        return _persist(eid, "nuclei", r, target)

    job = jobs.submit("nuclei", work, engagement_id=eid, message=f"nuclei {target}")
    return jsonify({"ok": True, "job_id": job.id, "nuclei_available": nuclei_available()})


def _resolve_url(data: dict, eid: int) -> str | None:
    url = data.get("url") or data.get("target")
    if not url:
        url = _first_target(eid)
    if not url:
        return None
    if not str(url).startswith("http"):
        try:
            return validate_url(f"https://{url}")
        except ValidationError:
            try:
                return validate_url(f"http://{url}")
            except ValidationError:
                return None
    try:
        return validate_url(url)
    except ValidationError:
        return None


@app.route("/api/engagements/<int:eid>/run/dirbust", methods=["POST"])
def run_mod_dirbust(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    url = _resolve_url(data, eid)
    if not url:
        return err("no_url", "URL web requise (https://…)")

    def work(progress=None):
        return _persist(eid, "dirbust", dirbust(url, tool=data.get("tool", "auto"), progress=progress), url)

    job = jobs.submit("dirbust", work, engagement_id=eid, message=f"dirbust {url}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/nikto", methods=["POST"])
def run_mod_nikto(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    url = _resolve_url(data, eid)
    if not url:
        return err("no_url", "URL web requise")

    def work(progress=None):
        return _persist(eid, "nikto", nikto_scan(url, progress=progress), url)

    job = jobs.submit("nikto", work, engagement_id=eid, message=f"nikto {url}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/whatweb", methods=["POST"])
def run_mod_whatweb(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    url = _resolve_url(data, eid)
    if not url:
        return err("no_url", "URL web requise")

    def work(progress=None):
        return _persist(eid, "whatweb", whatweb_scan(url, progress=progress), url)

    job = jobs.submit("whatweb", work, engagement_id=eid, message=f"whatweb {url}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/sslscan", methods=["POST"])
def run_mod_sslscan(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Cible requise")
    host = str(target).replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    port = int(data.get("port") or 443)

    def work(progress=None):
        return _persist(eid, "sslscan", sslscan_target(host, port, progress=progress), f"{host}:{port}")

    job = jobs.submit("sslscan", work, engagement_id=eid, message=f"sslscan {host}:{port}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/subfinder", methods=["POST"])
def run_mod_subfinder(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    domain = data.get("target") or data.get("domain") or _first_target(eid)
    if not domain:
        return err("no_target", "Domaine requis")
    domain = str(domain).replace("https://", "").replace("http://", "").split("/")[0]

    def work(progress=None):
        return _persist(eid, "subfinder", subfinder_enum(domain, progress=progress), domain)

    job = jobs.submit("subfinder", work, engagement_id=eid, message=f"subfinder {domain}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/smb", methods=["POST"])
def run_mod_smb(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Cible requise")
    host = str(target).replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    def work(progress=None):
        return _persist(eid, "smb", smb_enum(host, progress=progress), host)

    job = jobs.submit("smb", work, engagement_id=eid, message=f"smb {host}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/enum4linux", methods=["POST"])
def run_mod_enum4linux(eid):
    """enum4linux / enum4linux-ng — SMB users, shares, policy (authorized only)."""
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Cible requise")
    host = str(target).replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    mode = data.get("mode", "auto")

    def work(progress=None):
        return _persist(
            eid, "enum4linux", enum4linux_scan(host, mode=mode, progress=progress), host
        )

    job = jobs.submit("enum4linux", work, engagement_id=eid, message=f"enum4linux {host}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/smbmap", methods=["POST"])
def run_mod_smbmap(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Cible requise")
    host = str(target).replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    def work(progress=None):
        return _persist(eid, "smbmap", smbmap_scan(host, progress=progress), host)

    job = jobs.submit("smbmap", work, engagement_id=eid, message=f"smbmap {host}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/windows-enum", methods=["POST"])
def run_mod_windows_enum(eid):
    """Bundle: enum4linux + smbclient + smbmap + nbtscan."""
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Cible requise")
    host = str(target).replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    def work(progress=None):
        return _persist(eid, "windows_enum", windows_enum_bundle(host, progress=progress), host)

    job = jobs.submit("windows-enum", work, engagement_id=eid, message=f"windows enum {host}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/snmp", methods=["POST"])
def run_mod_snmp(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Cible requise")
    host = str(target).replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    community = data.get("community") or "public"

    def work(progress=None):
        return _persist(eid, "snmp", snmp_check(host, community=community, progress=progress), host)

    job = jobs.submit("snmp", work, engagement_id=eid, message=f"snmp {host}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/nbtscan", methods=["POST"])
def run_mod_nbtscan(eid):
    db.require_authorized(eid)
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target") or _first_target(eid)
    if not target:
        return err("no_target", "Cible requise")
    host = str(target).replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    def work(progress=None):
        return _persist(eid, "nbtscan", nbtscan_host(host, progress=progress), host)

    job = jobs.submit("nbtscan", work, engagement_id=eid, message=f"nbtscan {host}")
    return jsonify({"ok": True, "job_id": job.id})


@app.route("/api/engagements/<int:eid>/run/full-scope", methods=["POST"])
def run_full_scope(eid):
    """Run quick nmap service on every in-scope host/domain target."""
    db.require_authorized(eid)
    targets = [
        t["value"] for t in db.list_targets(eid, in_scope_only=True)
        if t.get("kind") in ("host", "domain", "url") or True
    ]
    if not targets:
        return err("no_target", "Aucune cible in-scope")
    profile = (request.get_json(force=True, silent=True) or {}).get("nmap_profile", "quick")

    def work(progress=None):
        out = {"targets": targets, "results": []}
        n = len(targets)
        for i, tgt in enumerate(targets):
            if progress:
                progress(int(5 + 90 * i / n), f"nmap {tgt}")
            try:
                if tgt.startswith("http"):
                    from core.validation import validate_url
                    t = validate_url(tgt)
                    # scan hostname only for nmap
                    from urllib.parse import urlparse
                    host = urlparse(t).hostname or t
                else:
                    host = validate_target(tgt)
            except ValidationError as e:
                out["results"].append({"target": tgt, "error": e.message})
                continue
            r = run_nmap(host, profile=profile, progress=progress)
            _persist(eid, "nmap", r, host)
            out["results"].append({"target": host, "count": r.get("count"), "error": r.get("error")})
        if progress:
            progress(100, f"{n} cibles")
        db.log_activity(eid, "full-scope", f"Scan scope {n} cibles")
        return out

    job = jobs.submit("full-scope", work, engagement_id=eid, message=f"Scope scan ×{len(targets)}")
    return jsonify({"ok": True, "job_id": job.id, "targets": len(targets)})


@app.route("/api/tools-status")
def system_tools_status():
    rich = tool_inventory_rich()
    inv = {n: t["ok"] for n, t in rich["tools"].items()}
    inv["nmap"] = nmap_available() or inv.get("nmap", False)
    inv["nuclei"] = nuclei_available() or inv.get("nuclei", False)
    ready = sum(1 for v in inv.values() if v)
    return jsonify({
        "tools": inv,
        "tools_detail": rich["tools"],
        "tools_ready": ready,
        "tools_total": len(inv),
        "wordlist": rich.get("wordlist"),
        "seclists": rich.get("seclists"),
        "nuclei": inv.get("nuclei"),
        "nmap": inv.get("nmap"),
        "enum4linux": inv.get("enum4linux") or inv.get("enum4linux-ng"),
        "smbmap": inv.get("smbmap"),
    })


@app.route("/api/engagements/<int:eid>/checklist", methods=["GET"])
def checklist_get(eid):
    db.ensure_checklist_complete(eid)
    return jsonify({"items": db.list_checklist(eid), "progress": db.checklist_progress(eid)})


@app.route("/api/engagements/<int:eid>/checklist", methods=["POST"])
def checklist_set(eid):
    data = request.get_json(force=True, silent=True) or {}
    key = data.get("item_key")
    if not key:
        return err("missing_key", "item_key requis")
    db.set_checklist_item(eid, key, bool(data.get("done")), data.get("notes", ""))
    return jsonify({"progress": db.checklist_progress(eid)})


@app.route("/api/engagements/<int:eid>/results")
def results_list(eid):
    module = request.args.get("module")
    return jsonify({"results": db.list_results(eid, module=module)})


@app.route("/api/engagements/<int:eid>/activity")
def activity(eid):
    return jsonify({"activity": db.get_activity(eid)})


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
def _pt_report_data(eid: int):
    eng = db.get_engagement(eid)
    if not eng:
        return None
    return {
        "eng": eng,
        "targets": db.list_targets(eid),
        "findings": db.list_findings(eid),
        "checklist": db.checklist_progress(eid),
        "results": [
            {"module": r["module"], "target": r.get("target"), "created": r["created"]}
            for r in db.list_results(eid, limit=40)
        ],
        "results_full": db.list_results(eid, limit=100),
        "evidence": db.list_evidence(eid),
    }


def _report_options_from_request(eng: dict) -> dict:
    """Merge engagement.meta.report with query/body overrides."""
    meta = eng.get("meta") or {}
    base = dict(meta.get("report") or {}) if isinstance(meta.get("report"), dict) else {}
    # query overrides
    q = request.args
    if q.get("theme"):
        base["theme"] = q.get("theme")
    if q.get("company"):
        base["company"] = q.get("company")
    if q.get("classification"):
        base["classification"] = q.get("classification")
    if q.get("doc_version"):
        base["doc_version"] = q.get("doc_version")
    if q.get("include_signatures") in ("0", "false", "no"):
        base["include_signatures"] = False
    if q.get("include_signatures") in ("1", "true", "yes"):
        base["include_signatures"] = True
    if request.method in ("POST", "PUT") and request.is_json:
        body = request.get_json(silent=True) or {}
        if isinstance(body.get("options"), dict):
            base.update(body["options"])
        for k in ("theme", "company", "classification", "logo_data_uri", "signatures", "include_signatures", "doc_version"):
            if k in body:
                base[k] = body[k]
    return base


@app.route("/api/engagements/<int:eid>/report/settings", methods=["GET"])
def report_settings_get(eid):
    eng = db.get_engagement(eid)
    if not eng:
        return err("not_found", "Introuvable", 404)
    rep = (eng.get("meta") or {}).get("report") or {}
    return jsonify({
        "ok": True,
        "settings": {
            "theme": rep.get("theme") or "cabinet",
            "company": rep.get("company") or "NACF · HARMATTAN-PT",
            "classification": rep.get("classification") or "TLP:AMBER — Confidentiel client",
            "doc_version": rep.get("doc_version") or "1.0",
            "include_signatures": rep.get("include_signatures", True) is not False,
            "has_logo": bool(rep.get("logo_data_uri")),
            "signatures": rep.get("signatures") or [],
        },
    })


@app.route("/api/engagements/<int:eid>/report/settings", methods=["POST"])
def report_settings_set(eid):
    eng = db.get_engagement(eid)
    if not eng:
        return err("not_found", "Introuvable", 404)
    data = request.get_json(force=True, silent=True) or {}
    meta = dict(eng.get("meta") or {})
    rep = dict(meta.get("report") or {})
    for k in ("theme", "company", "classification", "doc_version", "include_signatures", "signatures", "logo_data_uri"):
        if k in data:
            rep[k] = data[k]
    # logo clear
    if data.get("clear_logo"):
        rep.pop("logo_data_uri", None)
    meta["report"] = rep
    updated = db.update_engagement_meta(eid, {"report": rep})
    db.log_activity(eid, "report", "Paramètres rapport mis à jour")
    return ok(updated)


@app.route("/api/engagements/<int:eid>/report/logo", methods=["POST"])
def report_logo_upload(eid):
    """Accept JSON { logo_data_uri: 'data:image/png;base64,...' } or multipart file."""
    eng = db.get_engagement(eid)
    if not eng:
        return err("not_found", "Introuvable", 404)
    data_uri = None
    if request.content_type and "multipart" in request.content_type:
        f = request.files.get("logo") or request.files.get("file")
        if not f:
            return err("missing_file", "Fichier logo requis")
        raw = f.read()
        if len(raw) > 1_500_000:
            return err("too_large", "Logo max 1.5 Mo")
        import base64
        mime = f.mimetype or "image/png"
        if not mime.startswith("image/"):
            return err("invalid_type", "Image requise (png/jpg/svg)")
        data_uri = f"data:{mime};base64," + base64.b64encode(raw).decode("ascii")
    else:
        body = request.get_json(force=True, silent=True) or {}
        data_uri = body.get("logo_data_uri") or body.get("logo")
    if not data_uri or not str(data_uri).startswith("data:image"):
        return err("invalid_logo", "logo_data_uri data:image/... requis")
    if len(data_uri) > 2_000_000:
        return err("too_large", "Logo trop volumineux")
    eng = db.get_engagement(eid)
    meta = dict(eng.get("meta") or {})
    rep = dict(meta.get("report") or {})
    rep["logo_data_uri"] = data_uri
    db.update_engagement_meta(eid, {"report": rep})
    db.log_activity(eid, "report", "Logo client ajouté au rapport")
    return jsonify({"ok": True, "has_logo": True})


@app.route("/api/engagements/<int:eid>/report.html")
def report_html(eid):
    data = _pt_report_data(eid)
    if not data:
        return err("not_found", "Introuvable", 404)
    opts = _report_options_from_request(data["eng"])
    html = build_html_report(
        data["eng"], data["targets"], data["findings"], data["checklist"],
        data["results"], evidence=data["evidence"], options=opts,
    )
    return Response(
        html,
        mimetype="text/html",
        headers={"Content-Disposition": f"inline; filename=hpt_report_{eid}.html"},
    )


@app.route("/api/engagements/<int:eid>/report.json")
def report_json(eid):
    data = _pt_report_data(eid)
    if not data:
        return err("not_found", "Introuvable", 404)
    opts = _report_options_from_request(data["eng"])
    payload = build_json_report(
        data["eng"], data["targets"], data["findings"], data["checklist"],
        data["results_full"], evidence=data["evidence"], options=opts,
    )
    return Response(
        json.dumps(payload, indent=2, default=str),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename=hpt_report_{eid}.json"},
    )


@app.route("/api/engagements/<int:eid>/report.pdf")
def report_pdf(eid):
    data = _pt_report_data(eid)
    if not data:
        return err("not_found", "Introuvable", 404)
    opts = _report_options_from_request(data["eng"])
    pdf = build_pdf_report(
        data["eng"], data["targets"], data["findings"], data["checklist"],
        data["results"], evidence=data["evidence"], options=opts,
    )
    return Response(
        pdf,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=hpt_report_{eid}.pdf"},
    )


@app.route("/api/engagements/<int:eid>/report.docx")
def report_docx(eid):
    data = _pt_report_data(eid)
    if not data:
        return err("not_found", "Introuvable", 404)
    opts = _report_options_from_request(data["eng"])
    docx_bytes = build_docx_report(
        data["eng"], data["targets"], data["findings"], data["checklist"],
        data["results"], evidence=data["evidence"], options=opts,
    )
    return Response(
        docx_bytes,
        mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f"attachment; filename=hpt_report_{eid}.docx"},
    )


def _first_target(eid: int) -> str:
    for t in db.list_targets(eid, in_scope_only=True):
        return t["value"]
    return ""


def _notify_hub_critical(eid: int) -> None:
    """Best-effort: alert Hub if critical/high open findings."""
    import os
    import urllib.request

    finds = [
        f
        for f in db.list_findings(eid)
        if (f.get("severity") or "").lower() in ("critical", "high", "critique", "haute")
        and (f.get("status") or "open") in ("open", "confirmed", "retest")
    ]
    if not finds:
        return
    eng = db.get_engagement(eid) or {}
    hub = os.environ.get("HARMATTAN_HUB_URL", "http://127.0.0.1:8077").rstrip("/")
    token = os.environ.get("HARMATTAN_HUB_TOKEN") or os.environ.get("HHUB_TOKEN") or ""
    text = (
        f"PT eng #{eid} «{eng.get('name')}»: {len(finds)} finding(s) critical/high ouverts. "
        f"Top: {finds[0].get('title', '')[:80]}"
    )
    body = json.dumps({"source": "harmattan-pt", "text": text}).encode()
    req = urllib.request.Request(
        hub + "/api/alert",
        data=body,
        headers={"Content-Type": "application/json", "X-Hub-Token": token, "X-HPT-Token": token},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=3)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Mission wizard · profiles · snapshots · backup · evidence files
# ---------------------------------------------------------------------------
@app.route("/api/mission-types")
def api_mission_types():
    from modules.mission import list_mission_types

    return jsonify({"missions": list_mission_types()})


@app.route("/api/scan-profiles")
def api_scan_profiles():
    from modules.mission import list_scan_profiles

    return jsonify({"profiles": list_scan_profiles()})


@app.route("/api/engagements/<int:eid>/wizard", methods=["POST"])
def eng_wizard(eid):
    """Apply mission type: store meta, mark checklist priorities, optional targets."""
    from modules.mission import get_mission_type, get_scan_profile

    eng = db.get_engagement(eid)
    if not eng:
        return err("not_found", "Engagement introuvable", 404)
    data = request.get_json(force=True, silent=True) or {}
    mid = data.get("mission") or data.get("type") or "mixte"
    mission = get_mission_type(mid)
    profile_id = data.get("profile") or mission.get("scan_profile") or "standard"
    prof = get_scan_profile(profile_id)

    # targets
    added = []
    for t in data.get("targets") or []:
        if isinstance(t, str):
            val, kind = t, "host"
        else:
            val, kind = t.get("value") or t.get("target"), t.get("kind") or "host"
        if not val:
            continue
        try:
            row = db.add_target(eid, val, kind, t.get("notes") if isinstance(t, dict) else "")
            added.append(row)
        except Exception:
            pass

    cl = db.apply_mission_checklist(eid, mission.get("checklist_keys") or [])
    db.update_engagement_meta(
        eid,
        {
            "mission_type": mid,
            "scan_profile": profile_id,
            "mission_label": mission.get("label"),
        },
    )
    if data.get("client"):
        db.update_engagement_fields(eid, client=data["client"])
    if data.get("name"):
        db.update_engagement_fields(eid, name=data["name"])
    if data.get("description"):
        db.update_engagement_fields(eid, description=data["description"])

    db.log_activity(eid, "wizard", f"Mission {mid} · profile {profile_id}")
    return jsonify(
        {
            "ok": True,
            "mission": mid,
            "profile": profile_id,
            "profile_meta": prof,
            "modules": mission.get("modules"),
            "checklist": cl,
            "targets_added": len(added),
            "engagement": db.get_engagement(eid),
        }
    )


@app.route("/api/engagements/<int:eid>/snapshots", methods=["GET"])
def snapshots_list(eid):
    return jsonify({"snapshots": db.list_snapshots(eid)})


@app.route("/api/engagements/<int:eid>/snapshots", methods=["POST"])
def snapshots_create(eid):
    data = request.get_json(force=True, silent=True) or {}
    label = (data.get("label") or "baseline").strip() or "baseline"
    snap = db.save_snapshot(eid, label=label)
    return jsonify({"ok": True, "snapshot": snap})


@app.route("/api/engagements/<int:eid>/delta")
def eng_delta(eid):
    """Compare current findings to a snapshot (retest)."""
    sid = request.args.get("snapshot_id") or request.args.get("from")
    if not sid:
        snaps = db.list_snapshots(eid)
        if not snaps:
            return err("no_snapshot", "Créez d'abord un snapshot (baseline retest)")
        sid = snaps[0]["id"]
    try:
        delta = db.delta_vs_snapshot(eid, int(sid))
    except ValueError as e:
        return err("bad_snapshot", str(e), 404)
    return jsonify(delta)


@app.route("/api/engagements/<int:eid>/backup.zip")
def eng_backup_zip(eid):
    from modules.backup_export import build_engagement_zip

    eng = db.get_engagement(eid)
    if not eng:
        return err("not_found", "Introuvable", 404)
    evid_dir = EVIDENCE_DIR / str(eid)
    z = build_engagement_zip(
        eng,
        db.list_targets(eid),
        db.list_findings(eid),
        db.list_checklist(eid),
        db.list_results(eid, limit=100),
        db.list_evidence(eid),
        snapshots=db.list_snapshots(eid),
        evidence_files_dir=evid_dir if evid_dir.is_dir() else None,
    )
    return Response(
        z,
        mimetype="application/zip",
        headers={"Content-Disposition": f"attachment; filename=hpt_eng_{eid}_backup.zip"},
    )


@app.route("/api/engagements/<int:eid>/evidence/upload", methods=["POST"])
def evidence_upload(eid):
    """Upload image proof (PNG/JPG) linked to optional finding_id."""
    eng = db.get_engagement(eid)
    if not eng:
        return err("not_found", "Introuvable", 404)
    f = request.files.get("file") or request.files.get("image")
    if not f:
        return err("missing_file", "Fichier image requis")
    raw = f.read()
    if len(raw) > 5_000_000:
        return err("too_large", "Max 5 Mo")
    mime = f.mimetype or "image/png"
    if not mime.startswith("image/"):
        return err("invalid_type", "Image requise")
    title = request.form.get("title") or f.filename or "capture"
    finding_id = request.form.get("finding_id")
    fid = int(finding_id) if finding_id and str(finding_id).isdigit() else None

    dest_dir = EVIDENCE_DIR / str(eid)
    dest_dir.mkdir(parents=True, exist_ok=True)
    ext = ".png" if "png" in mime else ".jpg" if "jpeg" in mime or "jpg" in mime else ".bin"
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in (f.filename or "img"))[:80]
    fname = f"{int(__import__('time').time())}_{safe}"
    if not fname.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp")):
        fname += ext
    path = dest_dir / fname
    path.write_bytes(raw)

    # also store data-uri snippet in content for report embed (cap size)
    import base64

    b64 = base64.b64encode(raw).decode("ascii") if len(raw) < 400_000 else ""
    content = f"data:{mime};base64,{b64}" if b64 else f"file:{path.name}"
    row = db.add_evidence(
        eid,
        title=title,
        content=content if b64 else path.name,
        kind="image",
        file_path=str(path),
        finding_id=fid,
    )
    return jsonify({"ok": True, "evidence": row, "url": f"/api/evidence/{row['id']}/file"})


@app.route("/api/evidence/<int:evid>/file")
def evidence_file(evid):
    from flask import send_file

    row = db.get_evidence(evid)
    if not row or not row.get("file_path"):
        return err("not_found", "Fichier introuvable", 404)
    p = Path(row["file_path"])
    if not p.is_file():
        return err("not_found", "Fichier manquant", 404)
    return send_file(p)


# wordlists for dirbust
@app.route("/api/wordlists")
def api_wordlists():
    from core.config import WORDLISTS_DIR
    from modules.tools_ext import _wordlist

    items = []
    for p in sorted(WORDLISTS_DIR.glob("*.txt")):
        items.append({"id": p.name, "path": str(p), "lines": sum(1 for _ in open(p, errors="ignore"))})
    sec = Path.home() / "tools" / "SecLists" / "Discovery" / "Web-Content"
    for name in ("common.txt", "raft-small-words.txt", "quickhits.txt", "api-endpoints.txt"):
        p = sec / name
        if p.is_file():
            items.append({"id": f"seclists:{name}", "path": str(p), "lines": sum(1 for _ in open(p, errors="ignore"))})
    return jsonify({"default": _wordlist(), "wordlists": items})


if __name__ == "__main__":
    print("=" * 66)
    print(f"  HARMATTAN-PT v{VERSION} — Full-Spectrum Pentest Platform")
    print(f"  Interface : http://{HOST}:{PORT}")
    print("  ⚠  Autorisation écrite obligatoire pour chaque engagement")
    if _RUNTIME_TOKEN:
        print(f"  API Token : {_RUNTIME_TOKEN}")
    print("=" * 66)
    log.info("HARMATTAN-PT v%s on %s:%s", VERSION, HOST, PORT)
    app.run(host=HOST, port=PORT, debug=False, threaded=True)
