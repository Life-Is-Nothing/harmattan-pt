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

from flask import Flask, Response, jsonify, render_template, request

from core import db
from core.config import (
    API_TOKEN,
    AUTO_TOKEN,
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
from modules.ad import ad_enum, ad_methodology
from modules.creds import default_checks
from modules.enum import enumerate_target
from modules.exploit import exploit_methodology, exploit_research
from modules.import_nmap import import_nmap_xml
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
from modules.vuln import correlate_vulns
from modules.web import analyze_web
from modules.wireless import wireless_assessment

setup_logging()
log = get_logger("hpt.app")
ensure_dirs()
db.init_db()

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
    tools = {
        "nmap": nmap_available(),
    }
    import shutil
    for name in ("whois", "smbclient", "traceroute", "nikto", "nuclei", "gobuster", "ffuf"):
        tools[name] = shutil.which(name) is not None
    return jsonify({
        "version": VERSION,
        "tools": tools,
        "phases": PHASES,
        "auth_enabled": bool(_RUNTIME_TOKEN),
        "legal_ack": LEGAL_ACK,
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
    """Full automated pipeline — all safe automated modules."""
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

    def work(progress=None):
        out = {"target": target, "steps": {}}
        if progress:
            progress(3, "Recon…")
        out["steps"]["recon"] = _persist(eid, "recon", run_recon(target, progress=progress), target)

        if progress:
            progress(18, "Nmap service…")
        nmap_r = run_nmap(target, profile=data.get("nmap_profile", "service"), progress=progress)
        out["steps"]["nmap"] = _persist(eid, "nmap", nmap_r, target)
        ports = []
        hosts = nmap_r.get("hosts") or []
        for h in hosts:
            ports.extend(h.get("open_ports") or [])

        if progress:
            progress(35, "Enum…")
        out["steps"]["enum"] = _persist(
            eid, "enum", enumerate_target(target, ports=ports or None, progress=progress), target
        )

        if progress:
            progress(48, "Vuln/CVE…")
        out["steps"]["vuln"] = _persist(
            eid, "vuln", correlate_vulns(hosts, progress=progress), target
        )

        if url:
            if progress:
                progress(62, "Web OWASP…")
            out["steps"]["web"] = _persist(eid, "web", analyze_web(url, progress=progress), url)

        if progress:
            progress(75, "AD probe…")
        out["steps"]["ad"] = _persist(eid, "ad", ad_enum(target, progress=progress), target)

        if progress:
            progress(85, "Auth surface…")
        out["steps"]["creds"] = _persist(
            eid, "creds", default_checks(target, open_ports=ports, progress=progress), target
        )

        if progress:
            progress(93, "Wireless inventory…")
        out["steps"]["wireless"] = _persist(eid, "wireless", wireless_assessment(), "local")

        if progress:
            progress(100, "Pipeline pentest complet")
        db.log_activity(eid, "full", f"Full PTES pipeline → {target}")
        return out

    job = jobs.submit("full", work, engagement_id=eid, message=f"Full PTES {target}")
    return jsonify({"ok": True, "job_id": job.id})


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
    return jsonify({"nuclei": nuclei_available(), "nmap": nmap_available()})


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


@app.route("/api/engagements/<int:eid>/report.html")
def report_html(eid):
    data = _pt_report_data(eid)
    if not data:
        return err("not_found", "Introuvable", 404)
    html = build_html_report(
        data["eng"], data["targets"], data["findings"], data["checklist"],
        data["results"], evidence=data["evidence"],
    )
    return Response(
        html,
        mimetype="text/html",
        headers={"Content-Disposition": f"attachment; filename=hpt_report_{eid}.html"},
    )


@app.route("/api/engagements/<int:eid>/report.json")
def report_json(eid):
    data = _pt_report_data(eid)
    if not data:
        return err("not_found", "Introuvable", 404)
    payload = build_json_report(
        data["eng"], data["targets"], data["findings"], data["checklist"],
        data["results_full"], evidence=data["evidence"],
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
    pdf = build_pdf_report(
        data["eng"], data["targets"], data["findings"], data["checklist"],
        data["results"], evidence=data["evidence"],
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
    docx_bytes = build_docx_report(
        data["eng"], data["targets"], data["findings"], data["checklist"],
        data["results"], evidence=data["evidence"],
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
