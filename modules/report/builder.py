"""
HARMATTAN-PT — Rapports pentest professionnels (HTML / PDF / DOCX / JSON).
Style cabinet d'audit : couverture, contrôle documentaire, synthèse direction,
matrice de risque, findings structurés, roadmap remédiation, retest, annexes.
"""
from __future__ import annotations

import io
from datetime import datetime, timedelta
from html import escape
from typing import Any, Optional

from core.config import VERSION

# Brand
ORANGE = "#F77F00"
CYAN = "#0D9488"
NAVY = "#0F172A"
MUTED = "#64748B"

SEV_ORDER = {
    "critical": 0, "critique": 0,
    "high": 1, "haute": 1,
    "medium": 2, "moyenne": 2,
    "low": 3, "faible": 3,
    "info": 4,
}
SEV_CVSS = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0, "info": 0.0}
SEV_PRIORITY = {"critical": "P1", "high": "P1", "medium": "P2", "low": "P3", "info": "P4"}
SEV_SLA_DAYS = {"critical": 7, "high": 14, "medium": 30, "low": 60, "info": 90}

DEFAULT_SIGNATURES = [
    {"role": "Auditeur / Consultant", "name": "", "title": "HARMATTAN-PT · NACF", "org": ""},
    {"role": "Client / Validation", "name": "", "title": "Représentant autorisé", "org": ""},
]


def _normalize_options(options: Optional[dict], engagement: Optional[dict] = None) -> dict:
    """
    options:
      theme: cabinet | light | dark
      logo_data_uri: data:image/...;base64,...
      company: auditor firm name
      classification: TLP string
      signatures: [{role, name, title, org, image_data_uri?}]
      include_signatures: bool
    """
    meta = {}
    if engagement:
        meta = (engagement.get("meta") or {}) if isinstance(engagement.get("meta"), dict) else {}
        rep = meta.get("report") if isinstance(meta.get("report"), dict) else {}
    else:
        rep = {}
    opts = dict(rep)
    if options:
        opts.update({k: v for k, v in options.items() if v is not None})
    theme = (opts.get("theme") or "cabinet").lower()
    if theme not in ("cabinet", "light", "dark"):
        theme = "cabinet"
    sigs = opts.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        sigs = list(DEFAULT_SIGNATURES)
        # prefill client on second signature
        if engagement and engagement.get("client"):
            sigs = [dict(s) for s in sigs]
            sigs[1]["org"] = engagement.get("client") or ""
            sigs[1]["name"] = engagement.get("authorized_by") or ""
        if engagement and engagement.get("authorized_by"):
            sigs = [dict(s) for s in sigs]
            if not sigs[0].get("name"):
                sigs[0]["name"] = "Équipe audit"
    return {
        "theme": theme,
        "logo_data_uri": opts.get("logo_data_uri") or opts.get("logo") or "",
        "company": opts.get("company") or opts.get("firm") or "NACF · HARMATTAN-PT",
        "classification": opts.get("classification") or "TLP:AMBER — Confidentiel client",
        "signatures": sigs,
        "include_signatures": opts.get("include_signatures", True) is not False,
        "doc_version": opts.get("doc_version") or "1.0",
    }


def _logo_html(logo_data_uri: str, alt: str = "Logo client") -> str:
    if not logo_data_uri or not str(logo_data_uri).startswith("data:image"):
        return ""
    # sanitize: only data:image
    uri = str(logo_data_uri)[:500_000]
    return f'<img class="client-logo" src="{escape(uri, quote=True)}" alt="{escape(alt)}" />'


def _signatures_html(sigs: list, include: bool, theme: str = "cabinet") -> str:
    if not include:
        return ""
    cards = ""
    for s in sigs[:4]:
        img = ""
        if s.get("image_data_uri") and str(s["image_data_uri"]).startswith("data:image"):
            img = f'<img class="sig-img" src="{escape(str(s["image_data_uri"])[:200000], quote=True)}" alt="signature" />'
        cards += f"""
        <div class="sig-card">
          <div class="sig-role">{escape(s.get("role") or "Signataire")}</div>
          <div class="sig-line">{img if img else ""}</div>
          <div class="sig-name"><strong>{escape(s.get("name") or "________________")}</strong></div>
          <div class="sig-meta">{escape(s.get("title") or "")}</div>
          <div class="sig-meta">{escape(s.get("org") or "")}</div>
          <div class="sig-meta">Date : _______________</div>
        </div>"""
    return f"""
    <section class="signatures" id="s-sign">
      <h2>12. Page de signatures</h2>
      <p class="muted small">En signant, les parties accusent réception du présent rapport et s'engagent
      à traiter les informations selon la classification indiquée.</p>
      <div class="sig-grid">{cards}</div>
    </section>"""


def _norm_sev(s: Any) -> str:
    s = (str(s or "info")).lower().strip()
    return {
        "critique": "critical", "haute": "high", "moyenne": "medium",
        "faible": "low", "informational": "info",
    }.get(s, s if s in SEV_CVSS else "info")


def _sev_counts(findings: list[dict]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        s = _norm_sev(f.get("severity"))
        counts[s] = counts.get(s, 0) + 1
    return counts


def _risk_score(sev_counts: dict) -> tuple[int, str]:
    score = (
        sev_counts.get("critical", 0) * 25
        + sev_counts.get("high", 0) * 12
        + sev_counts.get("medium", 0) * 5
        + sev_counts.get("low", 0) * 2
        + sev_counts.get("info", 0) * 0
    )
    score = min(100, score)
    # Grade risk: higher score = worse
    if score < 10:
        grade = "A"
    elif score < 25:
        grade = "B"
    elif score < 45:
        grade = "C"
    elif score < 65:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(
        findings,
        key=lambda f: (
            SEV_ORDER.get(_norm_sev(f.get("severity")), 9),
            str(f.get("title") or ""),
        ),
    )


def _cvss_display(f: dict) -> str:
    if f.get("cvss") is not None:
        try:
            return f"{float(f['cvss']):.1f}"
        except (TypeError, ValueError):
            pass
    return f"{SEV_CVSS.get(_norm_sev(f.get('severity')), 0):.1f}*"


def _fid(i: int) -> str:
    return f"F-{i:03d}"


def _exec_narrative(name: str, client: str, findings: list, sev: dict, score: int, grade: str, checklist: dict) -> str:
    n = len(findings)
    crit = sev.get("critical", 0)
    high = sev.get("high", 0)
    if crit or high:
        level = "élevé à critique"
        action = (
            "Nous recommandons un plan de remédiation immédiat (P1 sous 7–14 jours) "
            "sur les findings Critical/High, suivi d'un retest formalisé avant clôture."
        )
    elif n:
        level = "modéré"
        action = (
            "Les écarts identifiés doivent être traités selon priorité métier, "
            "avec un retest ciblé après correction des mediums impactants."
        )
    else:
        level = "non évalué (aucun finding documenté)"
        action = (
            "Compléter les modules techniques et documenter les observations "
            "avant diffusion client du livrable final."
        )
    cl = checklist or {}
    return (
        f"Dans le cadre de l'engagement « {name} » pour le client {client}, "
        f"l'équipe d'audit a documenté {n} observation(s) de sécurité. "
        f"Le niveau de risque global est jugé <strong>{level}</strong> "
        f"(grade <strong>{grade}</strong>, score de risque {score}/100). "
        f"Répartition : {crit} critical, {high} high, {sev.get('medium', 0)} medium, "
        f"{sev.get('low', 0)} low, {sev.get('info', 0)} info. "
        f"Couverture méthodologique checklist : {cl.get('done', 0)}/{cl.get('total', 0)} "
        f"({cl.get('pct', 0)}%). {action}"
    )


def _roadmap(findings: list[dict]) -> list[dict]:
    """Build remediation roadmap by priority."""
    buckets = {"P1": [], "P2": [], "P3": [], "P4": []}
    for i, f in enumerate(_sort_findings(findings), 1):
        sev = _norm_sev(f.get("severity"))
        p = SEV_PRIORITY.get(sev, "P3")
        buckets[p].append({
            "id": _fid(i),
            "title": f.get("title") or "",
            "severity": sev,
            "sla_days": SEV_SLA_DAYS.get(sev, 30),
            "target": f.get("target") or "",
        })
    rows = []
    today = datetime.now().date()
    for p in ("P1", "P2", "P3", "P4"):
        items = buckets[p]
        if not items:
            continue
        max_sla = max(x["sla_days"] for x in items)
        due = today + timedelta(days=max_sla)
        rows.append({
            "priority": p,
            "count": len(items),
            "sla_days": max_sla,
            "due": due.isoformat(),
            "samples": [x["id"] + " " + x["title"][:50] for x in items[:5]],
        })
    return rows


def _phase_dist(findings: list[dict]) -> dict[str, int]:
    d: dict[str, int] = {}
    for f in findings:
        ph = (f.get("phase") or "autre").lower() or "autre"
        d[ph] = d.get(ph, 0) + 1
    return dict(sorted(d.items(), key=lambda x: -x[1]))


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
def build_html_report(
    engagement: dict,
    targets: list[dict],
    findings: list[dict],
    checklist: dict,
    results_summary: list[dict],
    evidence: Optional[list[dict]] = None,
    options: Optional[dict] = None,
) -> str:
    now = datetime.now()
    now_s = now.strftime("%Y-%m-%d %H:%M")
    doc_id = f"HPT-{now.strftime('%Y%m%d')}-{(engagement.get('id') or 0):04d}"
    name = engagement.get("name") or "Engagement"
    client = engagement.get("client") or "Client"
    operator = engagement.get("authorized_by") or "NACF / HARMATTAN-PT"
    evidence = evidence or []
    opts = _normalize_options(options, engagement)
    theme = opts["theme"]
    logo_html = _logo_html(opts["logo_data_uri"], client)
    company = escape(opts["company"])
    classification = escape(opts["classification"])
    sig_html = _signatures_html(opts["signatures"], opts["include_signatures"], theme)
    sev = _sev_counts(findings)
    score, grade = _risk_score(sev)
    sorted_f = _sort_findings(findings)
    roadmap = _roadmap(findings)
    phases = _phase_dist(findings)
    exec_text = _exec_narrative(name, client, findings, sev, score, grade, checklist or {})

    # Bars for severity
    total_f = max(1, len(findings))
    bar = lambda n, color: (
        f'<div class="bar-row"><span class="bar-lab">{n}</span>'
        f'<div class="bar-track"><i style="width:{100 * n / total_f:.0f}%;background:{color}"></i></div>'
        f'<span class="bar-n">{n}</span></div>'
    )
    sev_bars = (
        bar(sev["critical"], "#DC2626")
        + bar(sev["high"], "#EA580C")
        + bar(sev["medium"], "#CA8A04")
        + bar(sev["low"], "#2563EB")
        + bar(sev["info"], "#64748B")
    )

    # Top risks
    top_rows = ""
    for i, f in enumerate(sorted_f[:12], 1):
        s = _norm_sev(f.get("severity"))
        top_rows += f"""
        <tr>
          <td class="mono">{_fid(i)}</td>
          <td><span class="pill pill-{s}">{s.upper()}</span></td>
          <td class="mono">{escape(_cvss_display(f))}</td>
          <td><strong>{escape(f.get('title') or '')}</strong></td>
          <td class="mono">{escape((f.get('target') or '—')[:40])}</td>
          <td>{escape(SEV_PRIORITY.get(s, 'P3'))}</td>
          <td>{escape((f.get('remediation') or '—')[:100])}</td>
        </tr>"""

    # Detailed findings
    finding_cards = ""
    for i, f in enumerate(sorted_f, 1):
        s = _norm_sev(f.get("severity"))
        status = escape(f.get("status") or "open")
        finding_cards += f"""
        <article class="finding" id="{_fid(i)}">
          <header class="fh">
            <div class="fh-left">
              <span class="pill pill-{s}">{s.upper()}</span>
              <span class="fid mono">{_fid(i)}</span>
              <h3>{escape(f.get('title') or '')}</h3>
            </div>
            <div class="fh-right">
              <span class="tag">CVSS {_cvss_display(f)}</span>
              <span class="tag">{escape(SEV_PRIORITY.get(s, 'P3'))}</span>
              <span class="tag">{status}</span>
            </div>
          </header>
          <div class="fgrid">
            <div><span class="lbl">Cible</span><div class="mono">{escape(f.get('target') or '—')}</div></div>
            <div><span class="lbl">Phase</span><div>{escape(f.get('phase') or '—')}</div></div>
            <div><span class="lbl">SLA conseillé</span><div>{SEV_SLA_DAYS.get(s, 30)} jours</div></div>
            <div><span class="lbl">Réf. interne</span><div class="mono">{_fid(i)}</div></div>
          </div>
          <div class="fblock">
            <h4>Description &amp; impact</h4>
            <p>{escape(f.get('description') or 'Non renseigné — compléter avec le contexte métier.')}</p>
          </div>
          <div class="fblock proof">
            <h4>Preuve / reproduction</h4>
            <pre>{escape((f.get('evidence') or '—')[:2000])}</pre>
          </div>
          <div class="fblock rem">
            <h4>Remédiation recommandée</h4>
            <p>{escape(f.get('remediation') or 'Définir un plan de correction avec le responsable applicatif / infra.')}</p>
          </div>
        </article>"""

    target_rows = "".join(
        f"<tr><td class='mono'>{escape(t.get('value',''))}</td>"
        f"<td>{escape(t.get('kind',''))}</td>"
        f"<td>{'Oui' if t.get('in_scope') else 'Non'}</td>"
        f"<td>{escape(t.get('notes') or '—')}</td></tr>"
        for t in targets
    )

    roadmap_rows = ""
    for r in roadmap:
        samples = "; ".join(escape(x) for x in r["samples"][:4])
        roadmap_rows += f"""
        <tr>
          <td><strong>{escape(r['priority'])}</strong></td>
          <td>{r['count']}</td>
          <td>{r['sla_days']} j</td>
          <td class="mono">{escape(r['due'])}</td>
          <td class="small">{samples}</td>
        </tr>"""

    phase_rows = "".join(
        f"<tr><td>{escape(k)}</td><td>{v}</td>"
        f"<td><div class='mini-bar'><i style='width:{100*v/total_f:.0f}%'></i></div></td></tr>"
        for k, v in list(phases.items())[:12]
    )

    results_html = "".join(
        f"<tr><td>{escape(r.get('module',''))}</td>"
        f"<td class='mono'>{escape(r.get('target') or '—')}</td>"
        f"<td class='mono small'>{escape(r.get('created') or '')}</td></tr>"
        for r in (results_summary or [])[:40]
    )

    def _ev_block(e: dict) -> str:
        kind = e.get("kind") or "note"
        content = e.get("content") or ""
        head = (
            f'<div class="ev-h"><strong>{escape(e.get("title") or "")}</strong> '
            f'<span class="tag">{escape(kind)}</span> '
            f'<span class="small muted">{escape(e.get("created") or "")}</span></div>'
        )
        if kind == "image" or str(content).startswith("data:image"):
            if str(content).startswith("data:image") and len(content) < 500_000:
                body = f'<img src="{content}" alt="preuve" style="max-width:100%;border-radius:8px;border:1px solid #E2E8F0;margin-top:8px"/>'
            else:
                fp = str(e.get("file_path") or e.get("title") or "file")
                body = f'<p class="muted small">Image jointe : {escape(fp.split("/")[-1])}</p>'
            return f'<div class="ev">{head}{body}</div>'
        return f'<div class="ev">{head}<pre>{escape(str(content)[:1500])}</pre></div>'

    evidence_html = "".join(_ev_block(e) for e in evidence[:25])

    retest_items = [
        f for f in sorted_f
        if (f.get("status") or "open").lower() in ("open", "confirmed", "retest", "retesting")
        and _norm_sev(f.get("severity")) in ("critical", "high", "medium")
    ]
    retest_rows = "".join(
        f"<tr><td class='mono'>{_fid(i)}</td><td>{escape(f.get('title') or '')}</td>"
        f"<td><span class='pill pill-{_norm_sev(f.get('severity'))}'>{_norm_sev(f.get('severity')).upper()}</span></td>"
        f"<td>{escape(f.get('status') or 'open')}</td></tr>"
        for i, f in enumerate(retest_items[:20], 1)
    )

    e_name = escape(name)
    e_client = escape(client)
    e_op = escape(operator)

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport pentest — {e_name} — {escape(doc_id)}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap');
  @page {{ size: A4; margin: 14mm 12mm 16mm; }}
  :root {{
    --navy: {NAVY}; --orange: {ORANGE}; --teal: {CYAN}; --muted: {MUTED};
    --border: #E2E8F0; --panel: #F8FAFC; --text: #0F172A; --soft: #475569;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: 'DM Sans', system-ui, sans-serif;
    color: var(--text); background: #F1F5F9; font-size: 11.5pt; line-height: 1.55;
  }}
  .wrap {{ max-width: 920px; margin: 0 auto; background: #fff; box-shadow: 0 8px 40px rgba(15,23,42,.08); }}
  .pad {{ padding: 36px 40px 48px; }}
  .mono {{ font-family: 'IBM Plex Mono', ui-monospace, monospace; font-size: 0.88em; }}
  .small {{ font-size: 0.85em; }} .muted {{ color: var(--muted); }}
  /* Cover */
  .cover {{
    background: linear-gradient(145deg, #0F172A 0%, #1E293B 55%, #0F172A 100%);
    color: #F8FAFC; padding: 48px 40px 40px; min-height: 100vh;
    display: flex; flex-direction: column; justify-content: space-between;
    page-break-after: always;
  }}
  .cover-brand {{ display: flex; align-items: center; gap: 14px; }}
  .logo {{
    width: 56px; height: 56px; border-radius: 14px;
    background: linear-gradient(135deg, {ORANGE}, {CYAN});
    display: grid; place-items: center; font-weight: 800; font-size: 18px; color: #0F172A;
  }}
  .brand-txt {{ font-size: 11px; letter-spacing: .16em; text-transform: uppercase; color: {ORANGE}; font-weight: 700; }}
  .brand-sub {{ font-size: 12px; color: #94A3B8; margin-top: 4px; }}
  .cover h1 {{ font-size: 32px; line-height: 1.2; margin: 36px 0 10px; font-weight: 700; max-width: 16ch; }}
  .cover .lead {{ color: #CBD5E1; font-size: 15px; max-width: 42ch; }}
  .cover-meta {{
    display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 36px;
  }}
  .cm {{ background: rgba(255,255,255,.05); border: 1px solid rgba(255,255,255,.1);
    border-radius: 10px; padding: 12px 14px; }}
  .cm .l {{ font-size: 10px; text-transform: uppercase; letter-spacing: .08em; color: #94A3B8; }}
  .cm .v {{ margin-top: 4px; font-weight: 600; font-size: 13px; }}
  .tlp {{
    display: inline-block; margin-top: 24px; padding: 8px 14px; border-radius: 6px;
    background: rgba(220,38,38,.15); border: 1px solid rgba(248,113,113,.45);
    color: #FCA5A5; font-size: 11px; font-weight: 700; letter-spacing: .04em;
  }}
  .doc-ctrl {{ font-size: 11px; color: #94A3B8; margin-top: 20px; }}
  /* TOC */
  .toc {{ page-break-after: always; }}
  .toc ol {{ padding-left: 1.2em; }}
  .toc li {{ margin: 8px 0; color: var(--soft); }}
  .toc a {{ color: var(--navy); text-decoration: none; font-weight: 500; }}
  .toc a:hover {{ color: var(--teal); }}
  h2 {{
    font-size: 13px; text-transform: uppercase; letter-spacing: .1em;
    color: var(--teal); border-bottom: 2px solid var(--border);
    padding-bottom: 8px; margin: 32px 0 16px;
  }}
  h3 {{ font-size: 14px; margin: 0; font-weight: 600; }}
  h4 {{ font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); margin: 0 0 6px; }}
  .notice {{
    background: #FFF7ED; border-left: 4px solid var(--orange);
    padding: 12px 14px; margin: 0 0 20px; font-size: 12px; color: var(--soft);
  }}
  /* Exec */
  .exec-grid {{ display: grid; grid-template-columns: 140px 1fr; gap: 18px; align-items: start; }}
  .grade-box {{
    background: linear-gradient(160deg, #0F172A, #1E293B); color: #fff;
    border-radius: 14px; padding: 18px 12px; text-align: center;
  }}
  .grade-box .g {{ font-size: 48px; font-weight: 800; color: {ORANGE}; line-height: 1; }}
  .grade-box .s {{ font-size: 11px; color: #94A3B8; margin-top: 6px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 10px; text-align: center; }}
  .kpi .k {{ font-size: 20px; font-weight: 700; color: var(--navy); }}
  .kpi .l {{ font-size: 9px; text-transform: uppercase; color: var(--muted); letter-spacing: .05em; margin-top: 2px; }}
  .exec-text {{ margin-top: 16px; color: var(--soft); text-align: justify; }}
  .bars {{ margin-top: 14px; }}
  .bar-row {{ display: grid; grid-template-columns: 70px 1fr 28px; gap: 8px; align-items: center; margin: 4px 0; font-size: 11px; }}
  .bar-lab {{ text-transform: capitalize; color: var(--muted); }}
  .bar-track {{ height: 8px; background: #E2E8F0; border-radius: 4px; overflow: hidden; }}
  .bar-track i {{ display: block; height: 100%; border-radius: 4px; }}
  .bar-n {{ text-align: right; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; margin: 10px 0 18px; font-size: 11px; }}
  th, td {{ border: 1px solid var(--border); padding: 8px 9px; text-align: left; vertical-align: top; }}
  th {{ background: #F1F5F9; color: var(--muted); text-transform: uppercase; font-size: 9px; letter-spacing: .05em; }}
  tr:nth-child(even) td {{ background: #FCFDFE; }}
  .pill {{
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 9px; font-weight: 700; letter-spacing: .04em;
  }}
  .pill-critical {{ background: #FEE2E2; color: #B91C1C; }}
  .pill-high {{ background: #FFEDD5; color: #C2410C; }}
  .pill-medium {{ background: #FEF9C3; color: #A16207; }}
  .pill-low {{ background: #DBEAFE; color: #1D4ED8; }}
  .pill-info {{ background: #F1F5F9; color: #475569; }}
  .tag {{
    display: inline-block; padding: 2px 7px; border-radius: 4px;
    background: #F1F5F9; border: 1px solid var(--border);
    font-size: 10px; color: var(--soft); margin-left: 4px;
  }}
  .finding {{
    border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px;
    margin-bottom: 14px; page-break-inside: avoid; background: #fff;
  }}
  .fh {{ display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; }}
  .fh-left {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
  .fid {{ color: var(--muted); }}
  .fgrid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 12px; }}
  .lbl {{ font-size: 9px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }}
  .fblock {{ margin-top: 10px; }}
  .fblock p {{ margin: 0; color: var(--soft); }}
  .proof pre, .ev pre {{
    margin: 0; background: #0F172A; color: #E2E8F0; border-radius: 8px;
    padding: 12px 14px; font-size: 10.5px; white-space: pre-wrap; word-break: break-word;
    font-family: 'IBM Plex Mono', monospace;
  }}
  .rem {{ background: #F0FDFA; border-radius: 8px; padding: 10px 12px; border: 1px solid #99F6E4; }}
  .rem p {{ color: #0F766E !important; }}
  .mini-bar {{ height: 6px; background: #E2E8F0; border-radius: 3px; overflow: hidden; min-width: 80px; }}
  .mini-bar i {{ display: block; height: 100%; background: var(--teal); }}
  .ev {{ border-bottom: 1px solid var(--border); padding: 12px 0; }}
  .ev-h {{ margin-bottom: 6px; }}
  .footer-doc {{
    margin-top: 40px; padding-top: 14px; border-top: 1px solid var(--border);
    display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
    font-size: 10px; color: var(--muted);
  }}
  .key-takeaways {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px 18px; }}
  .key-takeaways li {{ margin: 6px 0; color: var(--soft); }}
  /* Logos & signatures */
  .client-logo {{ max-height: 64px; max-width: 180px; object-fit: contain; margin-left: auto; }}
  .cover-brand {{ justify-content: space-between; width: 100%; }}
  .cover-brand-left {{ display: flex; align-items: center; gap: 14px; }}
  .sig-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; margin-top: 18px; }}
  .sig-card {{
    border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px;
    min-height: 160px; background: #fff; page-break-inside: avoid;
  }}
  .sig-role {{ font-size: 10px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); margin-bottom: 20px; }}
  .sig-line {{ border-bottom: 1px solid #94A3B8; min-height: 48px; margin-bottom: 10px; display: flex; align-items: flex-end; }}
  .sig-img {{ max-height: 44px; max-width: 160px; object-fit: contain; }}
  .sig-name {{ font-size: 13px; }}
  .sig-meta {{ font-size: 11px; color: var(--muted); margin-top: 2px; }}
  /* Light theme (print / white) */
  body.theme-light {{ background: #fff; }}
  body.theme-light .wrap {{ box-shadow: none; border: 1px solid #E2E8F0; }}
  body.theme-light .cover {{
    background: #fff; color: #0F172A; border-bottom: 4px solid {ORANGE};
    min-height: auto; padding-bottom: 32px;
  }}
  body.theme-light .brand-txt {{ color: {ORANGE}; }}
  body.theme-light .brand-sub {{ color: #64748B; }}
  body.theme-light .cover h1 {{ color: #0F172A; }}
  body.theme-light .cover .lead {{ color: #475569; }}
  body.theme-light .cm {{ background: #F8FAFC; border-color: #E2E8F0; color: #0F172A; }}
  body.theme-light .cm .l {{ color: #64748B; }}
  body.theme-light .tlp {{
    background: #FEF2F2; border-color: #FECACA; color: #B91C1C;
  }}
  body.theme-light .doc-ctrl {{ color: #64748B; }}
  body.theme-dark {{ background: #0a0d12; }}
  body.theme-dark .wrap {{ background: #0e131b; color: #e8ecf1; }}
  body.theme-dark .pad {{ background: #0e131b; }}
  body.theme-dark h2 {{ color: #2fd9d0; border-color: #232b38; }}
  body.theme-dark th, body.theme-dark td {{ border-color: #232b38; }}
  body.theme-dark th {{ background: #151b25; }}
  body.theme-dark .finding {{ background: #121820; border-color: #232b38; }}
  body.theme-dark .kpi {{ background: #121820; border-color: #232b38; }}
  body.theme-dark .sig-card {{ background: #121820; border-color: #232b38; color: #e8ecf1; }}
  @media print {{
    body {{ background: #fff !important; }}
    .wrap {{ box-shadow: none; }}
    .cover {{ min-height: auto; }}
    a {{ color: inherit; text-decoration: none; }}
    body.theme-cabinet .cover, body.theme-dark .cover {{
      background: #fff !important; color: #0F172A !important; -webkit-print-color-adjust: exact;
    }}
    body.theme-cabinet .cm, body.theme-dark .cm {{
      background: #F8FAFC !important; color: #0F172A !important; border-color: #E2E8F0 !important;
    }}
  }}
</style>
</head>
<body class="theme-{theme}">
<div class="wrap">

<!-- ========== COVER ========== -->
<section class="cover">
  <div>
    <div class="cover-brand">
      <div class="cover-brand-left">
        <div class="logo">PT</div>
        <div>
          <div class="brand-txt">HARMATTAN-PT</div>
          <div class="brand-sub">Penetration Testing · {company}</div>
        </div>
      </div>
      {logo_html}
    </div>
    <h1>Rapport de test d'intrusion</h1>
    <p class="lead">{e_name}<br><span style="font-size:14px;opacity:.85">{e_client}</span></p>
    <div class="cover-meta">
      <div class="cm"><div class="l">Référence document</div><div class="v mono">{escape(doc_id)}</div></div>
      <div class="cm"><div class="l">Classification</div><div class="v">{classification}</div></div>
      <div class="cm"><div class="l">Client</div><div class="v">{e_client}</div></div>
      <div class="cm"><div class="l">Engagement</div><div class="v">{e_name}</div></div>
      <div class="cm"><div class="l">Autorisé par</div><div class="v">{e_op}</div></div>
      <div class="cm"><div class="l">Date d'autorisation</div><div class="v mono">{escape(engagement.get('authorized_at') or '—')}</div></div>
      <div class="cm"><div class="l">Statut engagement</div><div class="v">{escape(engagement.get('status') or '—')}</div></div>
      <div class="cm"><div class="l">Date du rapport</div><div class="v mono">{escape(now_s)}</div></div>
      <div class="cm"><div class="l">Version document</div><div class="v">{escape(opts.get('doc_version') or '1.0')}</div></div>
      <div class="cm"><div class="l">Findings</div><div class="v">{len(findings)} · Grade risque {grade}</div></div>
    </div>
    <div class="tlp">⚠ {classification}</div>
    <div class="doc-ctrl">
      Contrôle documentaire · Version {escape(opts.get('doc_version') or '1.0')} · Thème {escape(theme)} ·
      Cadre : tests autorisés uniquement · Non destiné à la publication publique
    </div>
  </div>
  <div style="font-size:11px;border-top:1px solid rgba(128,128,128,.25);padding-top:16px;margin-top:32px;opacity:.75;">
    © {company} · Usage éthique · Les techniques décrites ne doivent pas être reproduites hors autorisation.
  </div>
</section>

<div class="pad">

<!-- TOC -->
<section class="toc">
  <h2>Sommaire</h2>
  <ol>
    <li><a href="#s1">1. Synthèse à l'attention de la direction</a></li>
    <li><a href="#s2">2. Points clés &amp; recommandations stratégiques</a></li>
    <li><a href="#s3">3. Matrice de risque &amp; top risques</a></li>
    <li><a href="#s4">4. Périmètre (scope) &amp; règles d'engagement</a></li>
    <li><a href="#s5">5. Méthodologie</a></li>
    <li><a href="#s6">6. Findings détaillés</a></li>
    <li><a href="#s7">7. Feuille de route de remédiation</a></li>
    <li><a href="#s8">8. Plan de retest</a></li>
    <li><a href="#s9">9. Annexe — Activités techniques</a></li>
    <li><a href="#s10">10. Annexe — Preuves</a></li>
    <li><a href="#s11">11. Cadre légal &amp; limitations</a></li>
    <li><a href="#s-sign">12. Page de signatures</a></li>
  </ol>
</section>

<div class="notice">
  <strong>Confidentialité.</strong> Ce document contient des informations sur des vulnérabilités
  de systèmes d'information. Toute divulgation non autorisée peut exposer le client à un risque accru.
  Destinataires : direction, RSSI, équipes techniques concernées.
</div>

<!-- 1 EXEC -->
<h2 id="s1">1. Synthèse à l'attention de la direction</h2>
<div class="exec-grid">
  <div class="grade-box">
    <div class="g">{grade}</div>
    <div class="s">Grade de risque<br>{score}/100</div>
  </div>
  <div>
    <div class="kpis">
      <div class="kpi"><div class="k">{sev['critical']}</div><div class="l">Critical</div></div>
      <div class="kpi"><div class="k">{sev['high']}</div><div class="l">High</div></div>
      <div class="kpi"><div class="k">{sev['medium']}</div><div class="l">Medium</div></div>
      <div class="kpi"><div class="k">{sev['low']}</div><div class="l">Low</div></div>
      <div class="kpi"><div class="k">{sev['info']}</div><div class="l">Info</div></div>
      <div class="kpi"><div class="k">{(checklist or {}).get('pct', 0)}%</div><div class="l">Checklist</div></div>
    </div>
    <div class="bars">{sev_bars}</div>
  </div>
</div>
<p class="exec-text">{exec_text}</p>
{f'<p class="muted small"><em>Contexte engagement :</em> {escape((engagement.get("description") or "")[:500])}</p>' if engagement.get("description") else ""}

<!-- 2 KEY -->
<h2 id="s2">2. Points clés &amp; recommandations stratégiques</h2>
<div class="key-takeaways">
  <ul>
    <li>Traiter en <strong>priorité P1</strong> tous les findings Critical et High (SLA 7–14 jours).</li>
    <li>Formaliser un <strong>plan de remédiation</strong> avec responsables et échéances (section 7).</li>
    <li>Organiser un <strong>retest</strong> après corrections majeures (section 8).</li>
    <li>Renforcer le monitoring / détection sur les surfaces exposées identifiées.</li>
    <li>Maintenir le cadre d'autorisation et la segmentation des environnements de test.</li>
  </ul>
</div>

<!-- 3 TOP -->
<h2 id="s3">3. Matrice de risque &amp; top risques</h2>
<table>
  <thead>
    <tr><th>ID</th><th>Sévérité</th><th>CVSS</th><th>Finding</th><th>Cible</th><th>Prio</th><th>Remédiation (extrait)</th></tr>
  </thead>
  <tbody>
    {top_rows or '<tr><td colspan="7">Aucun finding documenté à ce stade.</td></tr>'}
  </tbody>
</table>
<p class="small muted">* CVSS estimé à partir de la sévérité si non renseigné explicitement.</p>

{f'''<h3 style="margin-top:18px;font-size:12px;color:var(--muted);text-transform:uppercase;">Répartition par phase</h3>
<table><thead><tr><th>Phase</th><th>Nb</th><th>Répartition</th></tr></thead>
<tbody>{phase_rows or '<tr><td colspan="3">—</td></tr>'}</tbody></table>''' if phases else ''}

<!-- 4 SCOPE -->
<h2 id="s4">4. Périmètre (scope) &amp; règles d'engagement</h2>
<table>
  <thead><tr><th>Cible</th><th>Type</th><th>In-scope</th><th>Notes</th></tr></thead>
  <tbody>{target_rows or '<tr><td colspan="4">Aucune cible déclarée</td></tr>'}</tbody>
</table>
<ul class="muted small">
  <li>Autorisation : <strong>{e_op}</strong> — {escape(engagement.get('authorized_at') or 'date non renseignée')}</li>
  <li>Statut engagement : {escape(engagement.get('status') or '—')}</li>
  <li>Toute action hors scope est exclue de ce rapport.</li>
</ul>

<!-- 5 METHOD -->
<h2 id="s5">5. Méthodologie</h2>
<p class="muted">Les travaux s'appuient sur un cadre professionnel aligné :</p>
<ul>
  <li><strong>PTES</strong> — Penetration Testing Execution Standard (phases pre → report)</li>
  <li><strong>OWASP WSTG</strong> — tests applicatifs web (manuels + automatisés)</li>
  <li><strong>NIST SP 800-115</strong> — bonnes pratiques de tests techniques</li>
  <li><strong>MITRE ATT&amp;CK</strong> — cartographie des techniques (guides / AD)</li>
</ul>
<p class="muted small">
  Approche : reconnaissance → découverte → énumération → analyse de vulnérabilités →
  validation (non destructive par défaut) → documentation des preuves → reporting.
  Aucune exploitation destructive hors ROE n'est automatisée par la plateforme.
</p>

<!-- 6 FINDINGS -->
<h2 id="s6">6. Findings détaillés</h2>
{finding_cards or '<p class="muted">Aucun finding. Exécutez le pipeline et documentez les observations.</p>'}

<!-- 7 ROADMAP -->
<h2 id="s7">7. Feuille de route de remédiation</h2>
<table>
  <thead><tr><th>Priorité</th><th>Nb</th><th>SLA max</th><th>Échéance indicative</th><th>Exemples</th></tr></thead>
  <tbody>{roadmap_rows or '<tr><td colspan="5">Aucune action — pas de finding</td></tr>'}</tbody>
</table>
<p class="small muted">P1 = immédiat · P2 = court terme · P3 = moyen terme · P4 = hygiène / backlog</p>

<!-- 8 RETEST -->
<h2 id="s8">8. Plan de retest</h2>
<table>
  <thead><tr><th>ID</th><th>Finding</th><th>Sévérité</th><th>Statut actuel</th></tr></thead>
  <tbody>{retest_rows or '<tr><td colspan="4">Aucun finding ouvert critique/high/medium</td></tr>'}</tbody>
</table>
<ol class="muted small">
  <li>Corriger les écarts P1/P2</li>
  <li>Fournir preuves de patch / config</li>
  <li>Retest par l'équipe d'audit</li>
  <li>Mise à jour des statuts (fixed / risk_accepted) et rapport de clôture</li>
  <li>HARMATTAN-PT : snapshot baseline → retest → delta pour le rapport d'écart</li>
</ol>

<!-- 9 ANNEX ACTIVITY -->
<h2 id="s9">9. Annexe — Activités techniques</h2>
<table>
  <thead><tr><th>Module</th><th>Cible</th><th>Horodatage</th></tr></thead>
  <tbody>{results_html or '<tr><td colspan="3">Aucune activité enregistrée</td></tr>'}</tbody>
</table>

<!-- 10 EVIDENCE -->
<h2 id="s10">10. Annexe — Preuves</h2>
{evidence_html or '<p class="muted">Aucune preuve textuelle archivée dans la plateforme.</p>'}

<!-- 11 LEGAL -->
<h2 id="s11">11. Cadre légal &amp; limitations</h2>
<ul class="muted small">
  <li>Tests réalisés uniquement sur périmètre autorisé et pendant la fenêtre convenue.</li>
  <li>Les résultats reflètent un instantané ; le niveau de risque peut évoluer après le test.</li>
  <li>Les scanners automatiques peuvent produire des faux positifs — les findings doivent être validés.</li>
  <li>Ce rapport ne constitue pas une certification de sécurité ni une assurance exhaustivité.</li>
  <li>Classification <strong>TLP:AMBER</strong> : diffusion limitée, pas de publication publique.</li>
</ul>

{sig_html}

<div class="footer-doc">
  <span>{escape(doc_id)} · HARMATTAN-PT v{VERSION} · {company}</span>
  <span>Généré le {escape(now_s)} · Thème {escape(theme)}</span>
  <span>{classification}</span>
</div>

</div><!-- pad -->
</div><!-- wrap -->
</body>
</html>"""


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
def build_json_report(
    engagement: dict,
    targets: list[dict],
    findings: list[dict],
    checklist: dict,
    results: list[dict],
    evidence: Optional[list[dict]] = None,
    options: Optional[dict] = None,
) -> dict:
    opts = _normalize_options(options, engagement)
    sev = _sev_counts(findings)
    score, grade = _risk_score(sev)
    sorted_f = _sort_findings(findings)
    return {
        "meta": {
            "generated": datetime.now().isoformat(timespec="seconds"),
            "tool": "HARMATTAN-PT",
            "version": VERSION,
            "classification": opts["classification"],
            "document_type": "penetration_test_report",
            "grade": grade,
            "risk_score": score,
            "language": "fr",
            "theme": opts["theme"],
            "company": opts["company"],
            "has_logo": bool(opts["logo_data_uri"]),
            "doc_version": opts["doc_version"],
        },
        "signatures": opts["signatures"] if opts["include_signatures"] else [],
        "executive_summary": {
            "narrative": _exec_narrative(
                engagement.get("name") or "Engagement",
                engagement.get("client") or "Client",
                findings, sev, score, grade, checklist or {},
            ).replace("<strong>", "").replace("</strong>", ""),
            "by_severity": sev,
            "total_findings": len(findings),
        },
        "engagement": engagement,
        "targets": targets,
        "findings": [
            {
                **f,
                "ref": _fid(i),
                "severity_normalized": _norm_sev(f.get("severity")),
                "cvss_display": _cvss_display(f),
                "priority": SEV_PRIORITY.get(_norm_sev(f.get("severity")), "P3"),
                "sla_days": SEV_SLA_DAYS.get(_norm_sev(f.get("severity")), 30),
            }
            for i, f in enumerate(sorted_f, 1)
        ],
        "remediation_roadmap": _roadmap(findings),
        "phase_distribution": _phase_dist(findings),
        "checklist": checklist,
        "results": results,
        "evidence": evidence or [],
    }


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------
def build_pdf_report(
    engagement: dict,
    targets: list[dict],
    findings: list[dict],
    checklist: dict,
    results_summary: list[dict],
    evidence: Optional[list[dict]] = None,
    options: Optional[dict] = None,
) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        HRFlowable,
        Image,
        KeepTogether,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    evidence = evidence or []
    opts = _normalize_options(options, engagement)
    sev = _sev_counts(findings)
    score, grade = _risk_score(sev)
    sorted_f = _sort_findings(findings)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    name = engagement.get("name") or "Engagement"
    client = engagement.get("client") or "—"
    doc_id = f"HPT-{datetime.now().strftime('%Y%m%d')}-{(engagement.get('id') or 0):04d}"
    buf = io.BytesIO()
    light = opts["theme"] == "light"

    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=16 * mm, rightMargin=16 * mm,
        topMargin=18 * mm, bottomMargin=16 * mm,
        title=f"Rapport pentest — {name}",
        author=engagement.get("authorized_by") or "NACF",
        subject="Penetration Test Report TLP:AMBER",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Brand", fontSize=8, textColor=colors.HexColor("#C2410C"), fontName="Helvetica-Bold", letterSpacing=1))
    styles.add(ParagraphStyle(name="CoverTitle", fontSize=20, leading=24, fontName="Helvetica-Bold", textColor=colors.HexColor("#0F172A"), spaceAfter=8))
    styles.add(ParagraphStyle(name="CoverSub", fontSize=11, leading=14, textColor=colors.HexColor("#475569"), spaceAfter=12))
    styles.add(ParagraphStyle(name="H2", fontSize=11, leading=14, textColor=colors.HexColor("#0F766E"), fontName="Helvetica-Bold", spaceBefore=14, spaceAfter=8))
    styles.add(ParagraphStyle(name="Body", fontSize=9, leading=12, alignment=TA_JUSTIFY, textColor=colors.HexColor("#334155")))
    styles.add(ParagraphStyle(name="Muted", fontSize=8, leading=10, textColor=colors.HexColor("#64748B")))
    styles.add(ParagraphStyle(name="Cell", fontSize=7.5, leading=9.5, textColor=colors.HexColor("#1E293B")))
    styles.add(ParagraphStyle(name="CellHead", fontSize=7.5, leading=9, fontName="Helvetica-Bold", textColor=colors.HexColor("#475569")))
    styles.add(ParagraphStyle(name="FindingTitle", fontSize=9, leading=11, fontName="Helvetica-Bold", spaceBefore=6, textColor=colors.HexColor("#0F172A")))
    styles.add(ParagraphStyle(name="TLP", fontSize=8, leading=10, fontName="Helvetica-Bold", textColor=colors.HexColor("#B91C1C"), spaceBefore=6, spaceAfter=6))
    styles.add(ParagraphStyle(name="CenterBig", fontSize=36, leading=40, fontName="Helvetica-Bold", alignment=TA_CENTER, textColor=colors.HexColor("#EA580C")))

    story: list = []

    # Cover
    story.append(Paragraph(
        f"HARMATTAN-PT · {escape(opts['company'])} · PENETRATION TESTING",
        styles["Brand"],
    ))
    story.append(Spacer(1, 6))
    # optional client logo
    if opts.get("logo_data_uri") and str(opts["logo_data_uri"]).startswith("data:image"):
        try:
            import base64
            import re as _re
            m = _re.match(r"data:image/([^;]+);base64,(.+)", opts["logo_data_uri"], _re.S)
            if m:
                raw = base64.b64decode(m.group(2)[:400_000])
                img_buf = io.BytesIO(raw)
                im = Image(img_buf, width=40 * mm, height=16 * mm, kind="bound")
                im.hAlign = "RIGHT"
                story.append(im)
                story.append(Spacer(1, 4))
        except Exception:
            pass
    story.append(Paragraph("Rapport de test d'intrusion", styles["CoverTitle"]))
    story.append(Paragraph(f"<b>{escape(name)}</b><br/>{escape(client)}", styles["CoverSub"]))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#F77F00"), spaceAfter=10))
    story.append(Paragraph(escape(opts["classification"]), styles["TLP"]))

    meta_data = [
        [Paragraph("<b>Référence</b>", styles["CellHead"]), Paragraph(escape(doc_id), styles["Cell"])],
        [Paragraph("<b>Client</b>", styles["CellHead"]), Paragraph(escape(client), styles["Cell"])],
        [Paragraph("<b>Autorisé par</b>", styles["CellHead"]), Paragraph(escape(engagement.get("authorized_by") or "—"), styles["Cell"])],
        [Paragraph("<b>Date autorisation</b>", styles["CellHead"]), Paragraph(escape(str(engagement.get("authorized_at") or "—")), styles["Cell"])],
        [Paragraph("<b>Date rapport</b>", styles["CellHead"]), Paragraph(escape(now), styles["Cell"])],
        [Paragraph("<b>Version doc</b>", styles["CellHead"]), Paragraph(escape(opts["doc_version"]), styles["Cell"])],
        [Paragraph("<b>Thème</b>", styles["CellHead"]), Paragraph(escape(opts["theme"]), styles["Cell"])],
        [Paragraph("<b>Plateforme</b>", styles["CellHead"]), Paragraph(f"HARMATTAN-PT v{VERSION}", styles["Cell"])],
        [Paragraph("<b>Findings</b>", styles["CellHead"]), Paragraph(str(len(findings)), styles["Cell"])],
        [Paragraph("<b>Grade risque</b>", styles["CellHead"]), Paragraph(f"{grade} ({score}/100)", styles["Cell"])],
    ]
    mt = Table(meta_data, colWidths=[40 * mm, 120 * mm])
    mt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F8FAFC")),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#E2E8F0")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(mt)
    story.append(PageBreak())

    # Exec
    story.append(Paragraph("1. Synthèse à l'attention de la direction", styles["H2"]))
    kpi = [[
        Paragraph(f"<font size='22' color='#EA580C'><b>{grade}</b></font><br/><font size='7'>{score}/100</font>", styles["Cell"]),
        Paragraph(f"<b>{sev['critical']}</b><br/>Critical", styles["Cell"]),
        Paragraph(f"<b>{sev['high']}</b><br/>High", styles["Cell"]),
        Paragraph(f"<b>{sev['medium']}</b><br/>Medium", styles["Cell"]),
        Paragraph(f"<b>{sev['low']}</b><br/>Low", styles["Cell"]),
        Paragraph(f"<b>{len(findings)}</b><br/>Total", styles["Cell"]),
    ]]
    kt = Table(kpi, colWidths=[28 * mm, 26 * mm, 26 * mm, 26 * mm, 26 * mm, 26 * mm])
    kt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FFF7ED")),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#F77F00")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(kt)
    story.append(Spacer(1, 8))
    narrative = _exec_narrative(name, client, findings, sev, score, grade, checklist or {})
    narrative = narrative.replace("<strong>", "<b>").replace("</strong>", "</b>")
    story.append(Paragraph(narrative, styles["Body"]))

    # Top risks
    story.append(Paragraph("2. Top risques prioritaires", styles["H2"]))
    srows = [[Paragraph(x, styles["CellHead"]) for x in ["ID", "Sev", "CVSS", "Finding", "Prio"]]]
    for i, f in enumerate(sorted_f[:12], 1):
        s = _norm_sev(f.get("severity"))
        srows.append([
            Paragraph(_fid(i), styles["Cell"]),
            Paragraph(s.upper(), styles["Cell"]),
            Paragraph(_cvss_display(f), styles["Cell"]),
            Paragraph(escape((f.get("title") or "")[:70]), styles["Cell"]),
            Paragraph(SEV_PRIORITY.get(s, "P3"), styles["Cell"]),
        ])
    if len(srows) == 1:
        srows.append([Paragraph("Aucun finding", styles["Cell"])] + [Paragraph("", styles["Cell"])] * 4)
    st = Table(srows, colWidths=[18 * mm, 20 * mm, 16 * mm, 95 * mm, 16 * mm])
    st.setStyle(_ts())
    story.append(st)

    # Scope
    story.append(Paragraph("3. Périmètre (scope)", styles["H2"]))
    sc = [[Paragraph(x, styles["CellHead"]) for x in ["Cible", "Type", "In-scope", "Notes"]]]
    for t in targets:
        sc.append([
            Paragraph(escape(t.get("value") or ""), styles["Cell"]),
            Paragraph(escape(t.get("kind") or ""), styles["Cell"]),
            Paragraph("Oui" if t.get("in_scope") else "Non", styles["Cell"]),
            Paragraph(escape((t.get("notes") or "")[:40]), styles["Cell"]),
        ])
    if len(sc) == 1:
        sc.append([Paragraph("—", styles["Cell"])] * 4)
    story.append(Table(sc, colWidths=[55 * mm, 25 * mm, 20 * mm, 60 * mm], style=_ts()))

    # Methodology short
    story.append(Paragraph("4. Méthodologie", styles["H2"]))
    story.append(Paragraph(
        "Cadre PTES / OWASP WSTG / NIST SP 800-115. Approche : recon → scan → enum → "
        "vulnérabilités → validation non destructive → preuves → reporting. "
        f"Checklist méthodologique : {(checklist or {}).get('done', 0)}/{(checklist or {}).get('total', 0)} "
        f"({(checklist or {}).get('pct', 0)}%).",
        styles["Body"],
    ))

    # Findings detailed
    story.append(Paragraph("5. Findings détaillés", styles["H2"]))
    for i, f in enumerate(sorted_f[:45], 1):
        s = _norm_sev(f.get("severity"))
        block = []
        block.append(Paragraph(
            f"<font color='#C2410C'><b>[{s.upper()}]</b></font> "
            f"<font color='#64748B'>{_fid(i)}</font> — <b>{escape(f.get('title') or '')}</b>",
            styles["FindingTitle"],
        ))
        block.append(Paragraph(
            f"Cible: {escape(f.get('target') or '—')} · Phase: {escape(f.get('phase') or '—')} · "
            f"CVSS: {_cvss_display(f)} · Priorité: {SEV_PRIORITY.get(s, 'P3')} · "
            f"SLA: {SEV_SLA_DAYS.get(s, 30)}j · Statut: {escape(f.get('status') or 'open')}",
            styles["Muted"],
        ))
        if f.get("description"):
            block.append(Paragraph(f"<b>Impact :</b> {escape(str(f['description'])[:450])}", styles["Body"]))
        if f.get("evidence"):
            block.append(Paragraph(f"<b>Preuve :</b> {escape(str(f['evidence'])[:350])}", styles["Muted"]))
        if f.get("remediation"):
            block.append(Paragraph(f"<b>Remédiation :</b> {escape(str(f['remediation'])[:350])}", styles["Body"]))
        block.append(Spacer(1, 4))
        story.append(KeepTogether(block))
    if not findings:
        story.append(Paragraph("Aucun finding enregistré.", styles["Muted"]))

    # Roadmap
    story.append(Paragraph("6. Feuille de route de remédiation", styles["H2"]))
    rm = [[Paragraph(x, styles["CellHead"]) for x in ["Priorité", "Nb", "SLA max", "Échéance"]]]
    for r in _roadmap(findings):
        rm.append([
            Paragraph(r["priority"], styles["Cell"]),
            Paragraph(str(r["count"]), styles["Cell"]),
            Paragraph(f"{r['sla_days']} j", styles["Cell"]),
            Paragraph(r["due"], styles["Cell"]),
        ])
    if len(rm) == 1:
        rm.append([Paragraph("—", styles["Cell"])] * 4)
    story.append(Table(rm, colWidths=[30 * mm, 25 * mm, 30 * mm, 75 * mm], style=_ts()))

    # Activities
    story.append(Paragraph("7. Activités techniques (extrait)", styles["H2"]))
    for r in (results_summary or [])[:18]:
        story.append(Paragraph(
            f"• <b>{escape(r.get('module') or '')}</b> — {escape(r.get('target') or '')} "
            f"<font color='#94A3B8'>({escape(r.get('created') or '')})</font>",
            styles["Body"],
        ))

    if evidence:
        story.append(Paragraph("8. Preuves (extrait)", styles["H2"]))
        for e in evidence[:10]:
            story.append(Paragraph(
                f"• <b>{escape(e.get('title') or '')}</b> — {escape((e.get('content') or '')[:200])}",
                styles["Muted"],
            ))

    story.append(Paragraph("9. Cadre légal & limitations", styles["H2"]))
    story.append(Paragraph(
        f"Autorisé par {escape(engagement.get('authorized_by') or '—')} "
        f"le {escape(str(engagement.get('authorized_at') or '—'))}. "
        "Tests sur périmètre autorisé uniquement. Instantané temporel. "
        f"Pas de certification d'exhaustivité. {escape(opts['classification'])}.",
        styles["Body"],
    ))

    # Signature page
    if opts.get("include_signatures"):
        story.append(PageBreak())
        story.append(Paragraph("10. Page de signatures", styles["H2"]))
        story.append(Paragraph(
            "En signant, les parties accusent réception du présent rapport et s'engagent "
            "à traiter les informations selon la classification indiquée.",
            styles["Muted"],
        ))
        story.append(Spacer(1, 14))
        for s in (opts.get("signatures") or [])[:4]:
            story.append(Paragraph(
                f"<b>{escape(s.get('role') or 'Signataire')}</b>",
                styles["FindingTitle"],
            ))
            story.append(Spacer(1, 16))
            story.append(HRFlowable(width="70%", thickness=0.7, color=colors.HexColor("#94A3B8"), spaceAfter=6))
            story.append(Paragraph(
                f"Nom : {escape(s.get('name') or '________________')}",
                styles["Body"],
            ))
            if s.get("title"):
                story.append(Paragraph(escape(s["title"]), styles["Muted"]))
            if s.get("org"):
                story.append(Paragraph(escape(s["org"]), styles["Muted"]))
            story.append(Paragraph("Date : _______________", styles["Muted"]))
            story.append(Spacer(1, 16))

    story.append(Spacer(1, 14))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
    story.append(Paragraph(
        f"{escape(doc_id)} · HARMATTAN-PT v{VERSION} · {escape(opts['company'])} · {escape(now)} · {escape(opts['classification'])}",
        styles["Muted"],
    ))

    def _header_footer(canvas, doc_):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#E2E8F0"))
        canvas.setLineWidth(0.5)
        canvas.line(16 * mm, A4[1] - 12 * mm, A4[0] - 16 * mm, A4[1] - 12 * mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#94A3B8"))
        canvas.drawString(16 * mm, A4[1] - 10 * mm, f"HARMATTAN-PT · {opts['classification'][:40]}")
        canvas.drawRightString(A4[0] - 16 * mm, A4[1] - 10 * mm, (name or "")[:40])
        canvas.line(16 * mm, 12 * mm, A4[0] - 16 * mm, 12 * mm)
        canvas.drawString(16 * mm, 8 * mm, doc_id)
        canvas.drawRightString(A4[0] - 16 * mm, 8 * mm, f"Page {doc_.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    return buf.getvalue()


def _ts():
    from reportlab.lib import colors
    from reportlab.platypus import TableStyle
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
        ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#E2E8F0")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ])


# ---------------------------------------------------------------------------
# DOCX
# ---------------------------------------------------------------------------
def build_docx_report(
    engagement: dict,
    targets: list[dict],
    findings: list[dict],
    checklist: dict,
    results_summary: list[dict],
    evidence: Optional[list[dict]] = None,
    options: Optional[dict] = None,
) -> bytes:
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Inches, Pt, RGBColor

    evidence = evidence or []
    opts = _normalize_options(options, engagement)
    sev = _sev_counts(findings)
    score, grade = _risk_score(sev)
    sorted_f = _sort_findings(findings)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    name = engagement.get("name") or "Engagement"
    client = engagement.get("client") or "—"
    doc_id = f"HPT-{datetime.now().strftime('%Y%m%d')}-{(engagement.get('id') or 0):04d}"

    doc = Document()
    for section in doc.sections:
        section.top_margin = Cm(1.6)
        section.bottom_margin = Cm(1.6)
        section.left_margin = Cm(1.8)
        section.right_margin = Cm(1.8)
        # header
        header = section.header
        hp = header.paragraphs[0]
        hr = hp.add_run(f"HARMATTAN-PT · {doc_id} · TLP:AMBER")
        hr.font.size = Pt(8)
        hr.font.color.rgb = RGBColor(0x94, 0xA3, 0xB8)
        footer = section.footer
        fp = footer.paragraphs[0]
        fr = fp.add_run(f"Confidentiel client · {name[:40]} · v{VERSION}")
        fr.font.size = Pt(8)
        fr.font.color.rgb = RGBColor(0x94, 0xA3, 0xB8)

    # Cover
    p = doc.add_paragraph()
    r = p.add_run("HARMATTAN-PT")
    r.bold = True
    r.font.size = Pt(11)
    r.font.color.rgb = RGBColor(0xC2, 0x41, 0x0C)
    r2 = p.add_run(f"  ·  {opts['company']}  ·  PENETRATION TESTING")
    r2.font.size = Pt(10)
    r2.font.color.rgb = RGBColor(0x64, 0x74, 0x8B)

    # client logo
    if opts.get("logo_data_uri") and str(opts["logo_data_uri"]).startswith("data:image"):
        try:
            import base64
            import re as _re
            from docx.shared import Inches
            m = _re.match(r"data:image/([^;]+);base64,(.+)", opts["logo_data_uri"], _re.S)
            if m:
                raw = base64.b64decode(m.group(2)[:400_000])
                img_buf = io.BytesIO(raw)
                doc.add_picture(img_buf, width=Inches(1.6))
        except Exception:
            pass

    h = doc.add_heading("Rapport de test d'intrusion", level=0)
    for run in h.runs:
        run.font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)

    sub = doc.add_paragraph()
    sr = sub.add_run(f"{name}\n{client}")
    sr.font.size = Pt(14)
    sr.font.color.rgb = RGBColor(0x47, 0x55, 0x69)

    conf = doc.add_paragraph()
    cr = conf.add_run(opts["classification"])
    cr.bold = True
    cr.font.color.rgb = RGBColor(0xB9, 0x1C, 0x1C)
    cr.font.size = Pt(10)

    meta_lines = [
        f"Référence : {doc_id}",
        f"Autorisé par : {engagement.get('authorized_by') or '—'}",
        f"Date autorisation : {engagement.get('authorized_at') or '—'}",
        f"Date du rapport : {now}",
        f"Version document : {opts['doc_version']} · Thème : {opts['theme']}",
        f"Plateforme : HARMATTAN-PT v{VERSION}",
        f"Grade de risque : {grade} ({score}/100)",
        f"Findings : {len(findings)} "
        f"(C:{sev['critical']} H:{sev['high']} M:{sev['medium']} L:{sev['low']} I:{sev['info']})",
    ]
    for line in meta_lines:
        mp = doc.add_paragraph(line)
        for run in mp.runs:
            run.font.size = Pt(10)

    doc.add_page_break()

    # 1 Exec
    doc.add_heading("1. Synthèse à l'attention de la direction", level=1)
    narrative = _exec_narrative(name, client, findings, sev, score, grade, checklist or {})
    narrative = narrative.replace("<strong>", "").replace("</strong>", "")
    doc.add_paragraph(narrative)
    if engagement.get("description"):
        doc.add_paragraph(f"Contexte : {engagement['description'][:500]}")

    # KPI table
    t = doc.add_table(rows=2, cols=6)
    t.style = "Table Grid"
    headers = ["Grade", "Critical", "High", "Medium", "Low", "Total"]
    vals = [grade, str(sev["critical"]), str(sev["high"]), str(sev["medium"]), str(sev["low"]), str(len(findings))]
    for i, htxt in enumerate(headers):
        t.rows[0].cells[i].text = htxt
        _shade(t.rows[0].cells[i], "F1F5F9")
        t.rows[1].cells[i].text = vals[i]

    # 2 Top
    doc.add_heading("2. Top risques prioritaires", level=1)
    tt = doc.add_table(rows=1, cols=5)
    tt.style = "Table Grid"
    for i, htxt in enumerate(["ID", "Sévérité", "CVSS", "Finding", "Prio"]):
        tt.rows[0].cells[i].text = htxt
        _shade(tt.rows[0].cells[i], "F1F5F9")
    for i, f in enumerate(sorted_f[:12], 1):
        s = _norm_sev(f.get("severity"))
        row = tt.add_row().cells
        row[0].text = _fid(i)
        row[1].text = s.upper()
        row[2].text = _cvss_display(f)
        row[3].text = (f.get("title") or "")[:80]
        row[4].text = SEV_PRIORITY.get(s, "P3")

    # 3 Scope
    doc.add_heading("3. Périmètre (scope)", level=1)
    st = doc.add_table(rows=1, cols=4)
    st.style = "Table Grid"
    for i, htxt in enumerate(["Cible", "Type", "In-scope", "Notes"]):
        st.rows[0].cells[i].text = htxt
        _shade(st.rows[0].cells[i], "F1F5F9")
    for tg in targets:
        row = st.add_row().cells
        row[0].text = tg.get("value") or ""
        row[1].text = tg.get("kind") or ""
        row[2].text = "Oui" if tg.get("in_scope") else "Non"
        row[3].text = tg.get("notes") or ""

    # 4 Method
    doc.add_heading("4. Méthodologie", level=1)
    doc.add_paragraph(
        "Cadre : PTES, OWASP WSTG, NIST SP 800-115, MITRE ATT&CK (guides). "
        "Phases : pré-engagement → recon → scanning → énumération → vulnérabilités → "
        "validation → reporting. Exploitation destructive non automatisée hors ROE. "
        f"Checklist : {(checklist or {}).get('pct', 0)}% complétée."
    )

    # 5 Findings
    doc.add_heading("5. Findings détaillés", level=1)
    for i, f in enumerate(sorted_f[:50], 1):
        s = _norm_sev(f.get("severity"))
        p = doc.add_paragraph()
        r = p.add_run(f"[{s.upper()}] {_fid(i)} — {f.get('title') or ''}")
        r.bold = True
        r.font.size = Pt(11)
        r.font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)
        meta = doc.add_paragraph(
            f"Cible: {f.get('target') or '—'} | Phase: {f.get('phase') or '—'} | "
            f"CVSS: {_cvss_display(f)} | Priorité: {SEV_PRIORITY.get(s, 'P3')} | "
            f"SLA: {SEV_SLA_DAYS.get(s, 30)}j | Statut: {f.get('status') or 'open'}"
        )
        for run in meta.runs:
            run.font.size = Pt(9)
            run.font.color.rgb = RGBColor(0x64, 0x74, 0x8B)
        if f.get("description"):
            doc.add_paragraph(f"Description / impact : {f['description'][:600]}")
        if f.get("evidence"):
            doc.add_paragraph(f"Preuve : {str(f['evidence'])[:400]}")
        if f.get("remediation"):
            rp = doc.add_paragraph(f"Remédiation : {f['remediation'][:450]}")
            for run in rp.runs:
                run.font.color.rgb = RGBColor(0x0F, 0x76, 0x6E)

    if not findings:
        doc.add_paragraph("Aucun finding enregistré.")

    # 6 Roadmap
    doc.add_heading("6. Feuille de route de remédiation", level=1)
    rt = doc.add_table(rows=1, cols=4)
    rt.style = "Table Grid"
    for i, htxt in enumerate(["Priorité", "Nombre", "SLA max", "Échéance"]):
        rt.rows[0].cells[i].text = htxt
        _shade(rt.rows[0].cells[i], "F1F5F9")
    for r in _roadmap(findings):
        row = rt.add_row().cells
        row[0].text = r["priority"]
        row[1].text = str(r["count"])
        row[2].text = f"{r['sla_days']} jours"
        row[3].text = r["due"]

    # 7 Retest
    doc.add_heading("7. Plan de retest", level=1)
    doc.add_paragraph(
        "1) Corriger les écarts P1/P2  2) Fournir preuves de patch  "
        "3) Retest audit  4) Mettre à jour les statuts et regénérer le rapport."
    )
    open_f = [
        f for f in sorted_f
        if (f.get("status") or "open") in ("open", "confirmed", "retest", "retesting")
        and _norm_sev(f.get("severity")) in ("critical", "high", "medium")
    ]
    if open_f:
        for i, f in enumerate(open_f[:15], 1):
            doc.add_paragraph(
                f"{_fid(i)} [{_norm_sev(f.get('severity')).upper()}] {f.get('title') or ''}",
                style="List Bullet",
            )

    # 8 Activities
    doc.add_heading("8. Annexe — Activités techniques", level=1)
    for rsum in (results_summary or [])[:30]:
        doc.add_paragraph(
            f"{rsum.get('module')} — {rsum.get('target') or ''} ({rsum.get('created') or ''})",
            style="List Bullet",
        )

    if evidence:
        doc.add_heading("9. Annexe — Preuves", level=1)
        for e in evidence[:20]:
            doc.add_paragraph(f"{e.get('title')} ({e.get('kind') or 'note'})", style="List Bullet")
            if e.get("content"):
                doc.add_paragraph(str(e["content"])[:500])

    doc.add_heading("10. Cadre légal & limitations", level=1)
    doc.add_paragraph(
        f"Autorisé par {engagement.get('authorized_by') or '—'} "
        f"le {engagement.get('authorized_at') or '—'}. "
        "Tests limités au scope autorisé. Résultats valables à la date du test. "
        f"Ce document n'est pas une certification de sécurité. {opts['classification']}."
    )

    if opts.get("include_signatures"):
        doc.add_page_break()
        doc.add_heading("11. Page de signatures", level=1)
        doc.add_paragraph(
            "En signant, les parties accusent réception du présent rapport et s'engagent "
            "à traiter les informations selon la classification indiquée."
        )
        for s in (opts.get("signatures") or [])[:4]:
            sp = doc.add_paragraph()
            sr = sp.add_run(s.get("role") or "Signataire")
            sr.bold = True
            doc.add_paragraph("Signature : ________________________________")
            doc.add_paragraph(f"Nom : {s.get('name') or '________________'}")
            if s.get("title"):
                doc.add_paragraph(f"Fonction : {s['title']}")
            if s.get("org"):
                doc.add_paragraph(f"Organisation : {s['org']}")
            doc.add_paragraph("Date : _______________")
            doc.add_paragraph("")

    foot = doc.add_paragraph()
    fr = foot.add_run(
        f"{doc_id} · HARMATTAN-PT v{VERSION} · {opts['company']} · {now} · {opts['classification']}"
    )
    fr.font.size = Pt(8)
    fr.font.color.rgb = RGBColor(0x94, 0xA3, 0xB8)

    bio = io.BytesIO()
    doc.save(bio)
    return bio.getvalue()


def _shade(cell, hex_color: str) -> None:
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn

    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), hex_color)
    shd.set(qn("w:val"), "clear")
    tc_pr.append(shd)


def auto_findings_from_results(payload: Any, module: str) -> list[dict]:
    if not isinstance(payload, dict):
        return []
    raw = payload.get("findings") or []
    out = []
    for f in raw:
        if not isinstance(f, dict) or not f.get("title"):
            continue
        sev = _norm_sev(f.get("severity"))
        out.append({
            "title": f.get("title") or f"Finding {module}",
            "severity": sev if sev in SEV_CVSS else "info",
            "phase": f.get("phase") or module,
            "target": f.get("target") or payload.get("url") or payload.get("target") or "",
            "description": f.get("description") or "",
            "remediation": f.get("remediation") or "",
            "evidence": f.get("evidence") or "",
            "cvss": f.get("cvss") if f.get("cvss") is not None else SEV_CVSS.get(sev),
        })
    return out
