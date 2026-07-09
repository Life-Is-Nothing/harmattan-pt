"""
HARMATTAN-PT — Professional multi-format pentest reports (HTML / PDF / DOCX).
"""
from __future__ import annotations

import io
from datetime import datetime
from html import escape
from typing import Any, Optional

from core.config import VERSION

ORANGE = "F77F00"
CYAN = "2FD9D0"


def _sev_counts(findings: list[dict]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        s = (f.get("severity") or "info").lower()
        s = {"critique": "critical", "haute": "high", "moyenne": "medium", "faible": "low"}.get(s, s)
        counts[s] = counts.get(s, 0) + 1
    return counts


def _risk_score(sev_counts: dict) -> tuple[int, str]:
    score = (
        sev_counts.get("critical", 0) * 25
        + sev_counts.get("high", 0) * 12
        + sev_counts.get("medium", 0) * 5
        + sev_counts.get("low", 0) * 2
    )
    score = min(100, score)
    grade = "A" if score < 15 else "B" if score < 30 else "C" if score < 50 else "D" if score < 70 else "F"
    return score, grade


def build_html_report(
    engagement: dict,
    targets: list[dict],
    findings: list[dict],
    checklist: dict,
    results_summary: list[dict],
    evidence: Optional[list[dict]] = None,
) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    name = escape(engagement.get("name") or "Engagement")
    client = escape(engagement.get("client") or "—")
    operator = escape(engagement.get("authorized_by") or "NACF")
    sev_counts = _sev_counts(findings)
    score, grade = _risk_score(sev_counts)
    evidence = evidence or []

    finding_cards = ""
    for i, f in enumerate(findings, 1):
        sev = escape(f.get("severity") or "info")
        finding_cards += f"""
        <div class="finding">
          <div class="finding-head">
            <span class="sev sev-{sev}">[{sev.upper()}]</span>
            <span class="fid">F-{i:03d}</span>
            <strong>{escape(f.get('title',''))}</strong>
          </div>
          <div class="finding-meta">
            Cible: <code>{escape(f.get('target') or '—')}</code> ·
            Phase: {escape(f.get('phase') or '—')} ·
            Status: {escape(f.get('status') or 'open')}
            {f" · CVSS: {f.get('cvss')}" if f.get('cvss') is not None else ""}
          </div>
          <p><b>Description</b> — {escape(f.get('description') or '—')}</p>
          <p><b>Preuve</b> — {escape((f.get('evidence') or '—')[:500])}</p>
          <p class="rem"><b>Remédiation</b> — {escape(f.get('remediation') or 'À définir avec le client')}</p>
        </div>"""

    target_rows = "".join(
        f"<tr><td>{escape(t.get('value',''))}</td><td>{escape(t.get('kind',''))}</td>"
        f"<td>{'oui' if t.get('in_scope') else 'non'}</td><td>{escape(t.get('notes') or '')}</td></tr>"
        for t in targets
    )
    results_html = "".join(
        f"<li><b>{escape(r.get('module',''))}</b> — {escape(r.get('target') or '')} "
        f"<span class='meta'>{escape(r.get('created',''))}</span></li>"
        for r in results_summary[:25]
    )
    evidence_html = "".join(
        f"<div class='ev'><b>{escape(e.get('title',''))}</b> "
        f"<span class='meta'>{escape(e.get('kind') or '')} · {escape(e.get('created') or '')}</span>"
        f"<pre>{escape((e.get('content') or '')[:800])}</pre></div>"
        for e in evidence[:20]
    )

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<title>HARMATTAN-PT — Rapport Pentest — {name}</title>
<style>
  @page {{ size: A4; margin: 16mm; }}
  :root {{
    --orange: #f77f00; --cyan: #2fd9d0; --bg: #0a0d12; --panel: #121820;
    --border: #232b38; --text: #e8ecf1; --muted: #8b96a8; --red: #ef4444; --green: #12a150;
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); margin: 0; font-size: 13px; line-height: 1.55; }}
  .page {{ max-width: 1000px; margin: 0 auto; padding: 28px 24px 60px; }}
  .cover {{
    border: 1px solid var(--border); border-radius: 14px; padding: 36px 32px;
    background: linear-gradient(150deg, #10151d, #0a0d12 55%, #1a0a00);
    margin-bottom: 24px;
  }}
  .brand {{ color: var(--orange); font-weight: 800; letter-spacing: .14em; font-size: 11px; text-transform: uppercase; }}
  h1 {{ font-size: 26px; margin: 10px 0 6px; }}
  .subtitle {{ color: var(--muted); margin-bottom: 18px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit,minmax(150px,1fr)); gap: 8px; }}
  .meta-item {{ background: rgba(0,0,0,.28); border: 1px solid var(--border); border-radius: 8px; padding: 10px; }}
  .meta-item .l {{ font-size: 10px; color: var(--muted); text-transform: uppercase; letter-spacing: .07em; }}
  .meta-item .v {{ margin-top: 3px; font-family: ui-monospace, monospace; font-size: 12px; }}
  .classify {{ margin-top: 16px; display: inline-block; padding: 6px 12px; border-radius: 6px; background: rgba(239,68,68,.12); border: 1px solid rgba(239,68,68,.35); color: #ff8a8a; font-size: 11px; font-weight: 700; }}
  h2 {{ color: var(--cyan); font-size: 14px; text-transform: uppercase; letter-spacing: .1em; border-bottom: 1px solid var(--border); padding-bottom: 8px; margin: 30px 0 12px; }}
  .exec {{ display: grid; grid-template-columns: 130px 1fr; gap: 14px; background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }}
  .grade {{ font-size: 56px; font-weight: 800; color: var(--orange); text-align: center; line-height: 1; }}
  .grade small {{ display: block; font-size: 11px; color: var(--muted); font-weight: 500; margin-top: 6px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit,minmax(90px,1fr)); gap: 8px; }}
  .kpi {{ background: #0a0d12; border: 1px solid var(--border); border-radius: 8px; padding: 10px; text-align: center; }}
  .kpi .k {{ font-size: 20px; font-weight: 700; color: var(--orange); }}
  .kpi .l {{ font-size: 9px; color: var(--muted); text-transform: uppercase; margin-top: 3px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 10px 0 16px; font-size: 12px; }}
  th, td {{ border: 1px solid var(--border); padding: 7px 9px; text-align: left; vertical-align: top; }}
  th {{ background: #151b25; color: var(--muted); text-transform: uppercase; font-size: 10px; }}
  .finding {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; margin-bottom: 12px; }}
  .finding-head {{ margin-bottom: 6px; }}
  .finding-meta {{ font-size: 11px; color: var(--muted); margin-bottom: 8px; }}
  .finding p {{ margin: 6px 0; color: #c8d0dc; }}
  .rem {{ color: #9fd; }}
  .sev {{ font-weight: 800; font-size: 11px; margin-right: 8px; }}
  .sev-critical {{ color: var(--red); }} .sev-high {{ color: var(--orange); }}
  .sev-medium {{ color: var(--cyan); }} .sev-low, .sev-info {{ color: var(--muted); }}
  .fid {{ color: var(--muted); font-family: monospace; margin-right: 8px; font-size: 11px; }}
  .warn {{ background: rgba(247,127,0,.08); border-left: 3px solid var(--orange); padding: 12px 14px; margin: 12px 0; color: var(--muted); font-size: 12px; }}
  .meta {{ color: var(--muted); }}
  code {{ font-family: ui-monospace, monospace; color: var(--cyan); font-size: 11px; }}
  ul {{ color: var(--muted); line-height: 1.7; }}
  .ev {{ border-bottom: 1px solid var(--border); padding: 10px 0; }}
  .ev pre {{ background: #0a0d12; border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-size: 11px; white-space: pre-wrap; color: var(--muted); }}
  .footer {{ margin-top: 36px; padding-top: 14px; border-top: 1px solid var(--border); color: var(--muted); font-size: 11px; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }}
  @media print {{
    body {{ background: #fff; color: #111; }}
    .cover {{ background: #f4f4f4; }}
    h2 {{ color: #0a6; }}
    .finding {{ background: #fafafa; border-color: #ddd; }}
    .finding p {{ color: #333; }}
    th {{ background: #eee; color: #444; }}
  }}
</style>
</head>
<body>
<div class="page">
  <section class="cover">
    <div class="brand">⬡ HARMATTAN-PT · Full-Spectrum Penetration Testing</div>
    <h1>Rapport de test d'intrusion</h1>
    <p class="subtitle">{name} — Livrable technique & exécutif</p>
    <div class="meta-grid">
      <div class="meta-item"><div class="l">Client</div><div class="v">{client}</div></div>
      <div class="meta-item"><div class="l">Engagement</div><div class="v">{name}</div></div>
      <div class="meta-item"><div class="l">Autorisé par</div><div class="v">{operator}</div></div>
      <div class="meta-item"><div class="l">Date autorisation</div><div class="v">{escape(engagement.get('authorized_at') or '—')}</div></div>
      <div class="meta-item"><div class="l">Statut</div><div class="v">{escape(engagement.get('status') or '')}</div></div>
      <div class="meta-item"><div class="l">Généré le</div><div class="v">{escape(now)}</div></div>
      <div class="meta-item"><div class="l">Plateforme</div><div class="v">HARMATTAN-PT v{VERSION}</div></div>
      <div class="meta-item"><div class="l">Findings</div><div class="v">{len(findings)}</div></div>
    </div>
    <div class="classify">TLP:AMBER — CONFIDENTIEL CLIENT</div>
  </section>

  <div class="warn">
    Document strictement confidentiel. Les tests ont été réalisés dans le cadre d'une autorisation formelle.
    Toute exploitation hors scope ou redistribution non autorisée est interdite.
  </div>

  <h2>1. Synthèse exécutive</h2>
  <div class="exec">
    <div class="grade">{grade}<small>Grade · {score}/100</small></div>
    <div class="kpis">
      <div class="kpi"><div class="k">{sev_counts['critical']}</div><div class="l">Critical</div></div>
      <div class="kpi"><div class="k">{sev_counts['high']}</div><div class="l">High</div></div>
      <div class="kpi"><div class="k">{sev_counts['medium']}</div><div class="l">Medium</div></div>
      <div class="kpi"><div class="k">{sev_counts['low']}</div><div class="l">Low</div></div>
      <div class="kpi"><div class="k">{sev_counts['info']}</div><div class="l">Info</div></div>
      <div class="kpi"><div class="k">{checklist.get('pct', 0)}%</div><div class="l">Checklist</div></div>
    </div>
  </div>
  <p class="meta" style="margin-top:12px;">
    {len(findings)} finding(s) documenté(s). Progression méthodologique :
    {checklist.get('done', 0)}/{checklist.get('total', 0)} items ({checklist.get('pct', 0)}%).
    {escape((engagement.get('description') or '')[:400])}
  </p>

  <h2>2. Scope (cibles in-scope)</h2>
  <table>
    <thead><tr><th>Cible</th><th>Type</th><th>In-scope</th><th>Notes</th></tr></thead>
    <tbody>{target_rows or '<tr><td colspan="4">Aucune cible</td></tr>'}</tbody>
  </table>

  <h2>3. Findings détaillés</h2>
  {finding_cards or '<p class="meta">Aucun finding enregistré.</p>'}

  <h2>4. Activités techniques</h2>
  <ul>{results_html or '<li class="meta">Aucune activité module</li>'}</ul>

  <h2>5. Preuves / Evidence</h2>
  {evidence_html or '<p class="meta">Aucune preuve textuelle enregistrée.</p>'}

  <h2>6. Cadre légal & méthodologie</h2>
  <ul>
    <li>Autorisation: {escape(engagement.get('authorized_by') or '—')} le {escape(engagement.get('authorized_at') or '—')}</li>
    <li>Frameworks: PTES, OWASP WSTG, MITRE ATT&CK mapping (guides)</li>
    <li>Modules: recon, scan, enum, vuln/CVE, web, AD, creds, wireless, exploit research</li>
    <li>Pas d'exploitation destructive non documentée dans le ROE</li>
  </ul>

  <h2>7. Prochaines étapes recommandées</h2>
  <ul>
    <li>Traiter en priorité les findings Critical / High</li>
    <li>Planifier un retest après remédiation</li>
    <li>Renforcer monitoring (SOC) sur les surfaces exposées</li>
    <li>Mettre à jour la checklist de hardening interne</li>
  </ul>

  <div class="footer">
    <span>HARMATTAN-PT v{VERSION} · NACF · {escape(now)}</span>
    <span>TLP:AMBER — Ne pas diffuser hors client</span>
  </div>
</div>
</body>
</html>"""


def build_json_report(
    engagement: dict,
    targets: list[dict],
    findings: list[dict],
    checklist: dict,
    results: list[dict],
    evidence: Optional[list[dict]] = None,
) -> dict:
    sev = _sev_counts(findings)
    score, grade = _risk_score(sev)
    return {
        "meta": {
            "generated": datetime.now().isoformat(timespec="seconds"),
            "tool": "HARMATTAN-PT",
            "version": VERSION,
            "classification": "TLP:AMBER",
            "grade": grade,
            "risk_score": score,
        },
        "engagement": engagement,
        "targets": targets,
        "findings": findings,
        "findings_summary": {"total": len(findings), "by_severity": sev},
        "checklist": checklist,
        "results": results,
        "evidence": evidence or [],
    }


def build_pdf_report(
    engagement: dict,
    targets: list[dict],
    findings: list[dict],
    checklist: dict,
    results_summary: list[dict],
    evidence: Optional[list[dict]] = None,
) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        HRFlowable,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    sev_counts = _sev_counts(findings)
    score, grade = _risk_score(sev_counts)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    name = engagement.get("name") or "Engagement"
    client = engagement.get("client") or "—"
    buf = io.BytesIO()

    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=15 * mm, rightMargin=15 * mm,
        topMargin=14 * mm, bottomMargin=14 * mm,
        title=f"HARMATTAN-PT — {name}",
        author=engagement.get("authorized_by") or "NACF",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Brand", fontSize=9, textColor=colors.HexColor("#c45c00"), fontName="Helvetica-Bold"))
    styles.add(ParagraphStyle(name="CoverTitle", fontSize=18, leading=22, fontName="Helvetica-Bold", spaceAfter=6))
    styles.add(ParagraphStyle(name="H2", fontSize=11, leading=14, textColor=colors.HexColor("#0d7377"), fontName="Helvetica-Bold", spaceBefore=12, spaceAfter=6))
    styles.add(ParagraphStyle(name="Body", fontSize=9, leading=12, alignment=TA_JUSTIFY))
    styles.add(ParagraphStyle(name="Muted", fontSize=8, leading=10, textColor=colors.HexColor("#666666")))
    styles.add(ParagraphStyle(name="Cell", fontSize=7.5, leading=9))
    styles.add(ParagraphStyle(name="CellHead", fontSize=7.5, leading=9, fontName="Helvetica-Bold", textColor=colors.HexColor("#444")))
    styles.add(ParagraphStyle(name="FindingTitle", fontSize=9, leading=11, fontName="Helvetica-Bold", spaceBefore=8))

    story = []
    story.append(Paragraph("⬡ HARMATTAN-PT · PENETRATION TESTING REPORT", styles["Brand"]))
    story.append(Paragraph(f"Rapport de test d'intrusion — {escape(name)}", styles["CoverTitle"]))
    story.append(Paragraph(
        f"<b>Client:</b> {escape(client)} &nbsp;|&nbsp; "
        f"<b>Autorisé par:</b> {escape(engagement.get('authorized_by') or '—')} &nbsp;|&nbsp; "
        f"<b>Date:</b> {escape(now)} &nbsp;|&nbsp; v{VERSION}",
        styles["Muted"],
    ))
    story.append(Spacer(1, 4))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#f77f00"), spaceAfter=8))
    story.append(Paragraph("<b>TLP:AMBER — CONFIDENTIEL CLIENT</b>", styles["Muted"]))
    story.append(Spacer(1, 8))

    # KPI
    story.append(Paragraph("1. Synthèse exécutive", styles["H2"]))
    kpi = [[
        Paragraph(f"<font size='24' color='#c45c00'><b>{grade}</b></font><br/><font size='7'>{score}/100</font>", styles["Cell"]),
        Paragraph(f"<b>{sev_counts['critical']}</b><br/>Critical", styles["Cell"]),
        Paragraph(f"<b>{sev_counts['high']}</b><br/>High", styles["Cell"]),
        Paragraph(f"<b>{sev_counts['medium']}</b><br/>Medium", styles["Cell"]),
        Paragraph(f"<b>{sev_counts['low']}</b><br/>Low", styles["Cell"]),
        Paragraph(f"<b>{len(findings)}</b><br/>Total", styles["Cell"]),
    ]]
    kt = Table(kpi, colWidths=[28 * mm, 26 * mm, 26 * mm, 26 * mm, 26 * mm, 26 * mm])
    kt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fff8f0")),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#f77f00")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(kt)
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        f"{len(findings)} finding(s). Checklist méthodologique: "
        f"{checklist.get('done', 0)}/{checklist.get('total', 0)} ({checklist.get('pct', 0)}%). "
        f"{escape((engagement.get('description') or '')[:350])}",
        styles["Body"],
    ))

    # Scope
    story.append(Paragraph("2. Scope", styles["H2"]))
    srows = [[Paragraph(x, styles["CellHead"]) for x in ["Cible", "Type", "In-scope", "Notes"]]]
    for t in targets:
        srows.append([
            Paragraph(escape(t.get("value") or ""), styles["Cell"]),
            Paragraph(escape(t.get("kind") or ""), styles["Cell"]),
            Paragraph("oui" if t.get("in_scope") else "non", styles["Cell"]),
            Paragraph(escape((t.get("notes") or "")[:40]), styles["Cell"]),
        ])
    if len(srows) == 1:
        srows.append([Paragraph("—", styles["Cell"])] * 4)
    st = Table(srows, colWidths=[55 * mm, 25 * mm, 20 * mm, 60 * mm])
    st.setStyle(_ts())
    story.append(st)

    # Findings
    story.append(Paragraph("3. Findings", styles["H2"]))
    for i, f in enumerate(findings[:40], 1):
        sev = (f.get("severity") or "info").upper()
        story.append(Paragraph(
            f"<font color='#c45c00'><b>[{sev}]</b></font> "
            f"<font color='#666'>F-{i:03d}</font> — <b>{escape(f.get('title') or '')}</b>",
            styles["FindingTitle"],
        ))
        story.append(Paragraph(
            f"Cible: {escape(f.get('target') or '—')} · Phase: {escape(f.get('phase') or '—')}"
            + (f" · CVSS: {f.get('cvss')}" if f.get("cvss") is not None else ""),
            styles["Muted"],
        ))
        if f.get("description"):
            story.append(Paragraph(escape(f["description"][:400]), styles["Body"]))
        if f.get("remediation"):
            story.append(Paragraph(f"<b>Remédiation:</b> {escape(str(f['remediation'])[:300])}", styles["Body"]))

    if not findings:
        story.append(Paragraph("Aucun finding.", styles["Muted"]))

    # Activity
    story.append(Paragraph("4. Activités techniques", styles["H2"]))
    for r in results_summary[:20]:
        story.append(Paragraph(
            f"• <b>{escape(r.get('module') or '')}</b> — {escape(r.get('target') or '')} "
            f"({escape(r.get('created') or '')})",
            styles["Body"],
        ))

    story.append(Paragraph("5. Cadre légal", styles["H2"]))
    story.append(Paragraph(
        f"Autorisé par {escape(engagement.get('authorized_by') or '—')} "
        f"le {escape(engagement.get('authorized_at') or '—')}. "
        "Tests réalisés selon ROE. Document TLP:AMBER.",
        styles["Body"],
    ))
    story.append(Spacer(1, 12))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#ccc"), spaceAfter=4))
    story.append(Paragraph(f"HARMATTAN-PT v{VERSION} · NACF · {escape(now)} · Confidentiel", styles["Muted"]))

    def _footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#888"))
        canvas.drawString(15 * mm, 9 * mm, "HARMATTAN-PT — TLP:AMBER")
        canvas.drawRightString(A4[0] - 15 * mm, 9 * mm, f"Page {doc_.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()


def _ts():
    from reportlab.lib import colors
    from reportlab.platypus import TableStyle
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
        ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#bbbbbb")),
        ("INNERGRID", (0, 0), (-1, -1), 0.2, colors.HexColor("#dddddd")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fafafa")]),
    ])


def build_docx_report(
    engagement: dict,
    targets: list[dict],
    findings: list[dict],
    checklist: dict,
    results_summary: list[dict],
    evidence: Optional[list[dict]] = None,
) -> bytes:
    from docx import Document
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor

    sev_counts = _sev_counts(findings)
    score, grade = _risk_score(sev_counts)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    name = engagement.get("name") or "Engagement"
    evidence = evidence or []

    doc = Document()
    for section in doc.sections:
        section.top_margin = Cm(1.5)
        section.bottom_margin = Cm(1.5)
        section.left_margin = Cm(1.8)
        section.right_margin = Cm(1.8)

    b = doc.add_paragraph()
    r = b.add_run("⬡ HARMATTAN-PT · PENETRATION TESTING")
    r.bold = True
    r.font.size = Pt(10)
    r.font.color.rgb = RGBColor(0xC4, 0x5C, 0x00)

    doc.add_heading(f"Rapport de test d'intrusion — {name}", level=0)
    meta = doc.add_paragraph()
    meta.add_run(
        f"Client: {engagement.get('client') or '—'}  |  "
        f"Autorisé par: {engagement.get('authorized_by') or '—'}  |  "
        f"Date: {now}  |  v{VERSION}"
    ).font.size = Pt(9)

    conf = doc.add_paragraph()
    cr = conf.add_run("TLP:AMBER — CONFIDENTIEL CLIENT")
    cr.bold = True
    cr.font.color.rgb = RGBColor(0xB0, 0x30, 0x30)
    cr.font.size = Pt(9)

    doc.add_heading("1. Synthèse exécutive", level=1)
    doc.add_paragraph(
        f"Grade {grade} ({score}/100). "
        f"Critical: {sev_counts['critical']}, High: {sev_counts['high']}, "
        f"Medium: {sev_counts['medium']}, Low: {sev_counts['low']}, Info: {sev_counts['info']}. "
        f"Total findings: {len(findings)}. Checklist: {checklist.get('pct', 0)}%."
    )
    if engagement.get("description"):
        doc.add_paragraph(engagement["description"][:600])

    doc.add_heading("2. Scope", level=1)
    t = doc.add_table(rows=1, cols=4)
    t.style = "Table Grid"
    for i, h in enumerate(["Cible", "Type", "In-scope", "Notes"]):
        t.rows[0].cells[i].text = h
        _shade(t.rows[0].cells[i], "EEEEEE")
    for tg in targets:
        row = t.add_row().cells
        row[0].text = tg.get("value") or ""
        row[1].text = tg.get("kind") or ""
        row[2].text = "oui" if tg.get("in_scope") else "non"
        row[3].text = tg.get("notes") or ""

    doc.add_heading("3. Findings", level=1)
    for i, f in enumerate(findings[:50], 1):
        p = doc.add_paragraph()
        r = p.add_run(f"[{(f.get('severity') or 'info').upper()}] F-{i:03d} — {f.get('title') or ''}")
        r.bold = True
        r.font.size = Pt(10)
        doc.add_paragraph(
            f"Cible: {f.get('target') or '—'} | Phase: {f.get('phase') or '—'}"
            + (f" | CVSS: {f.get('cvss')}" if f.get("cvss") is not None else "")
        )
        if f.get("description"):
            doc.add_paragraph(f"Description: {f['description'][:500]}")
        if f.get("remediation"):
            doc.add_paragraph(f"Remédiation: {f['remediation'][:400]}")
        if f.get("evidence"):
            doc.add_paragraph(f"Preuve: {str(f['evidence'])[:300]}")

    if not findings:
        doc.add_paragraph("Aucun finding.")

    doc.add_heading("4. Activités techniques", level=1)
    for rsum in results_summary[:25]:
        doc.add_paragraph(
            f"{rsum.get('module')} — {rsum.get('target') or ''} ({rsum.get('created') or ''})",
            style="List Bullet",
        )

    if evidence:
        doc.add_heading("5. Preuves", level=1)
        for e in evidence[:15]:
            doc.add_paragraph(f"{e.get('title')} ({e.get('kind')})", style="List Bullet")
            if e.get("content"):
                doc.add_paragraph(str(e["content"])[:500])

    doc.add_heading("6. Cadre légal", level=1)
    doc.add_paragraph(
        f"Autorisé par {engagement.get('authorized_by') or '—'} "
        f"le {engagement.get('authorized_at') or '—'}. Document TLP:AMBER."
    )

    foot = doc.add_paragraph()
    fr = foot.add_run(f"HARMATTAN-PT v{VERSION} · NACF · {now} · Confidentiel")
    fr.font.size = Pt(8)
    fr.font.color.rgb = RGBColor(0x88, 0x88, 0x88)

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
        sev = (f.get("severity") or "info").lower()
        sev = {"critique": "critical", "haute": "high", "moyenne": "medium", "faible": "low"}.get(sev, sev)
        out.append({
            "title": f.get("title") or f"Finding {module}",
            "severity": sev if sev in ("critical", "high", "medium", "low", "info") else "info",
            "phase": f.get("phase") or module,
            "target": f.get("target") or payload.get("url") or payload.get("target") or "",
            "description": f.get("description") or "",
            "remediation": f.get("remediation") or "",
            "evidence": f.get("evidence") or "",
            "cvss": f.get("cvss") or f.get("score"),
        })
    if module == "nmap":
        for h in payload.get("hosts") or []:
            for p in h.get("ports") or []:
                if p.get("state") != "open":
                    continue
                port = int(p.get("port") or 0)
                if port in (23, 445, 3389, 5900, 6379, 27017):
                    out.append({
                        "title": f"Port sensible ouvert {port}/{p.get('protocol')} sur {h.get('ip')}",
                        "severity": "critical" if port in (23, 445, 3389, 5900) else "high",
                        "phase": "scanning",
                        "target": h.get("ip"),
                        "description": f"Service: {p.get('service')} {p.get('product')} {p.get('version')}",
                        "remediation": "Restreindre l'exposition réseau et durcir le service.",
                    })
    return out
