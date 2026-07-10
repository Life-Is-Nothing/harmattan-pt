"""Export engagement as ZIP backup."""
from __future__ import annotations

import json
import zipfile
from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import Any


def build_engagement_zip(
    eng: dict,
    targets: list,
    findings: list,
    checklist: list,
    results: list,
    evidence: list,
    snapshots: list | None = None,
    evidence_files_dir: Path | None = None,
) -> bytes:
    buf = BytesIO()
    meta = {
        "exported_at": datetime.now().isoformat(timespec="seconds"),
        "tool": "HARMATTAN-PT",
        "engagement_id": eng.get("id"),
        "name": eng.get("name"),
    }
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("meta.json", json.dumps(meta, indent=2, ensure_ascii=False))
        zf.writestr("engagement.json", json.dumps(eng, indent=2, ensure_ascii=False, default=str))
        zf.writestr("targets.json", json.dumps(targets, indent=2, ensure_ascii=False, default=str))
        zf.writestr("findings.json", json.dumps(findings, indent=2, ensure_ascii=False, default=str))
        zf.writestr("checklist.json", json.dumps(checklist, indent=2, ensure_ascii=False, default=str))
        # results payloads can be large — keep summaries
        slim = []
        for r in results[:100]:
            slim.append({
                "id": r.get("id"),
                "module": r.get("module"),
                "target": r.get("target"),
                "created": r.get("created"),
            })
        zf.writestr("results_index.json", json.dumps(slim, indent=2, ensure_ascii=False))
        zf.writestr("evidence.json", json.dumps(evidence, indent=2, ensure_ascii=False, default=str))
        if snapshots:
            zf.writestr("snapshots.json", json.dumps(snapshots, indent=2, ensure_ascii=False, default=str))
        # binary evidence files
        if evidence_files_dir and evidence_files_dir.is_dir():
            for p in evidence_files_dir.rglob("*"):
                if p.is_file() and p.stat().st_size < 8_000_000:
                    arc = f"files/{p.relative_to(evidence_files_dir)}"
                    zf.write(p, arcname=arc)
    return buf.getvalue()
