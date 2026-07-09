"""Nuclei wrapper (optional binary)."""
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime
from typing import Callable, Optional

from core.validation import ValidationError, validate_target, validate_url


def nuclei_available() -> bool:
    return shutil.which("nuclei") is not None


def run_nuclei(
    target: str,
    severity: str = "critical,high,medium",
    progress: Optional[Callable] = None,
) -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    try:
        if target.startswith("http"):
            target = validate_url(target)
        else:
            target = validate_target(target)
    except ValidationError as e:
        return {"error": e.code, "message": e.message, "findings": []}

    if not nuclei_available():
        return {
            "error": "nuclei_missing",
            "message": "nuclei non installé (go install / download ProjectDiscovery)",
            "findings": [],
        }

    if progress:
        progress(15, f"nuclei → {target}")

    cmd = [
        "nuclei", "-u", target, "-jsonl", "-silent",
        "-severity", severity,
        "-timeout", "10",
        "-retries", "1",
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        findings = []
        for line in (result.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except Exception:
                continue
            info = item.get("info") or {}
            sev = (info.get("severity") or "info").lower()
            findings.append({
                "severity": sev if sev in ("critical", "high", "medium", "low", "info") else "info",
                "title": info.get("name") or item.get("template-id") or "nuclei finding",
                "description": (info.get("description") or "")[:400],
                "phase": "vuln",
                "target": target,
                "evidence": item.get("matched-at") or item.get("host") or "",
                "remediation": "Voir template nuclei / vendor advisory.",
            })
        if progress:
            progress(100, f"{len(findings)} findings")
        return {
            "target": target,
            "started": started,
            "count": len(findings),
            "findings": findings,
            "tool": "nuclei",
        }
    except subprocess.TimeoutExpired:
        return {"error": "timeout", "message": "nuclei timeout", "findings": []}
    except Exception as e:
        return {"error": "failed", "message": str(e), "findings": []}
