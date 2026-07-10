"""SQLite persistence for engagements, findings, activity."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Iterator, Optional

from core.config import DB_PATH, HISTORY_LIMIT, ensure_dirs
from core.logging_setup import get_logger

log = get_logger("hpt.db")
_local = threading.local()
_lock = threading.Lock()
_ready = False


def _connect() -> sqlite3.Connection:
    ensure_dirs()
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def get_conn() -> sqlite3.Connection:
    global _ready
    if not getattr(_local, "conn", None):
        _local.conn = _connect()
    if not _ready:
        with _lock:
            if not _ready:
                init_db(_local.conn)
                _ready = True
    return _local.conn


@contextmanager
def cursor() -> Iterator[sqlite3.Cursor]:
    conn = get_conn()
    cur = conn.cursor()
    try:
        yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def init_db(conn: Optional[sqlite3.Connection] = None) -> None:
    conn = conn or get_conn()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS engagements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            client TEXT,
            description TEXT,
            status TEXT DEFAULT 'active',
            authorized INTEGER DEFAULT 0,
            authorized_by TEXT,
            authorized_at TEXT,
            created TEXT NOT NULL,
            updated TEXT NOT NULL,
            meta TEXT DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER NOT NULL,
            value TEXT NOT NULL,
            kind TEXT NOT NULL,
            notes TEXT,
            in_scope INTEGER DEFAULT 1,
            created TEXT NOT NULL,
            FOREIGN KEY(engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            phase TEXT,
            target TEXT,
            description TEXT,
            evidence TEXT,
            remediation TEXT,
            cvss REAL,
            status TEXT DEFAULT 'open',
            created TEXT NOT NULL,
            FOREIGN KEY(engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER NOT NULL,
            module TEXT NOT NULL,
            target TEXT,
            created TEXT NOT NULL,
            payload TEXT NOT NULL,
            FOREIGN KEY(engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER,
            time TEXT NOT NULL,
            kind TEXT NOT NULL,
            summary TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS checklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER NOT NULL,
            phase TEXT NOT NULL,
            item_key TEXT NOT NULL,
            label TEXT NOT NULL,
            done INTEGER DEFAULT 0,
            notes TEXT,
            UNIQUE(engagement_id, item_key)
        );
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            kind TEXT,
            content TEXT,
            file_path TEXT,
            finding_id INTEGER,
            created TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER NOT NULL,
            label TEXT NOT NULL,
            kind TEXT DEFAULT 'findings',
            created TEXT NOT NULL,
            payload TEXT NOT NULL
        );
        """
    )
    # Migrations soft for older DBs
    for col_sql in (
        "ALTER TABLE evidence ADD COLUMN file_path TEXT",
        "ALTER TABLE evidence ADD COLUMN finding_id INTEGER",
    ):
        try:
            conn.execute(col_sql)
        except Exception:
            pass
    conn.commit()
    log.info("DB ready %s", DB_PATH)


def now() -> str:
    return datetime.now().isoformat(timespec="seconds")


# --- Engagements ---
def create_engagement(name: str, client: str = "", description: str = "") -> dict:
    t = now()
    with cursor() as cur:
        cur.execute(
            "INSERT INTO engagements (name, client, description, created, updated) VALUES (?,?,?,?,?)",
            (name, client, description, t, t),
        )
        eid = cur.lastrowid
    seed_checklist(eid)
    log_activity(eid, "engagement", f"Engagement créé: {name}")
    return get_engagement(eid)


def list_engagements() -> list[dict]:
    with cursor() as cur:
        cur.execute("SELECT * FROM engagements ORDER BY id DESC")
        return [_eng_row(r) for r in cur.fetchall()]


def get_engagement(eid: int) -> Optional[dict]:
    with cursor() as cur:
        cur.execute("SELECT * FROM engagements WHERE id=?", (eid,))
        row = cur.fetchone()
        return _eng_row(row) if row else None


def _eng_row(r) -> dict:
    d = dict(r)
    d["authorized"] = bool(d.get("authorized"))
    try:
        d["meta"] = json.loads(d.get("meta") or "{}")
    except Exception:
        d["meta"] = {}
    return d


def authorize_engagement(eid: int, authorized_by: str) -> Optional[dict]:
    with cursor() as cur:
        cur.execute(
            "UPDATE engagements SET authorized=1, authorized_by=?, authorized_at=?, updated=? WHERE id=?",
            (authorized_by, now(), now(), eid),
        )
    log_activity(eid, "auth", f"Autorisation validée par {authorized_by}")
    return get_engagement(eid)


def update_engagement_meta(eid: int, patch: dict) -> Optional[dict]:
    """Merge keys into engagement.meta JSON (report branding, signatures, etc.)."""
    eng = get_engagement(eid)
    if not eng:
        return None
    meta = dict(eng.get("meta") or {})
    for k, v in (patch or {}).items():
        if v is None:
            meta.pop(k, None)
        else:
            meta[k] = v
    with cursor() as cur:
        cur.execute(
            "UPDATE engagements SET meta=?, updated=? WHERE id=?",
            (json.dumps(meta, ensure_ascii=False), now(), eid),
        )
    return get_engagement(eid)


def update_engagement_fields(eid: int, **fields) -> Optional[dict]:
    """Update simple engagement columns: name, client, description."""
    allowed = {"name", "client", "description"}
    sets = []
    vals = []
    for k, v in fields.items():
        if k in allowed and v is not None:
            sets.append(f"{k}=?")
            vals.append(v)
    if not sets:
        return get_engagement(eid)
    vals.extend([now(), eid])
    with cursor() as cur:
        cur.execute(
            f"UPDATE engagements SET {', '.join(sets)}, updated=? WHERE id=?",
            vals,
        )
    return get_engagement(eid)


def update_engagement_status(eid: int, status: str) -> Optional[dict]:
    with cursor() as cur:
        cur.execute("UPDATE engagements SET status=?, updated=? WHERE id=?", (status, now(), eid))
    return get_engagement(eid)


def require_authorized(eid: int) -> dict:
    eng = get_engagement(eid)
    if not eng:
        raise ValueError("Engagement introuvable")
    if not eng.get("authorized"):
        raise PermissionError("Engagement non autorisé — validez le cadre légal d'abord.")
    return eng


# --- Targets ---
def add_target(eid: int, value: str, kind: str, notes: str = "", in_scope: bool = True) -> dict:
    t = now()
    with cursor() as cur:
        cur.execute(
            "INSERT INTO targets (engagement_id, value, kind, notes, in_scope, created) VALUES (?,?,?,?,?,?)",
            (eid, value, kind, notes, 1 if in_scope else 0, t),
        )
        tid = cur.lastrowid
    log_activity(eid, "target", f"Cible ajoutée: {value} ({kind})")
    return get_target(tid)


def get_target(tid: int) -> Optional[dict]:
    with cursor() as cur:
        cur.execute("SELECT * FROM targets WHERE id=?", (tid,))
        r = cur.fetchone()
        return dict(r) if r else None


def list_targets(eid: int, in_scope_only: bool = False) -> list[dict]:
    with cursor() as cur:
        if in_scope_only:
            cur.execute(
                "SELECT * FROM targets WHERE engagement_id=? AND in_scope=1 ORDER BY id",
                (eid,),
            )
        else:
            cur.execute("SELECT * FROM targets WHERE engagement_id=? ORDER BY id", (eid,))
        return [dict(r) for r in cur.fetchall()]


def delete_target(tid: int) -> bool:
    with cursor() as cur:
        cur.execute("DELETE FROM targets WHERE id=?", (tid,))
        return cur.rowcount > 0


# --- Findings ---
def add_finding(
    eid: int,
    title: str,
    severity: str,
    phase: str = "",
    target: str = "",
    description: str = "",
    evidence: str = "",
    remediation: str = "",
    cvss: Optional[float] = None,
) -> dict:
    t = now()
    with cursor() as cur:
        cur.execute(
            """INSERT INTO findings
            (engagement_id, title, severity, phase, target, description, evidence, remediation, cvss, created)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (eid, title, severity, phase, target, description, evidence, remediation, cvss, t),
        )
        fid = cur.lastrowid
    log_activity(eid, "finding", f"[{severity}] {title}")
    return get_finding(fid)


def get_finding(fid: int) -> Optional[dict]:
    with cursor() as cur:
        cur.execute("SELECT * FROM findings WHERE id=?", (fid,))
        r = cur.fetchone()
        return dict(r) if r else None


def list_findings(eid: int) -> list[dict]:
    with cursor() as cur:
        cur.execute(
            "SELECT * FROM findings WHERE engagement_id=? ORDER BY "
            "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id DESC",
            (eid,),
        )
        return [dict(r) for r in cur.fetchall()]


def findings_summary(eid: int) -> dict:
    rows = list_findings(eid)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    status_counts = {"open": 0, "fixed": 0, "accepted": 0, "retest": 0}
    for f in rows:
        sev = (f.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
        st = (f.get("status") or "open").lower()
        status_counts[st] = status_counts.get(st, 0) + 1
    return {
        "total": len(rows),
        "by_severity": counts,
        "by_status": status_counts,
        "findings": rows,
    }


FINDING_STATUSES = (
    "open",
    "confirmed",
    "retest",
    "retesting",
    "fixed",
    "accepted",
    "false_positive",
    "risk_accepted",
)


def update_finding_status(fid: int, status: str, notes: str = "") -> Optional[dict]:
    status = (status or "").lower().strip()
    if status not in FINDING_STATUSES:
        raise ValueError(
            "status invalide (open|confirmed|retest|retesting|fixed|accepted|false_positive|risk_accepted)"
        )
    with cursor() as cur:
        cur.execute(
            "UPDATE findings SET status=? WHERE id=?",
            (status, fid),
        )
        if notes:
            cur.execute(
                "UPDATE findings SET description = description || ? WHERE id=?",
                (f"\n[status→{status}] {notes}", fid),
            )
    return get_finding(fid)


def get_finding_engagement(fid: int) -> Optional[int]:
    with cursor() as cur:
        cur.execute("SELECT engagement_id FROM findings WHERE id=?", (fid,))
        r = cur.fetchone()
        return int(r["engagement_id"]) if r else None


# --- Results ---
def save_result(eid: int, module: str, payload: Any, target: str = "") -> int:
    with cursor() as cur:
        cur.execute(
            "INSERT INTO results (engagement_id, module, target, created, payload) VALUES (?,?,?,?,?)",
            (eid, module, target, now(), json.dumps(payload, default=str)),
        )
        return int(cur.lastrowid)


def list_results(eid: int, module: Optional[str] = None, limit: int = 50) -> list[dict]:
    with cursor() as cur:
        if module:
            cur.execute(
                "SELECT id, engagement_id, module, target, created, payload FROM results "
                "WHERE engagement_id=? AND module=? ORDER BY id DESC LIMIT ?",
                (eid, module, limit),
            )
        else:
            cur.execute(
                "SELECT id, engagement_id, module, target, created, payload FROM results "
                "WHERE engagement_id=? ORDER BY id DESC LIMIT ?",
                (eid, limit),
            )
        out = []
        for r in cur.fetchall():
            d = dict(r)
            try:
                d["payload"] = json.loads(d["payload"])
            except Exception:
                pass
            out.append(d)
        return out


def get_latest_result(eid: int, module: str) -> Optional[dict]:
    rows = list_results(eid, module=module, limit=1)
    return rows[0] if rows else None


# --- Activity ---
def log_activity(eid: Optional[int], kind: str, summary: str) -> None:
    with cursor() as cur:
        cur.execute(
            "INSERT INTO activity (engagement_id, time, kind, summary) VALUES (?,?,?,?)",
            (eid, now(), kind, summary),
        )
        cur.execute(
            "DELETE FROM activity WHERE id NOT IN (SELECT id FROM activity ORDER BY id DESC LIMIT ?)",
            (HISTORY_LIMIT,),
        )


def get_activity(eid: Optional[int] = None, limit: int = 40) -> list[dict]:
    with cursor() as cur:
        if eid:
            cur.execute(
                "SELECT * FROM activity WHERE engagement_id=? ORDER BY id DESC LIMIT ?",
                (eid, limit),
            )
        else:
            cur.execute("SELECT * FROM activity ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in cur.fetchall()]


# --- Checklist (full pentest PTES-style) ---
CHECKLIST_ITEMS = [
    # Pre
    ("pre", "pre_scope", "Scope documenté et signé"),
    ("pre", "pre_roe", "Rules of Engagement validées"),
    ("pre", "pre_nda", "NDA / confidentialité signés"),
    ("pre", "pre_contacts", "Contacts d'urgence définis"),
    ("pre", "pre_auth", "Autorisation écrite obtenue"),
    ("pre", "pre_window", "Fenêtre de test & exclusions définies"),
    ("pre", "pre_threat", "Threat modeling / assets critiques"),
    # Recon
    ("recon", "recon_osint", "OSINT / footprinting effectué"),
    ("recon", "recon_dns", "DNS / sous-domaines cartographiés"),
    ("recon", "recon_crtsh", "Certificate Transparency (crt.sh)"),
    ("recon", "recon_whois", "WHOIS / ownership vérifié"),
    ("recon", "recon_email", "Format emails / employés (OSINT)"),
    ("recon", "recon_cloud", "Assets cloud (S3, Azure, GCP) recherchés"),
    # Scanning
    ("scanning", "scan_hosts", "Découverte d'hôtes"),
    ("scanning", "scan_ports", "Scan de ports TCP"),
    ("scanning", "scan_udp", "Scan UDP (top ports) si pertinent"),
    ("scanning", "scan_services", "Versions de services (-sV)"),
    ("scanning", "scan_os", "Fingerprint OS si autorisé"),
    # Enum
    ("enum", "enum_smb", "Énumération SMB/NetBIOS"),
    ("enum", "enum_snmp", "SNMP (communities)"),
    ("enum", "enum_nfs", "NFS / shares réseau"),
    ("enum", "enum_db", "Services DB exposés"),
    ("enum", "enum_banners", "Banner grabbing"),
    # Vuln
    ("vuln", "vuln_cve", "Corrélation CVE / NVD"),
    ("vuln", "vuln_misconfig", "Mauvaises configurations"),
    ("vuln", "vuln_nse", "Scripts NSE vuln / safe"),
    ("vuln", "vuln_nuclei", "Nuclei templates (si dispo)"),
    # Web
    ("web", "web_tech", "Fingerprint technologies web"),
    ("web", "web_dirs", "Discovery chemins/endpoints"),
    ("web", "web_headers", "Headers sécurité (OWASP)"),
    ("web", "web_ssl", "TLS/SSL analysé"),
    ("web", "web_auth", "Auth / session / cookies"),
    ("web", "web_access", "Contrôle d'accès (IDOR/BAC)"),
    ("web", "web_inject", "Injection (SQLi/XSS/CMDi) manuelle"),
    ("web", "web_ssrf", "SSRF / upload / logic flaws"),
    ("web", "web_api", "API / GraphQL testés"),
    # AD
    ("ad", "ad_dc", "Domain Controllers identifiés"),
    ("ad", "ad_ldap", "LDAP / null session testés"),
    ("ad", "ad_users", "Énumération users/groups"),
    ("ad", "ad_kerb", "Kerberoast / AS-REP (si compte)"),
    ("ad", "ad_blood", "BloodHound path analysis"),
    ("ad", "ad_adcs", "ADCS templates review"),
    # Creds
    ("creds", "creds_default", "Comptes par défaut testés"),
    ("creds", "creds_spray", "Password spray (si ROE)"),
    ("creds", "creds_policy", "Password policy analysée"),
    ("creds", "creds_hash", "Hashes offline crackés (si loot)"),
    # Wireless
    ("wireless", "wifi_survey", "Survey Wi‑Fi (SSID/crypto)"),
    ("wireless", "wifi_guest", "Isolation guest vérifiée"),
    ("wireless", "wifi_enterprise", "802.1X / EAP si applicable"),
    # Exploit
    ("exploit", "exp_poc", "PoC non destructifs validés"),
    ("exploit", "exp_chain", "Chaînes d'attaque documentées"),
    ("exploit", "exp_impact", "Impact métier démontré"),
    # Post
    ("post", "post_privesc", "Privilege escalation"),
    ("post", "post_lateral", "Mouvement latéral / pivot"),
    ("post", "post_persist", "Persistance (uniquement si ROE)"),
    ("post", "post_loot", "Preuves / loot collectés"),
    ("post", "post_clean", "Cleanup effectué"),
    # Social
    ("social", "se_plan", "Campagne SE planifiée (si scope)"),
    ("social", "se_exec", "Exécution phishing/vishing"),
    ("social", "se_metrics", "Métriques & débrief RH"),
    # Report
    ("report", "rep_exec", "Executive summary"),
    ("report", "rep_tech", "Détails techniques + CVSS"),
    ("report", "rep_remed", "Remédiations priorisées"),
    ("report", "rep_retest", "Plan de retest"),
    ("report", "rep_deliver", "Livraison client & archivage"),
]


def seed_checklist(eid: int) -> None:
    with cursor() as cur:
        for phase, key, label in CHECKLIST_ITEMS:
            cur.execute(
                "INSERT OR IGNORE INTO checklist (engagement_id, phase, item_key, label, done) VALUES (?,?,?,?,0)",
                (eid, phase, key, label),
            )


def ensure_checklist_complete(eid: int) -> None:
    """Add any new checklist items missing for existing engagements."""
    seed_checklist(eid)


# --- Evidence notes / files ---
def add_evidence(
    eid: int,
    title: str,
    content: str = "",
    kind: str = "note",
    file_path: str = "",
    finding_id: int | None = None,
) -> dict:
    t = now()
    with cursor() as cur:
        cur.execute(
            """INSERT INTO evidence
            (engagement_id, title, kind, content, file_path, finding_id, created)
            VALUES (?,?,?,?,?,?,?)""",
            (eid, title, kind, content, file_path or None, finding_id, t),
        )
        eid_row = cur.lastrowid
    log_activity(eid, "evidence", f"Preuve: {title}")
    return {
        "id": eid_row,
        "title": title,
        "kind": kind,
        "content": content,
        "file_path": file_path,
        "finding_id": finding_id,
        "created": t,
    }


def list_evidence(eid: int) -> list[dict]:
    with cursor() as cur:
        cur.execute(
            "SELECT * FROM evidence WHERE engagement_id=? ORDER BY id DESC",
            (eid,),
        )
        return [dict(r) for r in cur.fetchall()]


def get_evidence(evid: int) -> Optional[dict]:
    with cursor() as cur:
        cur.execute("SELECT * FROM evidence WHERE id=?", (evid,))
        r = cur.fetchone()
        return dict(r) if r else None


# --- Findings snapshots / delta (retest) ---
def save_snapshot(eid: int, label: str = "baseline", kind: str = "findings") -> dict:
    findings = list_findings(eid)
    payload = {
        "findings": [
            {
                "id": f.get("id"),
                "title": f.get("title"),
                "severity": f.get("severity"),
                "status": f.get("status") or "open",
                "target": f.get("target"),
                "phase": f.get("phase"),
                "cvss": f.get("cvss"),
            }
            for f in findings
        ],
        "count": len(findings),
    }
    t = now()
    with cursor() as cur:
        cur.execute(
            "INSERT INTO snapshots (engagement_id, label, kind, created, payload) VALUES (?,?,?,?,?)",
            (eid, label, kind, t, json.dumps(payload, ensure_ascii=False)),
        )
        sid = cur.lastrowid
    log_activity(eid, "snapshot", f"Snapshot « {label} » · {len(findings)} findings")
    return {"id": sid, "label": label, "created": t, "count": len(findings)}


def list_snapshots(eid: int) -> list[dict]:
    with cursor() as cur:
        cur.execute(
            "SELECT id, engagement_id, label, kind, created FROM snapshots WHERE engagement_id=? ORDER BY id DESC",
            (eid,),
        )
        return [dict(r) for r in cur.fetchall()]


def get_snapshot(sid: int) -> Optional[dict]:
    with cursor() as cur:
        cur.execute("SELECT * FROM snapshots WHERE id=?", (sid,))
        r = cur.fetchone()
        if not r:
            return None
        d = dict(r)
        try:
            d["payload"] = json.loads(d.get("payload") or "{}")
        except Exception:
            d["payload"] = {}
        return d


def _finding_key(f: dict) -> str:
    return f"{(f.get('title') or '').strip().lower()}|{(f.get('target') or '').strip().lower()}"


def compare_findings(baseline: list[dict], current: list[dict]) -> dict:
    """Delta retest: fixed / still open / new / regressed."""
    base_map = {_finding_key(f): f for f in baseline if f.get("title")}
    cur_map = {_finding_key(f): f for f in current if f.get("title")}
    fixed, still_open, new, regressed, status_changed = [], [], [], [], []

    for k, bf in base_map.items():
        bs = (bf.get("status") or "open").lower()
        if k not in cur_map:
            if bs not in ("fixed", "false_positive", "accepted", "risk_accepted"):
                fixed.append({**bf, "delta": "removed_or_fixed"})
            continue
        cf = cur_map[k]
        cs = (cf.get("status") or "open").lower()
        if bs in ("open", "confirmed", "retest", "retesting") and cs in ("fixed", "false_positive", "accepted", "risk_accepted"):
            fixed.append({**cf, "delta": "fixed", "was": bs})
        elif bs in ("fixed", "false_positive") and cs in ("open", "confirmed", "retest"):
            regressed.append({**cf, "delta": "regressed", "was": bs})
        elif cs in ("open", "confirmed", "retest", "retesting"):
            still_open.append({**cf, "delta": "still_open", "was": bs})
            if bs != cs:
                status_changed.append({**cf, "was": bs, "now": cs})
        elif bs != cs:
            status_changed.append({**cf, "was": bs, "now": cs})

    for k, cf in cur_map.items():
        if k not in base_map:
            new.append({**cf, "delta": "new"})

    return {
        "baseline_count": len(baseline),
        "current_count": len(current),
        "fixed": fixed,
        "still_open": still_open,
        "new": new,
        "regressed": regressed,
        "status_changed": status_changed,
        "summary": {
            "fixed": len(fixed),
            "still_open": len(still_open),
            "new": len(new),
            "regressed": len(regressed),
        },
    }


def delta_vs_snapshot(eid: int, snapshot_id: int) -> dict:
    snap = get_snapshot(snapshot_id)
    if not snap or snap.get("engagement_id") != eid:
        raise ValueError("snapshot introuvable")
    base = (snap.get("payload") or {}).get("findings") or []
    current = list_findings(eid)
    delta = compare_findings(base, current)
    delta["snapshot"] = {
        "id": snap["id"],
        "label": snap.get("label"),
        "created": snap.get("created"),
    }
    return delta


def apply_mission_checklist(eid: int, item_keys: list[str]) -> dict:
    """Mark suggested checklist keys as priority notes (not auto-done)."""
    ensure_checklist_complete(eid)
    marked = 0
    with cursor() as cur:
        for key in item_keys:
            cur.execute(
                "UPDATE checklist SET notes=? WHERE engagement_id=? AND item_key=?",
                ("[mission] prioritaire", eid, key),
            )
            if cur.rowcount:
                marked += 1
    return {"marked": marked, "keys": item_keys}


def list_checklist(eid: int) -> list[dict]:
    with cursor() as cur:
        cur.execute("SELECT * FROM checklist WHERE engagement_id=? ORDER BY id", (eid,))
        rows = [dict(r) for r in cur.fetchall()]
        for r in rows:
            r["done"] = bool(r["done"])
        return rows


def set_checklist_item(eid: int, item_key: str, done: bool, notes: str = "") -> None:
    with cursor() as cur:
        cur.execute(
            "UPDATE checklist SET done=?, notes=? WHERE engagement_id=? AND item_key=?",
            (1 if done else 0, notes, eid, item_key),
        )


def checklist_progress(eid: int) -> dict:
    items = list_checklist(eid)
    total = len(items) or 1
    done = sum(1 for i in items if i["done"])
    by_phase: dict[str, dict] = {}
    for i in items:
        p = i["phase"]
        by_phase.setdefault(p, {"total": 0, "done": 0})
        by_phase[p]["total"] += 1
        if i["done"]:
            by_phase[p]["done"] += 1
    return {"total": total, "done": done, "pct": round(100 * done / total), "by_phase": by_phase}
