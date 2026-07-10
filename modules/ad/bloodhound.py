"""BloodHound / SharpHound JSON import — analyse chemins (sans attaque)."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any


def import_bloodhound(data: Any) -> dict:
    """
    Accept:
    - SharpHound zip-extracted JSON objects (computers/users/groups/domains/ous)
    - Or a list of such objects
    - Or BloodHound-style graph {nodes, edges} / {data: [...]}
    """
    started = datetime.now().isoformat(timespec="seconds")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except json.JSONDecodeError as e:
            return {"error": "invalid_json", "message": str(e)}

    nodes: list[dict] = []
    edges: list[dict] = []
    meta: dict = {}

    if isinstance(data, list):
        for item in data:
            _ingest_blob(item, nodes, edges, meta)
    elif isinstance(data, dict):
        if "nodes" in data or "edges" in data:
            nodes.extend(data.get("nodes") or [])
            edges.extend(data.get("edges") or [])
        elif "data" in data and isinstance(data["data"], list):
            for item in data["data"]:
                _ingest_blob(item, nodes, edges, meta)
        else:
            _ingest_blob(data, nodes, edges, meta)
    else:
        return {"error": "unsupported", "message": "JSON objet ou liste attendu"}

    stats = _stats(nodes, edges)
    paths = _high_value_hints(nodes, edges)
    findings = []
    for p in paths[:30]:
        findings.append({
            "severity": p.get("severity", "medium"),
            "title": p["title"],
            "description": p.get("description", ""),
            "phase": "ad",
            "target": p.get("target", ""),
            "evidence": p.get("evidence", "bloodhound-import"),
            "remediation": p.get("remediation", "Revoir ACL AD, tiering, least privilege."),
        })

    if stats["users"] or stats["computers"]:
        findings.insert(0, {
            "severity": "info",
            "title": f"BloodHound import: {stats['users']} users · {stats['computers']} computers · {stats['edges']} edges",
            "description": json.dumps(stats),
            "phase": "ad",
            "target": "AD",
            "remediation": "Utiliser les chemins high-value pour prioriser le durcissement.",
        })

    return {
        "started": started,
        "tool": "bloodhound-import",
        "stats": stats,
        "paths": paths[:50],
        "findings": findings,
        "meta": meta,
    }


def _ingest_blob(blob: dict, nodes: list, edges: list, meta: dict) -> None:
    if not isinstance(blob, dict):
        return
    # SharpHound meta
    if "meta" in blob and isinstance(blob["meta"], dict):
        meta.update(blob["meta"])
    # data array of objects with ObjectIdentifier / Properties
    items = blob.get("data") if isinstance(blob.get("data"), list) else None
    if items is None and ("ObjectIdentifier" in blob or "Properties" in blob):
        items = [blob]
    if items:
        for obj in items:
            if not isinstance(obj, dict):
                continue
            props = obj.get("Properties") or {}
            oid = obj.get("ObjectIdentifier") or props.get("objectid") or props.get("name")
            ntype = (obj.get("ObjectType") or props.get("object_type") or meta.get("type") or "Unknown")
            name = props.get("name") or props.get("displayname") or str(oid or "?")
            prop_keys = (
                "domain", "enabled", "admincount", "hasspn", "dontreqpreauth",
                "unconstraineddelegation", "highvalue", "pwdneverexpires",
                "name", "displayname", "serviceprincipalnames",
            )
            # case-insensitive prop map
            prop_l = {str(k).lower(): v for k, v in props.items()}
            slim = {}
            for k in prop_keys:
                if k.lower() in prop_l:
                    slim[k.lower()] = prop_l[k.lower()]
            # aliases
            for a, b in (
                ("hasspn", "hasspn"),
                ("dontreqpreauth", "dontreqpreauth"),
                ("unconstraineddelegation", "unconstraineddelegation"),
                ("highvalue", "highvalue"),
                ("pwdneverexpires", "pwdneverexpires"),
            ):
                if a in prop_l:
                    slim[a] = prop_l[a]
            nodes.append({
                "id": oid,
                "name": name,
                "type": str(ntype),
                "props": slim,
            })
            # Aces → edges
            for ace in obj.get("Aces") or []:
                if not isinstance(ace, dict):
                    continue
                edges.append({
                    "source": ace.get("PrincipalSID") or ace.get("PrincipalName"),
                    "target": oid,
                    "label": ace.get("RightName") or ace.get("Right") or "ACE",
                    "principal_type": ace.get("PrincipalType"),
                })
            for spn in props.get("serviceprincipalnames") or props.get("spns") or []:
                edges.append({"source": oid, "target": str(spn), "label": "HasSPN"})
        return
    # Generic graph
    if "nodes" in blob:
        nodes.extend(blob.get("nodes") or [])
    if "edges" in blob or "links" in blob:
        edges.extend(blob.get("edges") or blob.get("links") or [])


def _stats(nodes: list, edges: list) -> dict:
    users = comps = groups = 0
    kerberoast = asrep = unconstrained = highvalue = 0
    for n in nodes:
        t = str(n.get("type") or "").lower()
        props = n.get("props") or n.get("properties") or {}
        if "user" in t:
            users += 1
        elif "computer" in t:
            comps += 1
        elif "group" in t:
            groups += 1
        if props.get("hasspn") or props.get("HasSPN"):
            kerberoast += 1
        if props.get("dontreqpreauth") or props.get("DontReqPreauth"):
            asrep += 1
        if props.get("unconstraineddelegation") or props.get("UnconstrainedDelegation"):
            unconstrained += 1
        if props.get("highvalue") or props.get("HighValue"):
            highvalue += 1
    # edge labels of interest
    dangerous = 0
    for e in edges:
        lab = str(e.get("label") or e.get("type") or "").lower()
        if any(x in lab for x in (
            "genericall", "writeowner", "writedacl", "forcechange", "allextended",
            "addmember", "owns", "getchanges", "dcscync", "adminto", "hasession",
        )):
            dangerous += 1
    return {
        "nodes": len(nodes),
        "edges": len(edges),
        "users": users,
        "computers": comps,
        "groups": groups,
        "kerberoast_hint": kerberoast,
        "asrep_hint": asrep,
        "unconstrained_hint": unconstrained,
        "highvalue": highvalue,
        "dangerous_aces": dangerous,
    }


def _high_value_hints(nodes: list, edges: list) -> list[dict]:
    paths = []
    for n in nodes:
        props = n.get("props") or {}
        name = n.get("name") or n.get("id") or "?"
        if props.get("dontreqpreauth") or props.get("DontReqPreauth"):
            paths.append({
                "severity": "high",
                "title": f"AS-REP roastable: {name}",
                "description": "DontReqPreauth — AS-REP roasting possible avec un compte utilisateur",
                "target": name,
                "remediation": "Désactiver 'Do not require Kerberos preauthentication'.",
                "evidence": "bloodhound props.dontreqpreauth",
            })
        if props.get("hasspn") or props.get("HasSPN"):
            paths.append({
                "severity": "medium",
                "title": f"Kerberoastable (SPN): {name}",
                "description": "Compte avec SPN — Kerberoasting si hash TGS obtenu",
                "target": name,
                "remediation": "Mots de passe longs aléatoires pour comptes service, gMSA.",
                "evidence": "bloodhound props.hasspn",
            })
        if props.get("unconstraineddelegation") or props.get("UnconstrainedDelegation"):
            paths.append({
                "severity": "critical",
                "title": f"Unconstrained delegation: {name}",
                "description": "Délégation non contrainte — risque de prise de tickets",
                "target": name,
                "remediation": "Passer en constrained/resource-based; protéger les DC.",
                "evidence": "bloodhound unconstrained",
            })
        if props.get("pwdneverexpires") or props.get("PwdNeverExpires"):
            paths.append({
                "severity": "low",
                "title": f"Password never expires: {name}",
                "description": "Politique de mot de passe affaiblie",
                "target": name,
                "remediation": "Imposer rotation sauf justifications gMSA.",
            })

    for e in edges[:5000]:
        lab = str(e.get("label") or e.get("type") or "")
        low = lab.lower()
        if any(x in low for x in ("genericall", "writeowner", "writedacl", "dcscync", "getchangesall")):
            paths.append({
                "severity": "high",
                "title": f"ACE dangereuse: {lab}",
                "description": f"{e.get('source')} → {e.get('target')} ({lab})",
                "target": str(e.get("target") or ""),
                "evidence": json.dumps(e)[:300],
                "remediation": "Audit ACL, retirer droits excessifs, Protected Users / tiering.",
            })
    # dedupe by title
    seen = set()
    out = []
    for p in paths:
        if p["title"] in seen:
            continue
        seen.add(p["title"])
        out.append(p)
    return out
