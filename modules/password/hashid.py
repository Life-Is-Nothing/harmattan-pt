"""Hash identification + password attack methodology (no online brute-force)."""
from __future__ import annotations

import re
from datetime import datetime


def identify_hash(sample: str) -> dict:
    s = (sample or "").strip()
    if not s:
        return {"error": "empty", "message": "Hash vide"}
    candidates = []
    patterns = [
        (r"^[a-fA-F0-9]{32}$", ["MD5", "NTLM", "MD4"]),
        (r"^[a-fA-F0-9]{40}$", ["SHA-1", "MySQL4.1+"]),
        (r"^[a-fA-F0-9]{64}$", ["SHA-256", "SHA3-256"]),
        (r"^[a-fA-F0-9]{128}$", ["SHA-512"]),
        (r"^\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}$", ["bcrypt"]),
        (r"^\$1\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+$", ["MD5 crypt"]),
        (r"^\$5\$", ["SHA-256 crypt"]),
        (r"^\$6\$", ["SHA-512 crypt"]),
        (r"^\$argon2", ["Argon2"]),
        (r"^\$y\$", ["yescrypt"]),
        (r"^[a-fA-F0-9]{32}:[a-fA-F0-9]{32}$", ["SAM LM:NT"]),
        (r"^\$krb5tgs\$", ["Kerberos TGS (Kerberoast)"]),
        (r"^\$krb5asrep\$", ["Kerberos AS-REP"]),
        (r"^\$netntlm", ["NetNTLMv1/v2"]),
        (r"^\{SSHA\}", ["LDAP SSHA"]),
    ]
    for pat, names in patterns:
        if re.search(pat, s):
            candidates.extend(names)
    return {
        "sample_len": len(s),
        "sample_preview": s[:80] + ("…" if len(s) > 80 else ""),
        "candidates": candidates or ["unknown"],
        "started": datetime.now().isoformat(timespec="seconds"),
        "crack_hints": _hints(candidates),
    }


def _hints(candidates: list[str]) -> list[str]:
    hints = []
    joined = " ".join(candidates).lower()
    if "ntlm" in joined or "md5" in joined:
        hints.append("hashcat -m 1000 (NTLM) ou -m 0 (MD5) avec wordlist rockyou")
    if "bcrypt" in joined:
        hints.append("hashcat -m 3200 — lent, wordlist ciblée")
    if "sha-512 crypt" in joined or "$6$" in joined:
        hints.append("hashcat -m 1800 — Linux shadow")
    if "kerberos" in joined:
        hints.append("hashcat -m 13100 (TGS) / 18200 (AS-REP)")
    if "netntlm" in joined:
        hints.append("hashcat -m 5600 (NetNTLMv2)")
    if not hints:
        hints.append("Identifier le mode hashcat exact via hashid/hashcat --example-hashes")
    return hints


def password_methodology() -> dict:
    return {
        "title": "Password Attacks (ROE only)",
        "offline": [
            "Dump autorisé → identifier hash → crack offline (hashcat/john)",
            "Wordlists ciblées (entreprise, policy, keyboard walks)",
            "Rules (best64, dive) et masks selon policy mdp",
            "Ne jamais cracker hors engagement / hors machine autorisée",
        ],
        "online_if_roe": [
            "Password spray lent (éviter lockout) — documenter seuil",
            "Default credentials sur panels admin",
            "Credential stuffing uniquement si ROE + comptes test",
        ],
        "forbidden_default": [
            "Brute massif sans rate-limit",
            "DoS comptes par lockout",
            "Réutilisation hors scope",
        ],
        "tools": ["hashcat", "john", "hashid", "cewl", "crunch", "hydra (si ROE)"],
    }
