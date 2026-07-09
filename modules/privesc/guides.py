"""Privilege escalation & lateral movement methodology (no automated exploit)."""
from __future__ import annotations


def privesc_guide(os_family: str = "all") -> dict:
    linux = [
        {"id": "id", "cmd": "id; whoami; hostnamectl", "why": "Contexte utilisateur"},
        {"id": "sudo", "cmd": "sudo -l", "why": "Règles sudo / GTFOBins"},
        {"id": "suid", "cmd": "find / -perm -4000 -type f 2>/dev/null", "why": "Binaires SUID"},
        {"id": "caps", "cmd": "getcap -r / 2>/dev/null", "why": "Capabilities dangereuses"},
        {"id": "cron", "cmd": "cat /etc/crontab; ls -la /etc/cron.*", "why": "Tâches planifiées writables"},
        {"id": "docker", "cmd": "id | grep docker; ls -la /var/run/docker.sock", "why": "Escape container"},
        {"id": "kernel", "cmd": "uname -a; cat /etc/os-release", "why": "Kernel exploits (lab)"},
        {"id": "secrets", "cmd": "env; history; find /home -name '*.ssh' 2>/dev/null", "why": "Credentials"},
        {"id": "pspy", "cmd": "pspy64 (si autorisé)", "why": "Process/cron live"},
        {"id": "linpeas", "cmd": "linpeas.sh (si autorisé)", "why": "Enum automatisée"},
    ]
    windows = [
        {"id": "whoami", "cmd": "whoami /all", "why": "Privileges & groups"},
        {"id": "sysinfo", "cmd": "systeminfo", "why": "Patch level / OS"},
        {"id": "net", "cmd": "net user & net localgroup administrators", "why": "Comptes locaux"},
        {"id": "svc", "cmd": "sc query & accesschk services", "why": "Services weak perms"},
        {"id": "uac", "cmd": "reg query HKLM\\...\\System\\EnableLUA", "why": "UAC status"},
        {"id": "always", "cmd": "AlwaysInstallElevated registry", "why": "MSI privesc"},
        {"id": "unquoted", "cmd": "wmic service get name,pathname", "why": "Unquoted service paths"},
        {"id": "token", "cmd": "SeImpersonatePrivilege?", "why": "Potato family"},
        {"id": "sam", "cmd": "reg save SAM/SYSTEM (si admin)", "why": "Dump hashes"},
        {"id": "winpeas", "cmd": "winPEAS / Seatbelt", "why": "Enum automatisée"},
    ]
    o = (os_family or "all").lower()
    items = []
    if o in ("all", "linux", "unix"):
        items.append({"os": "linux", "checks": linux})
    if o in ("all", "windows", "win"):
        items.append({"os": "windows", "checks": windows})
    return {
        "title": "Privilege Escalation Playbook",
        "warning": "Commandes d'énumération pour lab/autorisé. Pas d'exploit automatique.",
        "guides": items,
    }


def lateral_guide() -> dict:
    return {
        "title": "Mouvement latéral & Pivot",
        "warning": "Uniquement dans le ROE. Documenter chaque hop.",
        "techniques": [
            {"name": "Pass-the-Hash / Pass-the-Ticket", "tools": "impacket, Rubeus", "note": "Si hashes/tickets obtenus"},
            {"name": "PsExec / WMI / WinRM", "tools": "impacket-psexec, evil-winrm", "note": "Admin rights remote"},
            {"name": "RDP / SSH pivot", "tools": "ssh -D, chisel, ligolo", "note": "Tunnel autorisé"},
            {"name": "SMB shares / DFS", "tools": "smbmap, crackmapexec", "note": "Données sensibles"},
            {"name": "Internal port scan", "tools": "nmap from foothold", "note": "Nouveau segment"},
            {"name": "Credential reuse", "tools": "manual", "note": "Même mdp multi-services"},
            {"name": "Kerberos delegation abuse", "tools": "BloodHound paths", "note": "AD paths"},
        ],
        "checklist": [
            "Cartographier réseaux internes atteints",
            "Inventorier credentials réutilisables",
            "Identifier assets critiques (DC, DB, backup)",
            "Documenter chemins d'attaque (kill chain)",
            "Ne pas toucher hors scope même si accessibles",
        ],
    }
