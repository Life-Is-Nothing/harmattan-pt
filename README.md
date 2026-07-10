# ⬡ HARMATTAN-PT — Full-Spectrum Pentest Platform

[![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python&logoColor=white)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Ethics](https://img.shields.io/badge/Use-Authorized%20only-orange)](#ethics)

**Authorized penetration testing platform** covering the full engagement lifecycle:  
scope → recon → scanning → enum → web → AD → vulns → findings → checklist → **professional reports**.

> Part of the [HARMATTAN Suite](https://github.com/Life-Is-Nothing/harmattan-suite)

---

## Highlights

- **Engagements** with mandatory legal authorization gate  
- **PTES-style checklist** (65+ items)  
- Modules: recon, nmap, enum, CVE/NVD, web, dirbust, nikto, whatweb, sslscan, subfinder, smb, **enum4linux-ng**, smbmap, SNMP, NFS, DB ports, **cloud recon**, AD, **BloodHound import**, Nuclei, wireless, OWASP seed, coverage score, retest plan  
- **Full pipeline** : recon → nmap → enum → vulns → web stack → cloud → Windows enum → AD/SMB → SNMP/NFS/DB → auth → coverage  
- **Import nmap XML**, full-scope multi-target scan  
- Findings auto + manuels · Reports **HTML · PDF · DOCX · JSON**  
- Async jobs with progress & cancel  

### Install tools (recommandé)

```bash
# 1) enum4linux + smbmap + wordlists (user, sans root)
bash ~/harmattan-pt/scripts/install-pt-tools.sh

# 2) Paquets système Ubuntu (sudo) — noms CORRECTS :
sudo apt update
sudo apt install -y nmap whois dnsutils smbclient samba-common-bin ldap-utils \
  nikto gobuster ffuf sslscan whatweb masscan hydra sqlmap \
  snmp onesixtyone nbtscan john nfs-common

# ⚠ Ubuntu n'a PAS les paquets « seclists » ni « exploitdb » par défaut
# ⚠ orthographe : masscan (pas massscan)
# SecLists / exploitdb : via le script install (git) ou :
#   git clone --depth 1 https://github.com/danielmiessler/SecLists.git ~/tools/SecLists
# searchsploit est déjà dispo (snap) chez toi

# Go tools (si besoin) — déjà souvent dans ~/go/bin :
# nuclei subfinder naabu
```

Wrappers installés dans `~/.local/bin` (enum4linux, enum4linux-ng, smbmap).

---

## Quick start

```bash
git clone https://github.com/Life-Is-Nothing/harmattan-pt.git
cd harmattan-pt
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
bash scripts/install-pt-tools.sh
./hpt.sh
```

Open **http://127.0.0.1:8090** — cartes **18 enum4linux**, **19 smbmap**, **20 Windows enum**.

---

## Workflow

1. Create engagement → add scope targets  
2. Validate **legal authorization** (required for active modules)  
3. Run pipeline or individual modules  
4. Manage findings + checklist  
5. Export professional report  

---

## What it does *not* do

- No automated exploitation / reverse shells  
- No mass password spraying by default  
- No deceptive phishing kits  

Manual techniques remain documented for **authorized** use only.

---

## Suite

| Repo | Role |
|---|---|
| [harmattan](https://github.com/Life-Is-Nothing/harmattan) | LAN/Wi‑Fi recon |
| [harmattan-locate](https://github.com/Life-Is-Nothing/harmattan-locate) | Consent location |
| [harmattan-hub](https://github.com/Life-Is-Nothing/harmattan-hub) | Hub & alerts |

---

## Author

**Mohamed Adoungouss Ibrahim** · NACF · Niger  
[@Life-Is-Nothing](https://github.com/Life-Is-Nothing)

## License

MIT — see [LICENSE](LICENSE)
