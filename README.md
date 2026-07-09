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
- Modules: recon, nmap, enum, CVE/NVD, web analyzer, AD probe, wireless survey, Nuclei, exploit research (searchsploit)  
- **Import nmap XML**, full-scope multi-target scan  
- Findings lifecycle: open / fixed / accepted / retest  
- Reports: **HTML · PDF · DOCX · JSON** (client-ready)  
- Async jobs with progress & cancel  

---

## Quick start

```bash
git clone https://github.com/Life-Is-Nothing/harmattan-pt.git
cd harmattan-pt
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
sudo apt install nmap whois   # recommended
./hpt.sh
```

Open **http://127.0.0.1:8090**

Optional: install [Nuclei](https://github.com/projectdiscovery/nuclei) for template scanning.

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
