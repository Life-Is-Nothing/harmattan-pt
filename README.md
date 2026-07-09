# HARMATTAN-PT v2 — Full PTES Penetration Testing Platform

Plateforme qui couvre **tout le cycle d’un pentest professionnel** (PTES / OWASP / Kill Chain).

> ⚠️ **Autorisation écrite obligatoire** avant tout scan actif.

---

## Couverture complète d’un pentest

| # | Phase | Modules intégrés |
|---|---|---|
| 1 | Pré-engagement | Engagements, ROE, NDA checklist, auth légale bloquante |
| 2 | Recon / OSINT | DNS, WHOIS, subdomains brute, **crt.sh**, dig MX/NS/TXT |
| 3 | Scanning | Host discovery, nmap multi-profils |
| 4 | Énumération | Banners, SMB |
| 5 | Vulnérabilités | **CVE NVD**, misconfigs services, NSE |
| 6 | Web OWASP | Headers, cookies, TLS, paths, forms, tech fingerprint |
| 7 | Active Directory | Ports DC, LDAP, SMB null, méthodo abuse paths |
| 8 | Auth / Passwords | Surface auth, **hash identifier**, méthodo crack offline |
| 9 | Wireless | Détection tools/ifaces, méthodo WPA/WPS/EAP |
| 10 | Exploitation | **searchsploit** research + règles PoC (pas d’auto-exploit) |
| 11 | Post-exploit | Guide privesc Linux/Windows |
| 12 | Latéral / Pivot | Techniques + checklist |
| 13 | Social Engineering | Campagne autorisée (plan, métriques) |
| 14 | Reporting | HTML + JSON, findings, preuves |

**Checklist méthodologique : 65 items** couvrant toutes les phases.

**⚡ Pipeline complet** enchaîne :
Recon → Nmap → Enum → Vuln/CVE → Web → AD → Creds → Wireless → findings auto.

---

## Lancer

```bash
cd ~/harmattan-pt
./hpt.sh
# → http://127.0.0.1:8090
```

Optionnel :
```bash
sudo apt install nmap whois dnsutils ldap-utils smbclient exploitdb aircrack-ng
export NVD_API_KEY=...   # accélère CVE
```

---

## Ce qui reste volontairement manuel

- Exploitation réelle / reverse shells  
- Password spray massif / brute online  
- Phishing opérationnel (planifié seulement)  
- BloodHound collect (méthodo documentée)  

→ Documente dans **Findings** + **Preuves**, puis exporte le **Rapport**.

---

## Structure

```
modules/
  recon/     scan/     enum/     vuln/
  web/       ad/       creds/    password/
  wireless/  exploit/  privesc/  methodo/
  post/      report/
```

**Version :** 2.0.0 · NACF · Audit éthique uniquement
