#!/usr/bin/env bash
# ============================================================
# HARMATTAN-PT — installe TOUS les outils utiles (sans root si possible)
# Usage: bash ~/harmattan-pt/scripts/install-pt-tools.sh
# Optionnel (meilleur) : sudo apt install des paquets système
# ============================================================
set -euo pipefail

HOME_DIR="${HOME}"
TOOLS="${HOME_DIR}/tools/pentest"
LOCAL_BIN="${HOME_DIR}/.local/bin"
DEBS="${HOME_DIR}/tools/debs-extract"
VENV_PY="${HOME_DIR}/harmattan-pt/venv/bin/python"
VENV_PIP="${HOME_DIR}/harmattan-pt/venv/bin/pip"
mkdir -p "$TOOLS" "$LOCAL_BIN" "$DEBS"

export PATH="${LOCAL_BIN}:${HOME_DIR}/go/bin:${PATH}"

echo "══ HARMATTAN-PT tools installer ══"

# --- Python deps ---
if [[ -x "$VENV_PIP" ]]; then
  echo "[*] pip venv PT"
  "$VENV_PIP" install -q 'impacket>=0.11' ldap3 PyYAML termcolor || true
else
  VENV_PY=python3
fi

# --- git clones ---
clone_or_pull() {
  local url="$1" dir="$2"
  if [[ -d "$dir/.git" ]]; then
    git -C "$dir" pull --ff-only -q 2>/dev/null || true
  else
    git clone --depth 1 "$url" "$dir"
  fi
}

echo "[*] enum4linux / enum4linux-ng / smbmap"
clone_or_pull https://github.com/CiscoCXSecurity/enum4linux.git "$TOOLS/enum4linux"
chmod +x "$TOOLS/enum4linux/enum4linux.pl" 2>/dev/null || true
ln -sfn "$TOOLS/enum4linux/enum4linux.pl" "$LOCAL_BIN/enum4linux"

clone_or_pull https://github.com/cddmp/enum4linux-ng.git "$TOOLS/enum4linux-ng"
cat > "$LOCAL_BIN/enum4linux-ng" <<EOF
#!/usr/bin/env bash
export PATH="\$HOME/.local/bin:\$HOME/go/bin:\$PATH"
exec ${VENV_PY} ${TOOLS}/enum4linux-ng/enum4linux-ng.py "\$@"
EOF
chmod +x "$LOCAL_BIN/enum4linux-ng"

clone_or_pull https://github.com/ShawnDEvans/smbmap.git "$TOOLS/smbmap"
cat > "$LOCAL_BIN/smbmap" <<EOF
#!/usr/bin/env bash
export PATH="\$HOME/.local/bin:\$HOME/go/bin:\$PATH"
exec ${VENV_PY} ${TOOLS}/smbmap/smbmap/smbmap.py "\$@"
EOF
chmod +x "$LOCAL_BIN/smbmap"

# --- Extract debs without root (nbtscan, onesixtyone, john, snmp) ---
echo "[*] download/extract debs (no sudo)"
cd /tmp
for pkg in nbtscan onesixtyone john john-data snmp libsnmp40t64 libsnmp-base; do
  apt-get download "$pkg" -qq 2>/dev/null || true
done
for deb in nbtscan_*.deb onesixtyone_*.deb john_*.deb john-data_*.deb snmp_*.deb libsnmp*.deb; do
  [[ -f "$deb" ]] || continue
  dpkg-deb -x "$deb" "$DEBS" 2>/dev/null || true
done

# links
[[ -x "$DEBS/usr/bin/nbtscan" ]] && ln -sfn "$DEBS/usr/bin/nbtscan" "$LOCAL_BIN/nbtscan"
[[ -x "$DEBS/usr/bin/onesixtyone" ]] && ln -sfn "$DEBS/usr/bin/onesixtyone" "$LOCAL_BIN/onesixtyone"

# snmpwalk wrapper
if [[ -x "$DEBS/usr/bin/snmpwalk" ]]; then
  cat > "$LOCAL_BIN/snmpwalk" <<'WRAP'
#!/usr/bin/env bash
ROOT="$HOME/tools/debs-extract"
export LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"
export MIBDIRS="$ROOT/usr/share/snmp/mibs"
exec "$ROOT/usr/bin/snmpwalk" "$@"
WRAP
  chmod +x "$LOCAL_BIN/snmpwalk"
fi

# john portable
if [[ -x "$DEBS/usr/sbin/john" ]]; then
  JHOME="$HOME/tools/john-home"
  mkdir -p "$JHOME/run"
  cp -f "$DEBS/usr/sbin/john" "$JHOME/run/john"
  chmod +x "$JHOME/run/john"
  [[ -f "$DEBS/etc/john/john.conf" ]] && cp -f "$DEBS/etc/john/john.conf" "$JHOME/run/john.conf"
  # charsets
  if [[ -d "$DEBS/usr/share/john" ]]; then
    ln -sfn "$DEBS/usr/share/john" "$JHOME/run/../share" 2>/dev/null || true
    cp -a "$DEBS/usr/share/john/"*.chr "$JHOME/run/" 2>/dev/null || true
    cp -a "$DEBS/usr/share/john/password.lst" "$JHOME/run/" 2>/dev/null || true
  fi
  cat > "$LOCAL_BIN/john" <<'WRAP'
#!/usr/bin/env bash
cd "$HOME/tools/john-home/run" || exit 1
exec ./john "$@"
WRAP
  chmod +x "$LOCAL_BIN/john"
fi

# --- SecLists + exploitdb via git (not always in Ubuntu apt) ---
echo "[*] SecLists (git)"
if [[ ! -d "${HOME_DIR}/tools/SecLists/.git" ]]; then
  git clone --depth 1 https://github.com/danielmiessler/SecLists.git "${HOME_DIR}/tools/SecLists" || true
fi
mkdir -p "${HOME_DIR}/.local/share" "${HOME_DIR}/harmattan-pt/wordlists"
ln -sfn "${HOME_DIR}/tools/SecLists" "${HOME_DIR}/.local/share/seclists"
ln -sfn "${HOME_DIR}/tools/SecLists" "${HOME_DIR}/harmattan-pt/wordlists/seclists"

echo "[*] exploitdb (git) for searchsploit"
if [[ ! -d "${HOME_DIR}/tools/exploitdb/.git" ]]; then
  git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git "${HOME_DIR}/tools/exploitdb" 2>/dev/null \
    || git clone --depth 1 https://github.com/offensive-security/exploitdb.git "${HOME_DIR}/tools/exploitdb" 2>/dev/null \
    || true
fi
if [[ -d "${HOME_DIR}/tools/exploitdb" ]]; then
  cat > "${HOME_DIR}/.searchsploit_rc" <<EOF
files_search="${HOME_DIR}/tools/exploitdb"
nopath=false
EOF
fi

# PATH in profile
if ! grep -q '\.local/bin' "${HOME_DIR}/.bashrc" 2>/dev/null; then
  echo 'export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"' >> "${HOME_DIR}/.bashrc"
fi

# --- Optional system packages with sudo ---
# Ubuntu/Debian: seclists & exploitdb often ABSENT from default repos
# (use git below). Package name is masscan (NOT massscan).
APT_PKGS=(
  nmap smbclient samba-common-bin ldap-utils
  nikto gobuster ffuf whatweb masscan hydra
  sqlmap dirb hashcat sslscan whois dnsutils
  snmp onesixtyone nbtscan john nfs-common
)

if sudo -n true 2>/dev/null; then
  echo "[*] sudo apt (passwordless)"
  sudo -n apt-get update -qq
  for pkg in "${APT_PKGS[@]}"; do
    sudo -n apt-get install -y -qq "$pkg" 2>/dev/null && echo "  ✓ $pkg" || echo "  · skip $pkg"
  done
elif [[ -t 0 ]]; then
  echo "[*] Pour installer système (recommandé), lance:"
  echo "    sudo apt update && sudo apt install -y ${APT_PKGS[*]}"
else
  echo "[i] sudo non dispo — outils user-local dans ~/.local/bin"
fi

echo
echo "══ Inventaire ══"
for t in nmap nuclei gobuster ffuf nikto whatweb sslscan masscan hydra sqlmap \
  smbclient enum4linux enum4linux-ng smbmap nbtscan onesixtyone snmpwalk john \
  subfinder naabu ldapsearch hashcat dig whois; do
  if command -v "$t" >/dev/null 2>&1; then
    echo "  ✓ $t"
  else
    echo "  ✗ $t"
  fi
done

echo
echo "Relance PT:  cd ~/harmattan-pt && ./hpt.sh"
echo "Les outils user-local sont dans: $LOCAL_BIN"
