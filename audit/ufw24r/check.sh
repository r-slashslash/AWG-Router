#!/usr/bin/env bash
# Часть 6б этапа 2.4: настоящий ufw и настоящий источник Amnezia против функций удаления из install.sh
set -uo pipefail
cd "$(dirname "$0")/../.."
fn() { awk -v n="$1" '$0 ~ "^"n"\\(\\) \\{" { print; if ($0 ~ /\}$/) exit; p = 1; next } p { print } p && /^}$/ { exit }' install.sh; }
eval "$(grep -E '^(UFW_MARK|APT_SRC_DIR|APT_KEY_DIRS|APT_LISTS|AMN_PPA)=' install.sh)"
for f in ufw_allow tcp_busy ufw_gone module_there ppa_gone; do eval "$(fn "$f")"; done
AWG_SYS=/sys MODLOAD=/etc/modules-load.d/amneziawg.conf PANIC_CONF=/etc/sysctl.d/90-awg-router-panic.conf
ok() { echo "OK $1"; }; warn() { echo "WARN $1"; }
res() { echo "RESULT $*"; }
has() { ufw show added | grep -Fx -- "$1" >/dev/null; }
check() { if eval "$2"; then res "$1: PASS"; else res "$1: FAIL"; ufw show added; fi; }

ufw --force reset >/dev/null; ufw default deny incoming >/dev/null; ufw allow 22/tcp >/dev/null; ufw --force enable
ufw allow 41000/udp; ufw allow 8443/tcp; ufw allow 80/tcp
echo "--- before"; ufw show added
ufw_allow 41000/udp; ufw_allow 39000/udp; ufw_allow 80/tcp
echo "--- after ufw_allow"; ufw show added; ufw status verbose | head -30
check "marks an existing rule" "has \"ufw allow 41000/udp comment '$UFW_MARK'\" && ! has 'ufw allow 41000/udp'"
check "marks a new rule" "has \"ufw allow 39000/udp comment '$UFW_MARK'\""
check "v6 too" "ufw status | grep -E '^39000/udp \\(v6\\) +ALLOW' >/dev/null"
python3 -m http.server 80 >/dev/null 2>&1 & srv=$!; sleep 1
ufw_gone 8443 51820
echo "--- after ufw_gone (80 listened)"; ufw show added
check "80 kept while listened" "has \"ufw allow 80/tcp comment '$UFW_MARK'\""
check "marked and current gone" "! has \"ufw allow 39000/udp comment '$UFW_MARK'\" && ! has \"ufw allow 41000/udp comment '$UFW_MARK'\" && ! has 'ufw allow 8443/tcp'"
check "foreign stays" "has 'ufw allow 22/tcp'"
check "no v6 left" "! ufw status | grep -E '^(39000|41000)/udp' >/dev/null"
kill "$srv"; sleep 1
ufw_gone ''
check "80 gone when free" "! ufw show added | grep -E '^ufw allow 80/tcp' >/dev/null"
ufw --force disable
ufw_allow 1234/udp
echo "--- inactive"; ufw show added
check "inactive: marked" "has \"ufw allow 1234/udp comment '$UFW_MARK'\""
ufw_gone ''
check "inactive: removed" "! has \"ufw allow 1234/udp comment '$UFW_MARK'\""

# источник Amnezia так, как его ставит установщик на Ubuntu (add-apt-repository)
for i in 1 2 3; do add-apt-repository -y ppa:amnezia/ppa >/dev/null 2>&1 && break; sleep 15; done
echo "--- source"; grep -rlE "$AMN_PPA" /etc/apt 2>/dev/null; ls /etc/apt/trusted.gpg.d /usr/share/keyrings | grep -i amnezia; ls /var/lib/apt/lists | grep -i amnezia
check "module_there sees the source" "module_there"
ppa_gone
echo "--- after ppa_gone"; grep -rl amnezia /etc/apt 2>/dev/null; ls /var/lib/apt/lists | grep -i amnezia
check "no source, key or lists left" "! grep -rqil amnezia /etc/apt && ! ls /var/lib/apt/lists | grep -qi amnezia && ! ls /usr/share/keyrings | grep -qi amnezia"
apt-get update 2>&1 | tee /tmp/upd.log | tail -3
check "apt update clean" "! grep -qi amnezia /tmp/upd.log && ! grep -qiE '^(E|W):' /tmp/upd.log"
ufw --force reset >/dev/null; ufw --force disable >/dev/null
