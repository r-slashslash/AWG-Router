# Шаги стенда внутри ВМ. REC=on|off — ставит ли apt рекомендованные пакеты; META=yes|no — установщик ставит заголовки вида ядра
# вместе с модулем (yes — код ветки, no — та же ветка без этого шага). Итог — строки RESULT.
export DEBIAN_FRONTEND=noninteractive
cd /root/src
R() { echo "RESULT $*"; }
nocolor() { sed 's/\x1b\[[0-9;]*m//g'; }
inst() { # $1 — метка: настоящий установщик так, как его зовёт кнопка панели (kernelmod.start), и что сказала бы панель
  rm -f /root/k.log
  { AWGR_YES=y AWGR_WHY=1 bash /root/src/install.sh --install-kernel; echo "exit=$?"; } >>/root/k.log 2>&1
  echo "----- $1: install.sh --install-kernel (uname -r: $(uname -r))"
  nocolor < /root/k.log
  python3 /root/src/audit/kold/panel.py /root/k.log
  local why cmd code
  code=$(grep -oE '^exit=[0-9]+' /root/k.log | tail -1); why=$(grep -E '^why=' /root/k.log | tail -1)
  R "$1 $code ${why:-why=none}"
}
case $1 in
setup)
  . /etc/os-release; echo "$PRETTY_NAME, $(uname -r)"
  systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
  systemctl disable --now unattended-upgrades 2>/dev/null || true
  if [ "$REC" = off ]; then echo 'APT::Install-Recommends "false";' > /etc/apt/apt.conf.d/99norec; fi
  if [ "$META" = no ]; then
    python3 - <<'EOF'
p = "/root/src/install.sh"
s = open(p).read()
a = s.index("  # kernel headers of its kind too")
b = s.index("|| true\n", a) + len("|| true\n")
open(p, "w").write(s[:a] + s[b:])
print("the kind's headers step removed")
EOF
  fi
  for i in 1 2 3; do apt-get -o DPkg::Lock::Timeout=300 update -qq && break; sleep 10; done
  R "setup rec=$REC meta=$META kernel=$(uname -r)"
  ;;
old)
  if apt-cache show "linux-headers-$(uname -r)" >/dev/null 2>&1; then R "old HEADERS-IN-LISTS yes (the image's kernel is current)"; else R "old HEADERS-IN-LISTS no"; fi
  dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' 'linux-image-*' 'linux-headers-*' 2>/dev/null
  apt-cache madison linux-image-cloud-amd64 linux-headers-cloud-amd64
  inst old
  ;;
pending)
  run=$(dpkg-query -W -f='${Version}' "linux-image-$(uname -r)")
  # только пакеты (у madison есть и строки исходников) и без backports: обычное обновление сервера берёт trixie и trixie-security
  vers=$(apt-cache madison linux-image-cloud-amd64 | grep ' Packages$' | grep -v bpo | awk '{print $3}' | sort -uV)
  newest=$(tail -1 <<<"$vers")
  mid=$(while read -r v; do dpkg --compare-versions "$v" gt "$run" && dpkg --compare-versions "$v" lt "$newest" && echo "$v"; done <<<"$vers" | tail -1)
  [ -n "$mid" ] || mid=$newest
  echo "running $run, mid $mid, newest $newest"
  apt-get install -y -qq -o DPkg::Lock::Timeout=300 "linux-image-cloud-amd64=$mid" >/dev/null 2>&1 || apt-get install -y -qq "linux-image-cloud-amd64=$mid"
  ls /boot/vmlinuz-*
  R "pending installed=$mid newest=$newest"
  inst pending
  ;;
built)
  inst built
  dkms status
  if dpkg-query -W -f='${db:Status-Abbrev}' linux-headers-cloud-amd64 2>/dev/null | grep -q '^ii'; then R "built KIND-HEADERS installed"; else R "built KIND-HEADERS no"; fi
  dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' 'linux-headers-*' 2>/dev/null
  cat /sys/module/amneziawg/version 2>/dev/null && R "built MODULE $(cat /sys/module/amneziawg/version)" || R "built MODULE none"
  ;;
newer)
  # обновление ядра так, как его делает сервер: то, что стоит, — до новой версии (новые пакеты, которые тянут мета-пакеты, — тоже)
  apt-get install -y -qq -o DPkg::Lock::Timeout=300 --only-upgrade linux-image-cloud-amd64 linux-headers-cloud-amd64 2>&1 | tail -20
  new=$(ls /boot/vmlinuz-* | sed 's,.*/vmlinuz-,,' | sort -V | tail -1)
  echo "newest kernel in /boot: $new"
  dkms status
  ls -l "/lib/modules/$new/updates/dkms/" 2>/dev/null
  if ls "/lib/modules/$new/updates/dkms/amneziawg.ko"* >/dev/null 2>&1; then R "newer DKMS-REBUILT yes ($new)"; else R "newer DKMS-REBUILT no ($new)"; fi
  ;;
final)
  modprobe amneziawg 2>&1
  if [ -f /sys/module/amneziawg/version ]; then R "final MODULE-AFTER-UPDATE $(cat /sys/module/amneziawg/version) on $(uname -r)"
  else R "final MODULE-AFTER-UPDATE none on $(uname -r)"; fi
  inst final
  ;;
bp12)   # проверка Щ, Щ3.01: Debian 12 на ядре 6.12, как его ставили год назад (снимок репозитория), а в нынешних списках его заголовков уже нет
  R "bp12 the 6.12 kernel in Debian 12's own lists, no backports: $(apt-cache policy linux-image-6.12-cloud-amd64 | awk '/Candidate/{print $2}'); $(apt-cache madison linux-image-6.12-cloud-amd64 | head -2 | tr -s ' ' | tr '\n' ';')"
  for d in 20261101T000000Z 20261015T000000Z 20260915T000000Z 20261120T000000Z; do      # ядро 6.12 из СВОЕГО репозитория безопасности Debian 12, каким он был тогда
    echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/$d bookworm-security main" >/etc/apt/sources.list.d/snap.list
    apt-get update -qq; v=$(apt-cache madison linux-image-6.12-cloud-amd64 | grep "$d" | grep Packages | awk '{print $3}' | head -1); echo "$d: 6.12 of that day: ${v:-none}"; [ -n "$v" ] || continue
    k=$(apt-cache show "linux-image-6.12-cloud-amd64=$v" | sed -n 's/^Depends:.*\(linux-image-6[^ ,]*\).*/\1/p' | head -1)
    apt-get install -y -qq "linux-image-6.12-cloud-amd64=$v" "$k" 2>&1 | tail -3; ls /boot/vmlinuz-6.1[2-9]* >/dev/null 2>&1 || continue
    rm -f /etc/apt/sources.list.d/snap.list; apt-get update -qq; apt-cache show "linux-headers-${k#linux-image-}" >/dev/null 2>&1 || break      # заголовков в нынешних списках уже нет — то, что нужно
    echo "$k: its headers are still in the lists"
  done
  rm -f /etc/apt/sources.list.d/snap.list; apt-get update -qq; ls /boot/vmlinuz-*; R "bp12 installed: $(ls /boot/vmlinuz-* | sed 's,.*/vmlinuz-,,' | sort -V | tail -1); meta packages: $(dpkg-query -W -f='${Package}=${Version} ' 'linux-image-*amd64' 2>/dev/null)" ;;
loop)   # $2 раз: «Установить модуль» → ровно та команда, что в ответе (без «&& reboot» — его делает in.sh)
  inst "loop $2"
  cmd=$(grep -E '^why=old ' /root/k.log | tail -1 | sed 's/^why=old //; s/ && reboot$//'); [ -n "$cmd" ] || { R "loop $2 no command"; exit 0; }
  before=$(uname -r); bash -c "$cmd" >/root/cmd.log 2>&1; R "loop $2 running $before; the command: rc=$? kernels in /boot: $(ls /boot/vmlinuz-* | sed 's,.*/vmlinuz-,,' | sort -V | tr '\n' ' ')"
  tail -n 25 /root/cmd.log | cut -c1-300; for p in linux-image-6.12-cloud-amd64 linux-headers-6.12-cloud-amd64; do echo "--- $p"; apt-get install -s "$p" 2>&1 | tail -n 14; apt-cache policy "$p" | head -8; apt-cache depends "$p"; done ;;
esac
