#!/usr/bin/env bash
# Старые системы целиком (QEMU, audit/kern/boot.sh): внутрь — весь клон с .git и свой Python 3.13 для скриптов стенда (у установщика — python
# самой системы: он первым в PATH не стоит). Docker ставит сам установщик панели, как у людей.
S="ssh -i key -p 2222 -o StrictHostKeyChecking=no -o LogLevel=ERROR -o ServerAliveInterval=15 root@127.0.0.1"
if [ "$1" = setup ]; then
  set -e
  python3 -m pip install -q uv && python3 -m uv python install 3.13 --install-dir "$PWD/vmpy"
  $S 'mkdir -p /root/src /root/py; tar -C /root/py -xf -' < <(tar -C vmpy -cf - .)
  git ls-files | grep -vE '^(audit|\.github)/' | tar -cf .code.tar -T -      # архив кода собирает раннер: git старых систем чужую папку не читает, а на Debian 11 его и не поставить
  tar --exclude=./disk.img --exclude=./seed.img --exclude=./vmpy -cf - . | $S 'tar -C /root/src -xf -'
  $S bash -s <<'V'
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release; echo "$PRETTY_NAME, $(uname -r)"
systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null
[ "$VERSION_CODENAME" = bullseye ] && sed -i '/security/d' /etc/apt/sources.list
for i in 1 2 3; do apt-get -o DPkg::Lock::Timeout=300 update -qq && break; sleep 10; done
for p in curl iproute2 iptables nftables wireguard-tools ufw ca-certificates python3 git; do   # по одному: Debian 11 без хранилища обновлений часть не ставит
  command -v "$p" >/dev/null || apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends "$p" >/dev/null || echo "not installed: $p"
done
P=$(ls -d /root/py/cpython-3.13*/bin | head -1); mkdir -p /root/wrap; ln -sf "$P/python3.13" /root/wrap/python3
/root/wrap/python3 --version; python3 --version; nft --version
sysctl -w net.netfilter.nf_log_all_netns=1
chown -R root:root /root/src; tar -tf /root/src/.code.tar | wc -l
V
  exit
fi
shift; E=$1; shift
# вывод — в файл: пробы и сайт, запущенные стендом, держали бы соединение ssh открытым и после его конца
$S "cd /root/src && env PATH=/root/wrap:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin $E bash audit/m6/st.sh $* >/root/st.out 2>&1 </dev/null; echo rc=\$?; cat /root/st.out"
