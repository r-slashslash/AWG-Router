#!/usr/bin/env bash
# ВРЕМЕННО, проверка Я, часть 8а: шаги в виртуальной машине (audit/ya8a/boot.sh).
#   vm.sh setup                    — внутрь только код и свой Python 3.13 для скриптов стенда: система остаётся чистой, как у человека
#   vm.sh tools                    — пакеты, которые нужны стенду (не для y8clean: там их ставят после снимка)
#   vm.sh run "<ПЕРЕМЕННЫЕ>" <цепочка>
#   vm.sh boot                     — настоящая перезагрузка (reboot)
#   vm.sh cuts "<ПЕРЕМЕННЫЕ>" "<команда>:<шаг> …" — обрыв питания на каждом шаге: обрыв, загрузка, взгляд, та же команда ещё раз, взгляд
S="ssh -i key -p 2222 -o StrictHostKeyChecking=no -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 root@127.0.0.1"
REFS="PANEL_REF=${PANEL_REF:-} PANELX_REF=${PANELX_REF:-} PANELO_REF=${PANELO_REF:-}"
step() { # $1 переменные, $2 цепочка; вывод — в файл: пробы стенда держали бы ssh открытым
  timeout 5400 $S "cd /root/src && env PATH=/root/wrap:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin F2_LOGS=/root/y8 $REFS $1 bash audit/m6/st.sh chain $2 >/root/st.out 2>&1 </dev/null; echo \"chain $2: rc=\$?\"; cat /root/st.out"
}
up() { # ждать другую загрузку: $1 — прежний boot_id
  local b i
  for i in $(seq 1 120); do
    b=$($S 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null)
    [ -n "$b" ] && [ "$b" != "$1" ] && { $S 'for i in $(seq 1 60); do systemctl is-system-running 2>/dev/null | grep -qE "running|degraded" && break; sleep 2; done; echo "booted: $(systemctl is-system-running)"'; return 0; }
    sleep 3
  done
  echo "RESULT the machine did NOT boot again"; tail -40 serial.log; return 1
}
bid() { $S 'cat /proc/sys/kernel/random/boot_id'; }
case $1 in
  setup)
    set -e
    python3 -m pip install -q uv && python3 -m uv python install 3.13 --install-dir "$PWD/vmpy"
    $S 'mkdir -p /root/src /root/py; tar -C /root/py -xf -' < <(tar -C vmpy -cf - .)
    git ls-files | grep -vE '^(audit|\.github)/' | tar -cf .code.tar -T -
    tar --exclude=./disk.img --exclude=./opt.img --exclude=./seed.img --exclude=./vmpy --exclude=./.git --exclude=./key -cf - . | $S 'tar -C /root/src -xf -'
    $S 'P=$(ls -d /root/py/cpython-3.13*/bin | head -1); mkdir -p /root/wrap; ln -sf "$P/python3.13" /root/wrap/python3; chown -R root:root /root/src; . /etc/os-release; echo "$PRETTY_NAME, $(uname -r), curl: $(command -v curl || echo none), iptables: $(command -v iptables || echo none), nft: $(command -v nft || echo none), python3: $(command -v python3 || echo none), apt timers: $(systemctl is-active apt-daily.timer unattended-upgrades | tr "\n" " ")"' ;;
  tools)
    $S bash -s <<'V'
export DEBIAN_FRONTEND=noninteractive
for i in 1 2 3; do apt-get -o DPkg::Lock::Timeout=300 update -qq && break; sleep 10; done
for p in curl iproute2 iptables nftables wireguard-tools conntrack ca-certificates; do dpkg -s "$p" >/dev/null 2>&1 || apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends "$p" >/dev/null || echo "not installed: $p"; done
sysctl -w net.netfilter.nf_log_all_netns=1
V
    ;;
  run) step "$2" "$3" ;;
  logs) timeout 600 $S "cd /root/src && env PATH=/root/wrap:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin F2_LOGS=/root/y8 $2 bash audit/m6/st.sh logs >/root/logs.out 2>&1 </dev/null; cat /root/logs.out" ;;
  boot) b=$(bid); $S 'sync; systemctl reboot' || true; up "$b" ;;
  btn) b=$(bid); step "$2" "${3:-y9vmbtn}"; grep -a '^CUT ' serial.log | tail -1 | sed 's/^/RESULT /'; up "$b" || exit 1; step "$2" "${4:-y9vmsee}" ;;      # проверка Я, 8б
  cuts)
    for x in $3; do
      one=0; [ "${x:0:1}" = + ] && { one=1; x=${x:1}; }      # «+» — после обрыва не повторять: следующий обрыв в списке — уже повтор
      [ "$x" = base ] && { step "$2" y8base; continue; }
      case "$x" in run:*) step "$2" "${x#run:}"; continue ;; boot) b=$(bid); $S 'sync; systemctl reboot' || true; up "$b"; continue ;; esac
      cmd=${x%%:*}; cut=${x#*:}; echo "RESULT ==== $cmd, power lost at $cut"
      b=$(bid); step "$2 VAR=$cmd CUT=$cut" y8cutvm; grep -a '^CUT ' serial.log | tail -1 | sed 's/^/RESULT /'
      nb=$(bid 2>/dev/null); if [ "$nb" = "$b" ]; then echo "RESULT $cmd $cut: the power was not cut (the step was not seen)"; else up "$b" || exit 1; fi
      step "$2 VAR=$cmd:$cut" "$(case "$cmd" in un|new) echo y8look ;; *) echo y8after ;; esac)"; [ "$one" = 1 ] || step "$2 VAR=$cmd" y8again
    done ;;
esac
