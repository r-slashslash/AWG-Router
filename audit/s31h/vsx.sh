# shellcheck shell=bash
# ВРЕМЕННЫЙ: выходы SOCKS5 на тестовом VPS (этап 3.1, часть 3г). Подключается из audit/vps25/vps.sh: шаги sx-*. Основа — audit/s31h/sx.sh.
# Скорость — audit/s31h/nt (nt.c): сайт и прокси на C, клиенты AmneziaWG ядра в 40 мс, прокси в 20 мс; всё на том же одном ядре.
#   usp — без правил по сайтам (адрес сразу в программу выхода); usq — сайт sy.test правилом по сайтам в тот же выход (S7) и сайт не из
#   списка (S8): его посредник открывает сам, а правила по адресам ведут в выход SOCKS5.
LOGS=$L; HOSTCONF=/etc/amnezia/amneziawg/awg0.conf; SXBIN=$P/bin/f2-
S7=203.0.113.86; S8=203.0.113.87
jqp() { jq_py "$@"; }
hostip() { echo "$HIP"; }
in_ns() { local w=$1; shift; nsenter -t "$(docker inspect -f '{{.State.Pid}}' "$w")" -n -- "$@"; }
# shellcheck source=/dev/null
. "$SRC/audit/s31h/sx.sh"
SXC() { sx_cli usa 10.246.0 "{}" TLUB "$S3" -; sx_cli usb 10.246.1 "{}" NM "$S4" sx.test; sx_cli usd 10.246.3 "{}" NM "$S6" sd.test; sx_cli usc 10.246.2 '{}' TU "$S5" -; }
vsx_stop() { pkill -f 'sxprobe.py' 2>/dev/null; sleep 2; }
vsx_prep() { # после prep: выход с логином (питон — пробы), быстрый выход (C — скорость), клиенты
  cp "$P/bin/amneziawg-go" "$P/bin/f2-awg-go"; cp "$P/bin/awg" "$P/bin/f2-awg"; modprobe sch_netem 2>/dev/null
  # проверка прокси панелью (1.1.1.1:443) — в самой сети прокси: из России до него может не быть дороги
  ip netns add upx 2>/dev/null; ip netns exec upx ip link set lo up; ip netns exec upx ip addr add 1.1.1.1/32 dev lo 2>/dev/null
  nohup ip netns exec upx python3 "$SRC/tests/e2e_servers.py" http chk 1.1.1.1 >/dev/null 2>&1 &
  sx_up; vsx_stop
  local u l m c="\"socks5://sxuser:sxpass@$PX:1082\""; cp "$SXH/nt" "$P/bin/nt"; chmod 755 "$P/bin/nt"
  [ "$SXK" = wg ] && c=$(wgx_conf c3 10.97.0.4)
  u=$(api POST upstreams "{\"name\": \"sox-fast\", \"config\": $c, \"fallback\": \"block\"}" | jqp 'd["id"]'); echo "$u" >"$L/sx-u3"
  l=$(api POST lists '{"kind": "domains", "source": "sy.test", "name": "sy"}' | jqp 'd["id"]')
  vsx_load
  SXENG=kernel SXMASK=32 SXMTU=1420 sx_cli usp 10.246.4 "{\"outbound\": \"up:$u\", \"rules_mode\": \"custom\", \"rules\": []}" - "$S7" -
  SXENG=kernel SXMASK=31 SXMTU=1420 sx_cli usq 10.246.5 "{\"outbound\": \"up:$u\", \"rules_mode\": \"custom\", \"rules\": [{\"lists\": [\"$l\"], \"outbound\": \"up:$u\"}]}" - "$S7" -
  local i; for i in usp usq; do for m in "${i}0" "netns:$i:${i}1"; do
    case "$m" in netns:*) ip netns exec "$i" tc qdisc replace dev "${m##*:}" root netem delay 20ms limit 100000 ;; *) tc qdisc replace dev "$m" root netem delay 20ms limit 100000 ;; esac; done; done
  res "vsx: speed clients: $(for i in usp usq; do ip netns exec "$i" ip -d link show "${i}w" 2>/dev/null | grep -oE 'amneziawg|tun ' | head -1; done | tr '\n' ' ') netem $(tc qdisc show dev usp0 | head -1 | cut -c1-80)"
}
vsx_load() { # сайт и прокси на C (снова — после живучести «job»)
  ip netns exec usite ip addr add "$S7/24" dev usite1 2>/dev/null; ip netns exec usite ip addr add "$S8/24" dev usite1 2>/dev/null
  pgrep -f "$P/bin/nt site" >/dev/null || nohup ip netns exec usite "$P/bin/nt" site "$S7" "$S8" >/dev/null 2>&1 &
  [ "$SXK" = wg ] || pgrep -f "$P/bin/nt proxy" >/dev/null || NAMEIP=$S7 nohup ip netns exec upx "$P/bin/nt" proxy "$PX" 1082 sxuser sxpass >/dev/null 2>&1 &
  tc qdisc replace dev px0 root netem delay 10ms limit 100000; ip netns exec upx tc qdisc replace dev px1 root netem delay 10ms limit 100000
  sleep 1
}
vsx_buf() { # $1 клиенту, $2 прокси и сайту — потолок буферов TCP стенда, КБ: память TCP у ядра одна на машину, а у людей сайт, прокси и клиент — не здесь
  local n k m; for n in usp usq upx usite; do for k in rmem wmem; do
    case "$n" in us[pq]) m=$(($1 * 1024)) ;; *) m=$(($2 * 1024)) ;; esac
    ip netns exec "$n" sh -c "echo '4096 $([ $k = rmem ] && echo 131072 || echo 16384) $m' >/proc/sys/net/ipv4/tcp_$k"
  done; done
}
vsx_one() { # $1 сеть, $2 сайт, $3 имя, $4 сколько → Мбит/с
  ip netns exec "$1" env HOSTHDR="$3" "$P/bin/nt" down "$2" "$4" 12 5 2>&1 | tail -1
}
vsx_speed() { # $1 метка: три дороги × 1, 8, 32 загрузки, два круга; память программ и ядра при 32
  local r n k v t mp; vsx_stop; vsx_load
  for i in $(seq 1 60); do v=$(ip netns exec usp env HOSTHDR=x.test timeout 8 "$P/bin/nt" ttfb "$S7" 1 1 q 2>/dev/null); case "$v" in *'"n": 1'*) break ;; esac; sleep 1; done
  res "$1: vsx ready after ${i}: $v"
  for k in "plain usp $S7 x.test" "name usq $S7 sy.test" "addr usq $S8 other.test"; do
    # shellcheck disable=SC2086
    set -- "$1" $k; res "$1: vsx $2 first byte, ms: $(ip netns exec "$3" env HOSTHDR="$5" timeout 60 "$P/bin/nt" ttfb "$4" 1 15 q 2>&1 | tail -1)"
  done
  for r in 1 2; do for n in 1 8 32; do [ "$n" = 32 ] && vsx_buf 1024 256 || vsx_buf 2048 1024; for k in "plain usp $S7 x.test" "name usq $S7 sy.test" "addr usq $S8 other.test"; do
    # shellcheck disable=SC2086
    set -- "$1" $k
    t=$(awk '/^cpu /{print $2+$3+$4+$7+$8, $2+$3+$4+$5+$6+$7+$8}' /proc/stat)
    [ "$n" = 32 ] && { python3 "$SXH/vmem.py" 16 >"$L/vmem.out" 2>&1 & mp=$!; }
    v=$(vsx_one "$3" "$4" "$5" "$n")
    res "$1: vsx round $r $2 x$n: $v cpu $(awk -v a="$t" '/^cpu /{split(a, b, " "); printf "%d%%", 100 * ($2+$3+$4+$7+$8 - b[1]) / ($2+$3+$4+$5+$6+$7+$8 - b[2] + 1)}' /proc/stat)"
    [ "$n" = 32 ] && { wait "$mp"; res "$1: vsx round $r $2 x32 memory: $(tail -1 "$L/vmem.out")"; }
    sleep 4
  done; done; done
  SXC >/dev/null; t=$(sx_wait 90) && res "$1: vsx probes again (${t}s)" || res "$1: FAIL vsx probes: $(sx_say)"; sx_base
}
vsx_upd() { # $1 метка шага upd, $2 архив, $3 версия, $4 вид хвостов
  local t; sx_base; upd "$1" "$2" "$3"
  t=$(sx_wait 180) && res "$1: vsx all through the proxy again (${t}s)" || res "$1: FAIL vsx not through the proxy: $(sx_say)"
  sleep 15; sx_win "$1"; sx_left "$1" "$4"; sx_probe "$1"; sx_mem "$1"; noip <"$DIR/data/pull.log" >/dev/null 2>&1; return 0
}
vsx_clean() { # сети, процессы и правила iptables этой части
  vsx_stop; pkill -f "$P/bin/nt" 2>/dev/null; pkill -f 'sxsite.py' 2>/dev/null; pkill -f 'e2e_servers.py socks 198.51.100.2' 2>/dev/null; pkill -f 'e2e_servers.py http chk' 2>/dev/null; pkill -f "$P/bin/f2-awg-go" 2>/dev/null
  local n t; for n in usa usb usc usd usp usq upx; do ip netns del "$n" 2>/dev/null; ip link del "${n}0" 2>/dev/null; done; ip link del px0 2>/dev/null
  for t in 'filter DOCKER-USER' 'filter FORWARD' 'nat POSTROUTING'; do
    # shellcheck disable=SC2086
    set -- $t; iptables -t "$1" -S "$2" 2>/dev/null | grep -E -- '-[io] (px0|us[abcdpq]0) |-s (10\.246\.|198\.51\.100\.0/30|10\.8\.0\.0/16 -d 203\.0\.113\.)' | sed 's/^-A /-D /' | while read -r r; do iptables -t "$1" $r; done
  done
  for t in 1 2 3 4 5; do sleep 2; rmmod sch_netem 2>/dev/null; lsmod | grep -q '^sch_netem' || break; done
  res "vsx clean: netns [$(ip netns list 2>/dev/null | tr '\n' ' ')] rules left $(iptables-save 2>/dev/null | grep -cE 'px0|us[abcdpq]0|10\.246\.')"
}
