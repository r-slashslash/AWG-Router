# shellcheck shell=bash disable=SC2154
# ВРЕМЕННЫЙ стенд проверки Ч, часть 1а: шаги DNS на тестовом VPS (подключается из audit/vps25/vps.sh). Программа DNS — app/dnsproxy_rec.py
# (dnsproxy.py как есть + запись в data/rec). Основа нагрузки — audit/vps24 этапа 2.4 (dnsg, dotg, hostg, dnsload, фаза h).
A="$SRC/audit/ch1a"; REC="$DIR/data/rec"; [ -d "$DIR/data" ] && mkdir -p "$REC"
in_ns() { local p; p=$(docker inspect -f "{{.State.Pid}}" "$1" 2>/dev/null); shift; [ -n "$p" ] && [ "$p" != 0 ] && nsenter -t "$p" -n "$@"; }
pause() { pkill -STOP -f "python3 $P/(probe|spoll|sprobe)\.py" 2>/dev/null; }
resume() { pkill -CONT -f "python3 $P/(probe|spoll|sprobe)\.py" 2>/dev/null; }
dq() { ip netns exec "$1" python3 "$A/dq.py" "${3:-$DNSIP}" "$2" 1 2>&1; }
dnsstate() {
  res "$1: DNS programs [$(python3 "$A/memwatch.py" pids)]"
  res "$1: Server tab DNS $(api GET server | python3 -c 'import json, sys
d = json.load(sys.stdin)
keep = ("client_dns", "panel_dns", "panel_dns_enc", "panel_dns_addrs", "panel_dns_state")
print(json.dumps({k: d.get(k) for k in keep})[:700])' | noip)"
}
setdns() { # $1 doh|dot|plain $2 серверы
  res "setdns $1: $(api PUT server "{\"client_dns\": \"$2\", \"panel_dns\": true, \"panel_dns_enc\": \"$1\", \"confirm\": true}" | head -c 160 | noip)"
  for i in $(seq 1 60); do sleep 1; dq ucli "z$i$RANDOM.awgr6.test" | grep -q '^RC3' && break; done
  res "setdns $1: a new name answered after ${i}s"; sleep 4
}
load1() { # $1 метка, $2 сеть, $3 в секунду, $4 с, $5 повторы
  REPEAT=${5:-0} DUMP="$L/dump.json" ip netns exec "$2" python3 "$A/dnsload.py" "$DNSIP" "$3" "$4" awgr6.test "$1" 5 >"$L/dl.txt" 2>&1
  grep '^RESULT' "$L/dl.txt" | sed "s/^RESULT /RESULT $MODE /" | tee -a "$L/results.txt"
  if ! grep -q '^RESULT.*no answer in 5 s: 0$' "$L/dl.txt" || grep -q 'RC2' "$L/dl.txt"; then
    grep '^T ' "$L/dl.txt" | grep -v 'none 0$' | head -8
    sleep 2; python3 "$A/rsum.py" "$REC" "$L/dump.json" "$1" | noip | tee -a "$L/rsum.txt"
  fi
  find "$REC" -name 'rec-*.jsonl' -mmin +6 -delete
}
addsrv() { # $1 адрес сервера в VPN: клиенту — маршрут и AllowedIPs (запросы к адресу из конфига)
  grep -q "$1/32" "$P/ucli0.conf" || sed -i "s#^AllowedIPs = .*#&, $1/32#" "$P/ucli0.conf"
  ip netns exec ucli "$P/bin/awg" setconf ucli0 "$P/ucli0.conf"; ip netns exec ucli ip route replace "$1/32" dev ucli0
}
case "$STEP" in
dlist)  # список 300 000 доменов «Напрямую» (в нём awgr6.test и ya.ru)
  python3 - "$P/big.txt" <<'PY'
import sys
with open(sys.argv[1], "w") as f:
    f.write("awgr6.test\nya.ru\n")
    for i in range(299998):
        f.write(f"n{i}.d{i % 997}.awgr6-list.net\n")
PY
  pkill -f "http.server --bind 127.0.0.1 8091" 2>/dev/null
  systemd-run --unit=awgr25-list python3 -m http.server --bind 127.0.0.1 8091 --directory "$P" >/dev/null 2>&1
  sleep 1
  big=$(api POST lists '{"kind": "domains", "source": "http://127.0.0.1:8091/big.txt", "name": "big300k"}' | jq_py 'd["id"]') \
    || { res "dlist: FAIL the list was not added"; exit 1; }
  echo "$big" >"$P/big"
  r=$(api PUT routing "{\"default\": \"up:$(cat "$P/eid")\", \"rules\": [{\"lists\": [\"$(cat "$P/lid2")\"], \"outbound\": \"direct\"}, {\"lists\": [\"ru\"], \"outbound\": \"direct\", \"enabled\": true}, {\"lists\": [\"$big\"], \"outbound\": \"direct\"}]}")
  echo "$r" | grep -q http_error && res "dlist: FAIL routing $(echo "$r" | head -c 300)"
  t0=$(date +%s)
  for i in $(seq 1 60); do dq ucli "y$i$RANDOM.awgr6.test" | grep -q '^RC3' && break; sleep 5; done
  res "dlist: a name of the list answered after $(( $(date +%s) - t0 ))s: [$(dq ucli "q$RANDOM.awgr6.test")] ya.ru [$(dq ucli ya.ru)] vk.com (Default - the dead exit) [$(dq ucli vk.com)] canary [$(dq ucli use-application-dns.net)]"
  dnsstate dlist ;;

n30)  # $3 метка, $4 doh|dot, $5 серверы, $6 кругов по 300/с × 20 с, $7 кругов по 100/с × 30 с
  lab=$3; pause; setdns "$4" "$5"
  python3 "$A/memwatch.py" $(( ($6 * 27) + ($7 * 37) )) 1 "$MODE $lab" >"$L/mw.txt" 2>&1 &
  mw=$!
  for k in $(seq 1 "$6"); do load1 "$lab 300/s #$k" ucli 300 20; sleep 3; done
  for k in $(seq 1 "$7"); do load1 "$lab 100/s #$k" ucli 100 30; sleep 3; done
  wait "$mw"; grep -E "dnsproxy|sniproxy|panel" "$L/mw.txt" | tee -a "$L/results.txt"
  dnsstate "$lab"; resume ;;

hops)  # $3 метка, $4 кругов по 300/с × 20 с: где теряются запросы (режим хоста) — счётчики каждого участка
  lab=$3; pause; setdns dot "1.1.1.1, 9.9.9.9"
  res "$lab: net.core.rmem_default $(sysctl -n net.core.rmem_default), netdev_max_backlog $(sysctl -n net.core.netdev_max_backlog), client amneziawg-go $(pgrep -fc "$P/bin/amneziawg-go"), awg0 $(ethtool -i awg0 2>/dev/null | head -1)"
  python3 "$A/hops.py" $(( $4 * 27 + 20 )) "$L/hops.jsonl" >"$L/hops.err" 2>&1 &
  hp=$!; sleep 2
  for k in $(seq 1 "$4"); do
    load1 "$lab 300/s #$k" ucli 300 20
    t0=$(sed -n 's/^S .* start \([0-9.]*\)$/\1/p' "$L/dl.txt" | head -1)
    grep -q '^RESULT.*no answer in 5 s: 0$' "$L/dl.txt" || python3 "$A/hsum.py" "$L/hops.jsonl" "$t0" 20 "$lab #$k" | tee -a "$L/rsum.txt"
    [ "$k" = 1 ] && python3 "$A/hsum.py" "$L/hops.jsonl" "$t0" 20 "$lab #$k (any)" | head -1
    sleep 1
  done
  kill "$hp" 2>/dev/null; cat "$L/hops.err" | head -5; resume ;;

rcv)  # кандидат исправления Ч1а.07: очередь приёма 2 МБ у программы — та же нагрузка, ждать 0 выброшенных
  touch "$REC/rcvbuf"
  kill -9 "$(python3 "$A/memwatch.py" pids | sed -n 's/.*dnsproxy\[[^]]*\]=\([0-9]*\).*/\1/p')"; sleep 3
  for i in $(seq 1 80); do dq ucli "k$i$RANDOM.awgr6.test" | grep -q '^RC3' && break; sleep 1; done
  res "rcv: the program is back after ${i} tries: $(grep 'rec: receive queue' "$DIR/data/logs/dnsproxy.log" | tail -n 3 | tr '\n' ' ')" ;;

hdl)  # 1б.09: посредник правил по доменам на 1 vCPU — соединения TCP 80 по имени из списка 300 000 (через посредника) и к порту 8088 (мимо него)
  pause
  ip netns exec usite python3 "$A/hsrv.py" "$S2" 80 >/dev/null 2>&1 &
  ip netns exec usite python3 "$A/hsrv.py" "$S2" 8099 >/dev/null 2>&1 &
  sleep 1
  for r in "20 20" "100 20" "200 20"; do
    set -- $r
    for pt in 8099 80; do
      python3 "$A/memwatch.py" "$(( $2 + 2 ))" 1 "$MODE hdl port $pt $1/s" >"$L/mw.txt" 2>&1 & mw=$!
      ip netns exec ucli python3 "$A/hcli.py" "$S2" "$pt" "$1" "$2" | sed "s/^/RESULT $MODE hdl $([ "$pt" = 80 ] && echo 'through the handler' || echo 'past the handler'): /" | tee -a "$L/results.txt"
      wait "$mw"; grep -E "sniproxy|dnsproxy" "$L/mw.txt" | tee -a "$L/results.txt"; sleep 3
    done
  done
  pkill -f "$A/hsrv.py"; resume ;;

ct)  # таблица соединений ядра (nf_conntrack_max): новые соединения одного клиента против всех остальных — как есть и с большим пределом
  pause; ulimit -n 65536
  K=net.netfilter.nf_conntrack_max; max0=$(sysctl -n $K); echo "$max0" >"$P/ctmax"
  res "ct: $K $max0, buckets $(sysctl -n net.netfilter.nf_conntrack_buckets), hashsize $(cat /sys/module/nf_conntrack/parameters/hashsize), time_wait $(sysctl -n net.netfilter.nf_conntrack_tcp_timeout_time_wait) s, established $(sysctl -n net.netfilter.nf_conntrack_tcp_timeout_established) s, udp $(sysctl -n net.netfilter.nf_conntrack_udp_timeout)/$(sysctl -n net.netfilter.nf_conntrack_udp_timeout_stream) s, $(grep MemTotal /proc/meminfo | tr -s ' '), records now $(sysctl -n net.netfilter.nf_conntrack_count)"
  ip netns exec usite python3 "$A/hsrv.py" "$S2" 8099 >/dev/null 2>&1 &
  sleep 1
  ip netns exec usite python3 "$A/hold.py" srv "$S2" 8097 >/dev/null 2>&1 &
  GW=$(ip netns exec usite ip -4 route show default | awk '{print $3; exit}'); PP=$(envget PANEL_PORT)
  SSHP=$(ss -ltnpH 2>/dev/null | awk '/sshd/ {n = split($4, a, ":"); print a[n]; exit}')
  probe3() { # соединения к самой машине снаружи (SSH, порт панели) раз в секунду, с адреса SITE2: $1 секунд; «отказ» — тоже ответ машины
    ip netns exec usite python3 - "$GW" "$PP" "${SSHP:-22}" "$S2" "$1" <<'PY'
import collections, socket, sys, time
gw, pp, sp, me, secs = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], float(sys.argv[5])
r, bad = {"ssh": [], "panel": []}, []
t0 = time.time()
while time.time() - t0 < secs:
    for n, p in (("ssh", sp), ("panel port", pp)):
        t = time.time() - t0
        try:
            with socket.create_connection((gw, p), 2, source_address=(me, 0)):
                r.setdefault(n, []).append("ok")
        except OSError as e:
            r.setdefault(n, []).append(type(e).__name__)
            if n == "ssh":
                bad.append(round(t))
    time.sleep(1)
print("to the machine itself: " + ", ".join(f"{k} {dict(collections.Counter(v))}" for k, v in r.items() if v) + f"; ssh failed at {bad}")
PY
  }
  round() { # $1 метка, $2.. команда нагрузки
    local w=$1; shift
    sleep 130
    local dm; dm=$(dmesg | grep -c 'table full')
    python3 "$A/ctwatch.py" 45 "$w" >"$L/ctw.txt" 2>&1 & local c=$!
    probe3 40 >"$L/ctp.txt" 2>&1 & local q=$!
    ip netns exec uwg python3 "$A/hcli.py" "$S2" 8099 2 40 >"$L/ctn.txt" 2>&1 & local n=$!
    REPEAT=0 ip netns exec ucli python3 "$A/dnsload.py" "$DNSIP" 5 40 awgr6.test "names of the same client" 5 >"$L/ctd.txt" 2>&1 & local d=$!
    "$@" >"$L/ctl.txt" 2>&1
    wait $c $q $n $d
    { sed "s|^|ct $w, the load: |" "$L/ctl.txt"; sed "s|^|ct $w, the other client (WireGuard): |" "$L/ctn.txt"; sed "s|^|ct $w, |" "$L/ctp.txt"
      grep '^RESULT' "$L/ctd.txt" | sed "s|^RESULT |ct $w, |"; sed "s|^|ct |" "$L/ctw.txt"; echo "ct $w: kernel lines 'table full' +$(( $(dmesg | grep -c 'table full') - dm ))"; } \
      | noip | sed "s|^|RESULT $MODE |" | tee -a "$L/results.txt"
  }
  tcp() { ip netns exec ucli python3 "$A/hcli.py" "$S2" 8099 "$1" 40; }
  udp() { ip netns exec ucli python3 "$A/udpnew.py" "$S2" "$1" 40; }
  hold() { ip netns exec ucli python3 "$A/hold.py" cli "$S2" 8097 "$1" 400 42; }
  [ -n "${CT6:-}" ] || round "as it is, TCP 50/s" tcp 50
  round "as it is, TCP 250/s" tcp 250
  round "as it is, UDP 400/s" udp 400
  round "as it is, 8500 connections stay open" hold 8500
  [ -n "${CT6:-}" ] && { pkill -f "$A/hold.py"; pkill -f "$A/hsrv.py"; resume; exit 0; }
  sysctl -qw $K=262144
  round "limit 262144, TCP 250/s" tcp 250
  round "limit 262144, 8500 connections stay open" hold 8500
  sysctl -qw "$K=$max0"; res "ct: $K back to $(sysctl -n $K)"
  pkill -f "$A/hold.py"
  pkill -f "$A/hsrv.py"; resume ;;

ctroom)  # $3 метка (save — запомнить, как было до стенда; back — вернуть): таблица соединений ядра — предел, корзины, память (Ч1а.11)
  m=$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null); b=$(sysctl -n net.netfilter.nf_conntrack_buckets 2>/dev/null)
  [ "$3" = save ] && echo "${m:-none} ${b:-none}" >"$SNAP/ct"
  if [ "$3" = back ] && read -r m0 b0 <"$SNAP/ct" && [ "$m0" != none ]; then
    sysctl -qw "net.netfilter.nf_conntrack_buckets=$b0" "net.netfilter.nf_conntrack_max=$m0"
  fi
  res "ctroom $3: nf_conntrack_max ${m:-none}$([ "$3" = back ] && echo " -> $(sysctl -n net.netfilter.nf_conntrack_max)"), buckets ${b:-none}$([ "$3" = back ] && echo " -> $(sysctl -n net.netfilter.nf_conntrack_buckets)"), records $(sysctl -n net.netfilter.nf_conntrack_count 2>/dev/null), $(grep -E 'MemTotal|MemAvailable' /proc/meminfo | tr -s ' ' | tr '\n' ' '), up $(cut -d. -f1 /proc/uptime)s, sysctl.d of the panel [$(grep -l nf_conntrack /etc/sysctl.d/* 2>/dev/null | tr '\n' ' ')], the panel's log [$(grep -h conntrack "$DIR"/data/logs/*.log 2>/dev/null | tail -n 2 | cut -c1-160 | tr '\n' ' ')]" ;;

two)  # $3 метка, $4 кругов: те же 300 новых имён в секунду, но от двух клиентов по 150 (один клиент — не сервер с сотнями людей: места делятся по клиентам)
  lab=$3; pause; setdns dot "1.1.1.1, 9.9.9.9"
  api PUT "clients/$(qk "$(cat "$P/pk-wg")")" '{"outbound": "direct", "rules_mode": "inherit"}' | head -c 100; echo; sleep 12
  for k in $(seq 1 "$4"); do
    ip netns exec uwg python3 "$A/dnsload.py" "$DNSIP" 150 20 awgr6.test "$lab #$k: WireGuard client 150/s" 5 >"$L/two-w.txt" 2>&1 &
    ip netns exec ucli python3 "$A/dnsload.py" "$DNSIP" 150 20 awgr6.test "$lab #$k: AmneziaWG client 150/s" 5 >"$L/two-a.txt" 2>&1
    wait; grep -h '^RESULT' "$L/two-a.txt" "$L/two-w.txt" | sed "s/^RESULT /RESULT $MODE /" | tee -a "$L/results.txt"; sleep 4
  done
  res "$lab: counters $(python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print({k: d[k] for k in ("queries", "busy", "client_full", "inflight_full", "recent", "errors") if k in d})' "$(ls "$DIR"/data/run/dns-stats.json /run/awg-router/dns-stats.json /run/awgr/dns-stats.json 2>/dev/null | head -1)" 2>/dev/null)"; resume ;;

rcvsize)  # очередь приёма сокетов :53 программы (Ч1а.07): rb — то, что дало ядро
  res "rcvsize: UDP sockets on :53: $(ss -lunpmH 'sport = :53' 2>/dev/null | tr '\n' ' ' | grep -oE '(dnsproxy|python3|rb[0-9]+|,d[0-9]+)' | tr '\n' ' '), net.core.rmem_max $(sysctl -n net.core.rmem_max), rmem_default $(sysctl -n net.core.rmem_default)" ;;

ct6)  # таблица соединений после исправления: те же нагрузки, что в ct, без прежних пределов
  CT6=1 bash "$0" "$MODE" ct ;;

ptr)  # $3 метка, $4 doh|dot, $5 серверы: клиент WireGuard шлёт обратные имена (0, 10, 30, 60 в секунду), клиент AmneziaWG — 10 обычных имён в секунду (Ч1а.05)
  lab=$3; pause; setdns "$4" "$5"
  api PUT "clients/$(qk "$(cat "$P/pk-wg")")" '{"outbound": "direct", "rules_mode": "inherit"}' | head -c 100; echo; sleep 12
  for r in 0 10 30 60; do
    [ "$r" = 0 ] || REPEAT=5 ip netns exec uwg python3 "$A/dnsload.py" "$DNSIP" "$r" 30 PTR "$lab: WireGuard client reverse names $r/s" 8 >"$L/ptr.txt" 2>&1 &
    REPEAT=1 ip netns exec ucli python3 "$A/dnsload.py" "$DNSIP" 10 30 awgr6.test "$lab: AmneziaWG client 10/s next to $r reverse names/s" 8 >"$L/dl.txt" 2>&1
    wait %1 2>/dev/null; wait
    grep -h '^RESULT' "$L/dl.txt" | sed "s/^RESULT /RESULT $MODE /" | tee -a "$L/results.txt"
    [ "$r" = 0 ] || grep -h '^RESULT' "$L/ptr.txt" | sed "s/^RESULT /RESULT $MODE /" | tee -a "$L/results.txt"
    sleep 12
  done
  dnsstate "$lab"; resume ;;

reread)  # $3 метка: полные перечитывания под нагрузкой (SIGHUP раз в 2 с) — сколько стоит цикл, потери, соединения
  lab=$3; pause
  pid=$(python3 "$A/memwatch.py" pids | sed -n 's/.*dnsproxy\[[^]]*\]=\([0-9]*\).*/\1/p')
  ( sleep 4; for k in 1 2 3 4 5 6 7 8; do kill -HUP "$pid"; sleep 2; done ) &
  load1 "$lab under a full re-read every 2 s" ucli 100 24
  python3 "$A/rsum.py" "$REC" "$L/dump.json" "$lab re-reads" | noip
  res "$lab: descriptors of the program $(ls /proc/"$pid"/fd 2>/dev/null | wc -l)"; resume ;;

moveg)  # $3 host | container: переход режима
  t0=$(date +%s.%N); mark "reconfigure to $3 mode"
  AWGR_MODE="$3" AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$L/reconf.log" 2>&1
  res "moveg $3: reconfigure rc=$? in $(since "$t0")s"; hide_secrets "$DIR"; tail -n 3 "$L/reconf.log" | noip
  echo "$3" >"$P/mode"
  t=$(wait_panel 1.27.0 300) && res "moveg $3: the panel sees the server after ${t}s" || res "moveg $3: FAIL the panel does NOT see the server"
  live 7200
  t=$(wait_site2 180) && res "moveg $3: the AmneziaWG client reaches SITE2 (${t}s)" || res "moveg $3: FAIL AmneziaWG: SITE2 NOT reached"
  t=$(wait_wg 180) && res "moveg $3: the WireGuard client reaches SITE2 (${t}s)" || res "moveg $3: FAIL the WireGuard client: SITE2 NOT reached"
  dnsstate "moveg $3" ;;

swdns)  # $3 метка: выключатели под непрерывными новыми именами — потери, тот же процесс, полное или лёгкое перечитывание
  lab=$3; pause; p0=$(python3 "$A/memwatch.py" pids)
  sw() { sleep "$1"; mark "$lab: $2"; local a; a=$(date +%s.%N); r=$(api PUT server "$3"); res "$lab: $2 answered in $(since "$a")s: $(echo "$r" | head -c 90 | noip)"; }
  ( sw 6 "WireGuard off" '{"wg": {"on": false}, "confirm": true}'; sw 14 "WireGuard on" '{"wg": {"on": true}, "confirm": true}'
    sw 14 "SOCKS5 off" '{"socks": {"on": false}}'; sw 14 "SOCKS5 on" '{"socks": {"on": true}}' ) &
  load1 "$lab AmneziaWG 50/s under WireGuard and SOCKS5 off-on" ucli 50 70
  python3 "$A/rsum.py" "$REC" "$L/dump.json" "$lab switches" | noip | tee -a "$L/results.txt"
  wait %1 2>/dev/null; res "$lab: programs [$p0] -> [$(python3 "$A/memwatch.py" pids)]"; resume ;;

stopr)  # 1б.23: «Вернуть всё напрямую» и docker compose stop под проходом и нагрузкой — сколько до правил «напрямую», код выхода
  res "stopr: on_stop: $(api PUT settings '{"on_stop": "restore"}' | head -c 80)"; sleep 15; resume
  srv=$(api GET server | python3 -c 'import json, sys
d = json.load(sys.stdin); a = d.get("panel_dns_addrs") or [d.get("panel_dns_addr")]; print(a[0] if a else "")')
  echo "$srv" >"$P/srvdns"
  addsrv "$srv"
  for k in 1 2 3; do
    ip netns exec ucli python3 "$A/dqw.py" fresh "$srv" "$DNSIP" 0.2 50 "$L/dqw-$k.log" >/dev/null 2>&1 &
    ip netns exec ucli python3 "$A/dnsload.py" "$DNSIP" 100 12 awgr6.test "stop $k" 5 >/dev/null 2>&1 &
    sleep 6; api POST reapply '{}' >/dev/null 2>&1 &
    t0=$(date +%s.%N); mark "docker compose stop #$k"
    (cd "$DIR" && docker compose stop awg-router >/dev/null 2>&1 || docker stop awg-router >/dev/null 2>&1)
    res "stopr #$k ($(nmode)): stop took $(since "$t0")s, exit code $(docker inspect -f '{{.State.ExitCode}}' awg-router)"
    sleep 12
    res "stopr #$k: DNS without the panel: server address [$(dq ucli "s$RANDOM.awgr6.test" "$srv")] typed in [$(dq ucli "s$RANDOM.awgr6.test")]; nft [$(nft list tables 2>/dev/null | grep awgr | tr '\n' ' ')]"
    python3 - "$L/dqw-$k.log" "$t0" <<'PY' | sed "s/^/RESULT $MODE stopr #$k: /" | tee -a "$L/results.txt"
import sys
t0 = float(sys.argv[2]); bad = []; n = 0
for ln in open(sys.argv[1]):
    p = ln.split()
    if len(p) < 4 or p[0] == "#":
        continue
    t = float(p[0]) - t0
    if 0 <= t:
        n += 1
        if "srv=to" in ln or "srv=sf" in ln or "srv=err" in ln:
            bad.append(round(t, 1))
print(f"asks of the server address after the stop {n}, without a name {len(bad)}: {bad[:1]}..{bad[-1:]} s")
PY
    (cd "$DIR" && docker compose start awg-router >/dev/null 2>&1 || docker start awg-router >/dev/null 2>&1)
    t=$(wait_panel 1.27.0 300); sleep 20
  done ;;

awayboot)  # 1б.04, 1б.14: «Вернуть всё напрямую», панель не запускается при загрузке — настоящая перезагрузка
  docker update --restart=no awg-router >/dev/null; mark "the panel will not start at boot"
  res "awayboot ($(nmode)): panel policy $(cst awg-router)" ;;

awaypost)  # после загрузки без панели: имена клиента — по адресу сервера и вписанный; потом запуск панели — снова её программа
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 120 ]; do sleep 3; done
  srv=$(cat "$P/srvdns"); addsrv "$srv"
  res "awaypost ($(nmode)): panel $(cst awg-router), AmneziaWG $(hmode && systemctl is-active awg-quick@awg0 || cst amnezia-awg2), router $(cst awg-router-net)"
  for i in $(seq 1 60); do r=$(dq ucli "a$RANDOM.awgr6.test" "$srv"); case $r in RC*) break ;; esac; sleep 1; done
  res "awaypost: no panel - the server address [$r] (looked ${i}s), typed in [$(dq ucli "a$RANDOM.awgr6.test")], canary [$(dq ucli use-application-dns.net "$srv")]"
  res "awaypost: SITE1 (the dead exit's site; everything direct is the owner's choice here): $(tail -n 1 "$L/probe.log")"
  ip netns exec ucli python3 "$A/dqw.py" one "$srv" "$DNSIP" 0.2 70 "$L/dqw-one.log" >/dev/null 2>&1 &
  ip netns exec ucli python3 "$A/dqw.py" fresh "$srv" "$DNSIP" 0.2 70 "$L/dqw-fresh.log" >/dev/null 2>&1 &
  sleep 5; docker update --restart=always awg-router >/dev/null; t0=$(date +%s.%N); docker start awg-router >/dev/null
  t=$(wait_panel 1.27.0 300) && res "awaypost: the panel started, sees the server after ${t}s" || res "awaypost: FAIL the panel"
  wait
  python3 - "$L/dqw-one.log" "$L/dqw-fresh.log" "$t0" <<'PY' | sed "s/^/RESULT $MODE awaypost: /" | tee -a "$L/results.txt"
import re, sys
t0 = float(sys.argv[3])
for f in sys.argv[1:3]:
    first = None; after = {}
    for ln in open(f):
        p = ln.split()
        if not p or p[0] == "#":
            continue
        t = float(p[0]) - t0
        m = re.search(r"can=(\w+)", ln)
        v = m[1] if m else "?"
        if t > 0 and v == "nx" and first is None:
            first = round(t, 1)
        if t > 30:
            after[v] = after.get(v, 0) + 1
    print(f"{f.split('-')[-1]}: the panel's program answers again (canary NXDOMAIN) from +{first} s; canary answers after +30 s {after}")
PY
  res "awaypost: nft tables [$(nft list tables 2>/dev/null | grep awgr | tr '\n' ' ')] in the router [$(in_ns awg-router-net nft list tables 2>/dev/null | grep awgr | tr '\n' ' ')]"
  api PUT settings '{"on_stop": "keep"}' >/dev/null; sleep 5 ;;

rsums) [ -f "$P/ctmax" ] && sysctl -qw "net.netfilter.nf_conntrack_max=$(cat "$P/ctmax")"; cat "$L/rsum.txt" 2>/dev/null | tail -n 250; rm -rf "$REC"; pkill -f "http.server --bind 127.0.0.1 8091"; systemctl stop awgr25-list.service 2>/dev/null; true ;;
*) echo "unknown step $STEP"; exit 2 ;;
esac
