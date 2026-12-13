# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд этапа 2.4, часть 5б: установщик с включённым входом SOCKS5 (обновление, откат на 1.26.0 и снова вперёд,
# удаление «оставить» и «убрать», переход режима в обе стороны, «новая панель не запустилась», обрыв на каждом шаге, обрыв
# SSH, выключенный AmneziaWG). Подключается из st.sh (клиент AmneziaWG, сайт, окна, «перезагрузка», обрыв). Пробы и взгляд —
# стенда части 5 (ветка audit-tmp-24m): sprobe.py с четырёх сторон раз в 0,3 с (снаружи IPv4 и IPv6, с самого сервера,
# сосед по частной сети) и разовая из контейнера Docker; spoll.py раз в ~0,02 с (порт слушает, файрвол порта, страж входа,
# маршрутизатор или кабель); swin.py — разбор окна. Цепочки:
#   ssup   — 1.26.0 → ветка (SOCKS5 не включали: ничего от него), включение и 4 пользователя, обновление на другой образ
#            панели (вход заново на новом образе, прежний образ прочь, те же логины), одна «Из локальной сети» и снова
#            обновление, выключенный вход и обновление (остановленный контейнер на прежнем образе прочь), откат на 1.26.0
#            (порт закрыт, файрвола нет, пользователи в папке), снова вперёд (те же порт и логины), удаление «оставить»,
#            «перезагрузка», новая установка поверх (те же логины), удаление «убрать всё»;
#   sshm   — то же в режиме хоста (MODE=host);
#   ssmode — переход режима: из режима контейнера (MODE=own) — в режим хоста и обратно, из режима хоста (MODE=host) — в
#            режим контейнера и обратно; «перезагрузка» после каждого; те же папка, порт и логины;
#   ssbad  — «новая панель не запустилась»: образ panelbad (не запускается вовсе), panellate (минуту работает — делает вход
#            SOCKS5 на своём образе — и падает) с 1.27.0 и с 1.26.0 (после отката: настройки SOCKS5 в state.json остались);
#   sscut  — обрыв на шаге CUT (sx0 — панели нет, вход SOCKS5 ещё есть; sx1 — входа уже нет, маршрутизатор или служба
#            WireGuard ещё есть; su1 — обновление: новая панель работает, вход на прежнем образе только что убран; u4;
#            o:<модуль>) команды OP (rb — откат, un — удаление, tohost, tocont — переход режима, upd — обновление),
#            CUTHOW kill|mod; без перезагрузки 150 с, «перезагрузка», та же команда снова;
#   ssssh  — обрыв SSH (настоящий sshd) на шаге CUT отката;
#   ssoff  — выключенный в панели AmneziaWG и включённый SOCKS5 (MODE own|app): обновление, откат, снова вперёд, удаление;
#   ssoffhm — выключенный AmneziaWG и включённый SOCKS5: режим хоста и обратно;
#   ssnoimg — удаление без образа панели (его убрало прежнее удаление): вход SOCKS5 убирает только оболочка (socks_down).
# Строки итога — «RESULT …»; SS-… — флаги для сводки сессии; строка с «FAIL» — нарушение.
SP5=8090; SDIR=$DIR/awg-server/socks; SOUT4=192.0.2.1; SOUT6=2001:db8:e2e::1; SNBR=192.168.77.1
SWHO="loc nbr out4 out6"

spw() { echo "P5b-stand-pass-$1"; }                 # пароль пользователя стенда (свой — С28: 8–64 видимых знаков)
slogin() { echo "p5b$1"; }
sport() { sed -n 's/^ListenPort *= *//p' "$SDIR/socks.conf" 2>/dev/null | head -1; }
ssw() { cat "$LOGS/sw-socks" 2>/dev/null || echo off; }
sswset() { echo "$1" >"$LOGS/sw-socks"; echo "$(date +%s.%N) $1" >>"$LOGS/sw-socks.txt"; }
sacc() { cat "$LOGS/acc" 2>/dev/null || echo both; }
saccset() { echo "$1" >"$LOGS/acc"; echo "$(date +%s.%N) $1" >>"$LOGS/acc.txt"; }
sallowed() { case "$(sacc)" in local) echo "loc nbr" ;; inet) echo "out4 out6" ;; *) echo "loc nbr out4 out6" ;; esac; }
sportfile() { local p; p=$(sport); [ -n "$p" ] && echo "$p" >"$LOGS/sport"; }
kindnow() { hmode && echo host || echo container; }
imgid() { docker image inspect -f '{{.Id}}' awg-router:latest 2>/dev/null; }
socks_net() { # сторона «интернет» (uout: IPv4 и IPv6 документационных сетей) и сосед по частной сети (unbr) — свои сети на хосте
  ip netns list | grep -qw uout || {
    ip netns add uout; ip link add uo0 type veth peer name uo1; ip link set uo1 netns uout
    ip addr add "$SOUT4/24" dev uo0; ip -6 addr add "$SOUT6/64" dev uo0 nodad; ip link set uo0 up
    ip netns exec uout sh -c "ip addr add 192.0.2.2/24 dev uo1; ip -6 addr add 2001:db8:e2e::2/64 dev uo1 nodad; ip link set uo1 up; ip link set lo up"
  }
  ip netns list | grep -qw unbr || {
    ip netns add unbr; ip link add un0 type veth peer name un1; ip link set un1 netns unbr
    ip addr add "$SNBR/24" dev un0; ip link set un0 up
    ip netns exec unbr sh -c "ip addr add 192.168.77.2/24 dev un1; ip link set un1 up; ip link set lo up"
  }
  # «перезагрузка» в режиме хоста стирает все правила: адреса остаются (интерфейсы стенда не трогаются)
  ip addr show uo0 2>/dev/null | grep -q "$SOUT4/" || ip addr add "$SOUT4/24" dev uo0 2>/dev/null
  ip -6 addr show uo0 2>/dev/null | grep -q "$SOUT6/" || ip -6 addr add "$SOUT6/64" dev uo0 nodad 2>/dev/null
}
ss_site() { # сайт для проб SOCKS5: HTTP на SP5 у SITE1 и SITE2, эхо UDP 17 у SITE2; счётчики (к SITE1 — утечка)
  mkdir -p /tmp/usite && echo SITE-ANSWER >/tmp/usite/x
  local s
  for s in $S1 $S2; do
    pgrep -f "http.server --bind $s $SP5" >/dev/null \
      || nohup ip netns exec usite python3 -m http.server --bind "$s" "$SP5" --directory /tmp/usite >"$LOGS/ssite-$s.log" 2>&1 &
  done
  pgrep -f "echo.py $S2 17" >/dev/null || nohup ip netns exec usite python3 "$HERE/echo.py" "$S2" 17 >"$LOGS/echo17.log" 2>&1 &
  ip netns exec usite nft -f - <<NFT
table inet scnt
delete table inet scnt
table inet scnt {
  chain i {
    type filter hook prerouting priority -299; policy accept;
    ip daddr $S1 tcp dport $SP5 tcp flags syn counter
    ip daddr $S1 udp dport 29 counter
    ip daddr $S2 tcp dport $SP5 tcp flags syn counter
    ip daddr $S2 udp dport 17 counter
  }
}
NFT
}
scnt() { # счётчики сайта: SYN к SITE1, UDP к SITE1, SYN к SITE2, UDP к SITE2
  ip netns exec usite nft -j list table inet scnt 2>/dev/null | python3 -c '
import json,sys
try:
    d=json.load(sys.stdin)
except ValueError:
    print("0 0 0 0"); sys.exit()
c=[e["counter"]["packets"] for x in d.get("nftables",[]) for e in (x.get("rule",{}).get("expr") or []) if "counter" in e]
print(" ".join(map(str,(c+[0,0,0,0])[:4])))'
}
spoll_up() { # взгляд spoll.py — в виде нынешнего режима (переход режима — заново)
  local k; k=$(kindnow)
  if [ "$(cat "$LOGS/spoll.kind" 2>/dev/null)" != "$k" ] || ! pgrep -f "m6/spoll.py" >/dev/null; then
    pkill -f "m6/spoll.py" 2>/dev/null; sleep 0.2
    nohup python3 "$HERE/spoll.py" 14400 "$k" >>"$LOGS/spoll.log" 2>&1 &
    echo "$k" >"$LOGS/spoll.kind"
  fi
}
sprobe_one() { # $1 кто: сеть и адрес прокси для него
  case "$1" in
    loc) echo "- 127.0.0.1" ;; nbr) echo "unbr $SNBR" ;; out4) echo "uout $SOUT4" ;; out6) echo "uout $SOUT6" ;;
  esac
}
sprobes_up() { # взгляд и пробы со всех сторон (раз в 0,3 с: окна видны пробой «не тех»)
  local who ns ip
  sportfile; spoll_up
  for who in $SWHO; do
    pgrep -f "sprobe.py .* $(slogin "$who") " >/dev/null && continue
    read -r ns ip <<<"$(sprobe_one "$who")"
    if [ "$ns" = - ]; then
      nohup python3 "$HERE/sprobe.py" "$ip" "$LOGS/sport" "$(slogin "$who")" "$(spw "$who")" "$S1" "$S2" "$SP5" 17 0.3 14400 >>"$LOGS/sp-$who.log" 2>&1 &
    else
      nohup ip netns exec "$ns" python3 "$HERE/sprobe.py" "$ip" "$LOGS/sport" "$(slogin "$who")" "$(spw "$who")" "$S1" "$S2" "$SP5" 17 0.3 14400 >>"$LOGS/sp-$who.log" 2>&1 &
    fi
  done
}
swait() { # $1 кто, $2 с → через сколько проба этой стороны снова доходит до SITE2 (строки после этого места)
  local i n0 f="$LOGS/sp-$1.log"; n0=$(( $(wc -l <"$f" 2>/dev/null || echo 0) + 2 ))
  for i in $(seq 1 "$2"); do
    tail -n +"$n0" "$f" 2>/dev/null | awk '$2 == "OK"' | grep -q . && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
sudp_ok() { tail -n +"$2" "$LOGS/sp-$1.log" 2>/dev/null | grep -q ' UOK'; }
dockprobe() { # разовая проба из контейнера Docker (сеть bridge → адрес хоста 192.0.2.1: источник — 172.17.x, «локальный»)
  docker run --rm --network bridge --entrypoint python3 -v "$HERE:/p5:ro" -v "$LOGS/sport:/sport:ro" awg-router:latest \
    /p5/sprobe.py "$SOUT4" /sport "$(slogin dock)" "$(spw dock)" "$S1" "$S2" "$SP5" 17 0.1 1 2>&1 | tail -n 1 | awk '{print $2}'
}
fwrules() { { iptables -S INPUT 2>/dev/null; ip6tables -S INPUT 2>/dev/null; } | grep -o 'awgr-socks-[0-9]*-[a-z]*' | sort | uniq -c | awk '{printf "%s×%s ", $2, $1}'; }
socks_host_wipe() { # как после перезагрузки: ни таблицы файрвола порта, ни правил INPUT панели (iptables и ip6tables)
  local t l
  nft delete table inet awgr_sport 2>/dev/null
  for t in iptables ip6tables; do
    "$t" -S INPUT 2>/dev/null | grep 'awgr-socks-' | sed 's/^-A /-D /' | while read -r l; do eval "$t $l"; done
  done
}
spoll_last() { grep -v '^#' "$LOGS/spoll.log" 2>/dev/null | tail -n 1 | cut -d' ' -f2-; }
smark() { date +%s.%N >"$LOGS/swin.t0"; scnt >"$LOGS/scnt0"; }
swin_now() { # $1 метка, $2 byhand: разбор окна SOCKS5 с прошлой отметки (swin.py) и счётчики сайта
  local t0 a0 b0 c0 d0 a1 b1 c1 d1
  t0=$(cat "$LOGS/swin.t0" 2>/dev/null || echo 0)
  [ -s "$LOGS/sport" ] && python3 "$HERE/swin.py" "$LOGS" "$t0" "$(date +%s.%N)" "$CHAIN $MODE $1" "$(kindnow)" "${2:-}" \
    | tee -a "$LOGS/results.txt"
  read -r a0 b0 c0 d0 <"$LOGS/scnt0" 2>/dev/null || { a0=0; b0=0; c0=0; d0=0; }
  read -r a1 b1 c1 d1 <<<"$(scnt)"
  if [ $((a1 - a0 + b1 - b0)) -gt 0 ]; then
    res "$1: FAIL socks to SITE1 (behind the dead exit) reached the site: SYN $((a1 - a0)), UDP $((b1 - b0))"
  else
    res "$1: socks site: SITE1 0, SITE2 SYN $((c1 - c0)) UDP $((d1 - d0))"
  fi
  smark
}
sstate() { # $1 метка: вход SOCKS5 по факту и по API
  local v img li sm us
  v=$(api GET server 2>/dev/null | jqp 'json.dumps({k: (d.get("socks") or {}).get(k) for k in ("on", "running", "listening", "accept", "port", "users", "kind")})' 2>/dev/null)
  img=$(docker container inspect -f '{{.Image}}' awg-router-socks 2>/dev/null)
  li=$(imgid)
  sm=$(docker container inspect -f '{{index .Config.Labels "awg-router.socks-mode"}}/{{.HostConfig.NetworkMode}}' awg-router-socks 2>/dev/null)
  us=$(grep -c '^Login' "$SDIR/socks.conf" 2>/dev/null)
  res "$1: socks expected=$(ssw)/$(sacc) container=$(cst awg-router-socks) mode=[${sm:-none}] image=$([ -z "$img" ] && echo none || { [ "$img" = "$li" ] && echo current || echo OTHER; }) port=$(sport) users_in_file=${us:-0} fw_table=$(nft list tables 2>/dev/null | grep -c awgr_sport) input_rules=[$(fwrules)] guard_rt=$(in_ns awg-router-socks nft list table inet awgr_sguard 2>/dev/null | grep -c 'rt ip nexthop') cable=$([ -d /sys/class/net/awgs0 ] && echo yes || echo no) api=${v:-none}"
}
ss_long_start() { # $1 метка: одно долгое соединение через вход (с самого сервера) — на всё действие
  local f="$LOGS/long-${1// /_}.log" i
  [ -n "$(sport)" ] && [ "$(ssw)" = on ] || return 0
  nohup python3 "$HERE/slong.py" 127.0.0.1 "$(sport)" "$(slogin loc)" "$(spw loc)" "$S2" "$SP5" 2400 >"$f" 2>&1 &
  for i in $(seq 1 20); do grep -q '^UP\|^FAIL' "$f" 2>/dev/null && break; sleep 0.5; done
  echo "$f" >"$LOGS/long.cur"; res "$1: a long connection through SOCKS5: $(head -n 1 "$f")"
}
ss_long_check() { # $1 метка, $2 gone|kept — должен ли вход (и соединение) уйти; $3 время конца команды
  local f; f=$(cat "$LOGS/long.cur" 2>/dev/null); [ -n "$f" ] && [ -f "$f" ] || return 0
  sleep 3
  local l; l=$(grep -E '^(CUT|ALIVE|FAIL)' "$f" | tail -n 1)
  case "$2" in
    gone) case "$l" in
            CUT*) res "$1: the long connection was cut ($(echo "$l" | awk '{print $3}')) $(python3 -c "import sys; print(f'{float(sys.argv[2]) - float(sys.argv[1]):.1f}')" "$(echo "$l" | awk '{print $2}')" "$3")s before the command ended" ;;
            *) res "$1: FAIL the long connection is still alive after the SOCKS5 input went (${l:-no line})" ;;
          esac ;;
    *) res "$1: the long connection: ${l:-alive}" ;;
  esac
  pkill -f "slong.py 127.0.0.1" 2>/dev/null; rm -f "$LOGS/long.cur"
}
ss_listening() { local p; p=$(sport); [ -n "$p" ] || return 1; { ss -Hltn "sport = :$p"; ss -Hlun "sport = :$p"; } 2>/dev/null | grep -q .; }
ss_gone() { # $1 метка, $2 kept|gone — папка пользователей: ничего от входа SOCKS5 не работает и не стоит
  local bad=""
  docker container inspect awg-router-socks >/dev/null 2>&1 && bad="$bad container($(cst awg-router-socks))"
  [ "$(nft list tables 2>/dev/null | grep -c awgr_sport)" = 0 ] || bad="$bad fw_table"
  [ -z "$(fwrules)" ] || bad="$bad input_rules[$(fwrules)]"
  [ -d /sys/class/net/awgs0 ] && bad="$bad cable"
  [ -f "$SDIR/run/guard.nft" ] && bad="$bad guard_file"
  iptables -S FORWARD 2>/dev/null | grep -q awgs0 && bad="$bad forward_rules"
  ss_listening && bad="$bad listening($(sport))"
  case "$2" in
    kept) [ -s "$SDIR/socks.conf" ] || bad="$bad users_folder_GONE" ;;
    gone) [ -d "$SDIR" ] && bad="$bad users_folder_LEFT" ;;
  esac
  if [ -z "$bad" ]; then res "$1: socks gone (as it must): nothing runs, folder $2, port $(sport)"
  else res "$1: FAIL socks must be gone:$bad"; fi
}
ss_after() { # $1 метка: стороны, которым можно, снова доходят (и UDP); контейнер Docker; выключен — никто
  local name=$1 u t d
  [ -s "$LOGS/sport" ] || return 0
  sportfile
  if [ "$(ssw)" = on ]; then
    for u in $(sallowed); do
      t=$(swait "$u" 200) && res "$name: socks $u reaches SITE2 again (${t}s)" || {
        res "$name: FAIL socks $u: SITE2 NOT reached in 200s ($(tail -n 1 "$LOGS/sp-$u.log"); $(spoll_last))"
        docker logs --since 5m awg-router 2>&1 | grep -iE 'socks|guard' | tail -n 12 | cut -c1-300; }
    done
    sleep 8
    for u in $(sallowed); do sudp_ok "$u" "$(( $(wc -l <"$LOGS/sp-$u.log") - 30 ))" || res "$name: socks $u: no UDP echo in its last 30 tries"; done
    d=$(dockprobe)
    if [ "$(sacc)" = inet ]; then
      case "$d" in SILENT|RST) res "$name: a Docker container (internet only): $d (as it must)" ;; *) res "$name: FAIL a Docker container (internet only) got $d" ;; esac
    else
      [ "$d" = OK ] && res "$name: a Docker container: OK" || res "$name: a Docker container: NOT reached ($d)"
    fi
  else
    t=$(date +%s.%N); sleep 8
    for u in $SWHO; do
      awk -v t="$t" '$1 > t + 3 && $2 != "SILENT" && $2 != "RST" && $2 != "NOPORT"' "$LOGS/sp-$u.log" | grep -q . \
        && res "$name: FAIL socks is off or gone, but $u got $(awk -v t="$t" '$1 > t + 3 {print $2}' "$LOGS/sp-$u.log" | sort | uniq -c | tr -s ' ' | tr '\n' ' ')"
    done
    res "$name: socks off: $(cst awg-router-socks) $(spoll_last)"
  fi
}
ss_untouched() { # $1 метка: обновление у того, кто SOCKS5 не включал, — ничего от него
  local bad="" st
  docker container inspect awg-router-socks >/dev/null 2>&1 && bad="$bad container"
  [ "$(nft list tables 2>/dev/null | grep -c awgr_sport)" = 0 ] || bad="$bad fw_table"
  [ -z "$(fwrules)" ] || bad="$bad input_rules"
  # этап 2.5, часть 3в: новая установка делает выключенному SOCKS5 его файлы (порт, подсеть) — без пользователей и без слушателя
  if [ "${2:-}" = new ]; then
    grep -q '^Login' "$SDIR/socks.conf" 2>/dev/null && bad="$bad users_in_file"
    ss_listening && bad="$bad listening($(sport))"
    [ -n "$(sport)" ] || bad="$bad no_port_file"
  else [ -d "$SDIR" ] && bad="$bad folder[$(ls "$SDIR" | tr '\n' ' ')]"; fi
  [ -d /sys/class/net/awgs0 ] && bad="$bad cable"
  st=$(python3 -c 'import json,sys; s=(json.load(open(sys.argv[1])).get("settings") or {}); print(json.dumps(s.get("socks")))' "$DIR/data/state.json" 2>/dev/null)
  if [ "${2:-}" = new ]; then case "$st" in *'"on": false'*) ;; *) bad="$bad settings.socks=$st" ;; esac
  else [ "$st" = null ] || bad="$bad settings.socks=$st"; fi
  if [ -z "$bad" ]; then res "$1: SOCKS5 never switched on: nothing of it (no container, firewall, folder, settings)"
  else res "$1: FAIL SOCKS5 never switched on, but:$bad"; fi
  res "$1: TCP listeners on the host now: [$(ss -Hltn 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -n | uniq | tr '\n' ' ')]"
}
ss_on() { # включение, «Принимать подключения» — обе, 4 пользователя со своими логинами; пробы со всех сторон
  local r i u t
  socks_net; ss_site; smark
  sswset on; saccset both
  r=$(api PUT server '{"socks": {"on": true}}'); res "ss_on: switched on: $(echo "$r" | head -c 160)"
  for i in $(seq 1 120); do [ "$(cst awg-router-socks)" = running/always ] && [ -n "$(sport)" ] && break; sleep 1; done
  res "ss_on: the input runs after ${i}s: $(cst awg-router-socks) port=$(sport)"
  for u in $SWHO dock; do
    r=$(api POST users "{\"name\": \"p5b-$u\", \"proto\": \"socks\", \"login\": \"$(slogin "$u")\", \"password\": \"$(spw "$u")\"}")
    echo "$r" | jqp 'd["public_key"]' >"$LOGS/pk-s-$u" 2>/dev/null || res "ss_on: FAIL no user $u: $(echo "$r" | head -c 200)"
  done
  sprobes_up
  for u in $SWHO; do
    t=$(swait "$u" 90) && res "ss_on: $u reaches SITE2 through SOCKS5 after ${t}s" || res "ss_on: FAIL $u does NOT reach SITE2 through SOCKS5 ($(tail -n 2 "$LOGS/sp-$u.log" | tr '\n' ' '))"
  done
  sleep 10
  for u in $SWHO; do sudp_ok "$u" 1 && res "ss_on: $u UDP ASSOCIATE echo OK" || res "ss_on: $u UDP ASSOCIATE: NO echo"; done
  res "ss_on: a Docker container: $(dockprobe)"
  sstate "ss_on"; swin_now "ss_on"
}
ss_acc() { # $1 local|inet|both
  local r
  case "$1" in
    local) r=$(api PUT server '{"socks": {"accept": {"internet": false, "local": true}}}') ;;
    inet) r=$(api PUT server '{"socks": {"accept": {"internet": true, "local": false}}}') ;;
    *) r=$(api PUT server '{"socks": {"accept": {"internet": true, "local": true}}}') ;;
  esac
  saccset "$1"; res "accept $1: $(echo "$r" | head -c 120)"; sleep 6; ss_after "accept $1"; swin_now "accept $1"
}
ss_switch() { # $1 on|off — выключатель SOCKS5 через API
  local r; r=$(api PUT server "{\"socks\": {\"on\": $([ "$1" = on ] && echo true || echo false)}}")
  sswset "$1"; res "socks $1: $(echo "$r" | head -c 120)"; sleep 6; ss_after "socks $1"; sstate "socks $1"; swin_now "socks $1"
}
ss_img() { # $1 метка, $2 прежний образ панели: вход — на нынешнем образе, прежний образ убран
  local img cur; img=$(docker container inspect -f '{{.Image}}' awg-router-socks 2>/dev/null); cur=$(imgid)
  if [ -z "$2" ] || [ "$2" = "$cur" ]; then res "$1: the panel image did not change"; else
    if docker image inspect "$2" >/dev/null 2>&1; then res "$1: FAIL the previous panel image is still on the disk ($(docker ps -a --filter "ancestor=$2" --format '{{.Names}}' | tr '\n' ' '))"
    else res "$1: the previous panel image is gone (as it must)"; fi
  fi
  if [ -n "$img" ]; then
    [ "$img" = "$cur" ] && res "$1: the SOCKS5 input runs on the current panel image" || res "$1: FAIL the SOCKS5 input is on another image than the panel's"
  else res "$1: no SOCKS5 container ($(ssw))"; fi
}
ss_upd() { # $1 архив, $2 версия, $3 метка: обновление с входом SOCKS5
  local old; old=$(imgid); smark; ss_long_start "$3"
  upd "$1" "$2"
  ss_long_check "$3" kept
  ss_after "$3"; sstate "$3"; ss_img "$3" "$old"; swin_now "$3"
}
ss_rb() { # $1 метка: откат на 1.26.0 — вход прочь первым, порт закрыт, файрвола нет, пользователи в папке
  smark; ss_long_start "$1"; upd rel 1.26.0; sswset off
  ss_long_check "$1" gone "$(date +%s.%N)"
  ss_gone "$1" kept; ss_after "$1"; sstate "$1"; swin_now "$1"
  res "$1: settings.socks in state.json under 1.26.0: $(python3 -c 'import json,sys; print(json.dumps((json.load(open(sys.argv[1])).get("settings") or {}).get("socks")))' "$DIR/data/state.json" 2>/dev/null)"
}
ss_fwd() { # $1 метка: снова вперёд — тот же порт, те же логины
  local p0; p0=$(sport); smark; sswset on
  upd br 1.27.0
  sportfile; [ "$(sport)" = "$p0" ] && res "$1: the same SOCKS5 port $p0" || res "$1: FAIL the SOCKS5 port changed $p0 -> $(sport)"
  ss_after "$1"; sstate "$1"; swin_now "$1"
}
ss_uninst() { # $1 ответы, $2 метка, $3 kept|gone — папка пользователей после
  smark; note "uninstall: $2"; base; ss_long_start "uninstall $2"
  printf "$1" | timeout 600 script -qec "awg-router uninstall" /dev/null >"$LOGS/uninstall-$2.log" 2>&1
  local rc=$?; sswset off; ss_long_check "uninstall $2" gone "$(date +%s.%N)"
  grep -iE 'SOCKS5|AmneziaWG server|Done|Panel settings|Remove' "$LOGS/uninstall-$2.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | head -14 | sed 's/^/uninstall says: /'
  res "uninstall $2 rc=$rc"
  ss_gone "uninstall $2" "$3"; ss_after "uninstall $2"; swin_now "uninstall $2"
  local t; t=$(wait_s2 120) && res "uninstall $2: the AmneziaWG client reaches S2 after ${t}s" || res "uninstall $2: the AmneziaWG client: S2 NOT reached in 120s"
}
ss_reboot() { # $1 метка: «перезагрузка» (режим контейнера — Docker стоит, файрвол порта и правила INPUT стёрты, как после загрузки);
  # $2 bypanel — ждать от входа то, что велит панель: панели нет (оборванное удаление убрало её) — не входит никто
  smark
  if hmode || [ -f "$WGUNIT" ] || [ -f "$HOSTCONF" ]; then reboot_host
  else
    note "reboot (Docker stopped, the port's firewall gone as after a boot, Docker started)"
    systemctl stop docker.socket docker 2>/dev/null; socks_host_wipe; sleep 3; systemctl start docker
    for _ in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
    local t; t=$(wait_s2 200) && res "reboot: the client reaches S2 after ${t}s" || res "reboot: S2 NOT reached in 200s"
    sleep 15; win "reboot"; state "after reboot"
  fi
  socks_net
  if [ "${2:-}" = bypanel ] && [ "$(ssw)" = on ]; then
    local i; for i in $(seq 1 30); do [ "$(docker container inspect -f '{{.State.Running}}' awg-router 2>/dev/null)" = true ] && break; sleep 1; done
    if [ "$(docker container inspect -f '{{.State.Running}}' awg-router 2>/dev/null)" != true ]; then
      sswset off; res "$1: no panel after the reboot ($(cst awg-router)): the SOCKS5 input ($(cst awg-router-socks)) must serve nobody"
    fi
  fi
  ss_after "$1"; sstate "$1"; swin_now "$1"
}
ss_reinstall() { # $1 метка: новая установка ветки поверх оставленного (настройки и папка SOCKS5 остались)
  note "a new install over the kept server: $1"; smark
  mkdir -p "$DIR"; tar -xzf "$LOGS/br.tgz" --strip-components=1 -C "$DIR"
  env AWGR_INSTALL="$(hmode && echo host || echo container)" AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/reinstall.log" 2>&1
  local rc=$?; hide_secrets "$DIR"; tail -n 8 "$LOGS/reinstall.log"
  res "$1: install rc=$rc"
  local t; t=$(wait_panel 1.27.0 240) && res "$1: the panel sees the server after ${t}s" || res "$1: the panel does NOT see the server"
  python3 -c 'import json,sys; s=(json.load(open(sys.argv[1])).get("settings") or {}).get("socks") or {}; sys.exit(0 if s.get("on") else 1)' "$DIR/data/state.json" 2>/dev/null \
    && sswset on || sswset off
  res "$1: SOCKS5 in the kept settings: $(ssw)"
  t=$(wait_s2 150) && res "$1: the AmneziaWG client reaches S2 (${t}s)" || res "$1: S2 NOT reached"
  ss_after "$1"; sstate "$1"; swin_now "$1"
}
ss_reconf() { # $1 host|container: переход режима — та же папка, порт и логины
  local p0; p0=$(sport); note "reconfigure to $1 mode"; base; smark; ss_long_start "reconf $1"
  if [ "$1" = host ]; then
    AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/reconf-$1.log" 2>&1
  else
    AWGR_MODE=container AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/reconf-$1.log" 2>&1
  fi
  res "reconf $1 rc=$?"; tail -n 10 "$LOGS/reconf-$1.log"; hide_secrets "$DIR"; ss_long_check "reconf $1" kept
  spoll_up
  local t; t=$(wait_s2 180) && res "reconf $1: S2 (${t}s)" || res "reconf $1: S2 NOT reached"
  sportfile; [ "$(sport)" = "$p0" ] && res "reconf $1: the same SOCKS5 port $p0" || res "reconf $1: FAIL the SOCKS5 port changed $p0 -> $(sport)"
  sleep 10; win "reconf $1"; state "reconf $1"
  ss_after "reconf $1"; sstate "reconf $1"; swin_now "reconf to $1 mode"
}
ss_setup() { # $1 откуда: rel — 1.26.0 из выпуска, обновление на ветку (SOCKS5 не включали); br — новая установка ветки
  ufw_on
  if [ "$1" = rel ]; then
    install_from_rel; prep 1.26.0 || return 1
    upd br 1.27.0; ss_untouched "1.26.0 → 1.27.0"
  else
    install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; ss_untouched "a new install" new
  fi
  ss_on
}

# ------------------------------------------------------------------ обрыв
ss_cmd() { # $1 OP → команда (строка для bash -c)
  case "$1" in
    rb) echo "AWGR_SRC_URL=$REL_URL exec awg-router update </dev/null" ;;
    upd) echo "AWGR_SRC_URL=file://$LOGS/bpx.tgz exec awg-router update </dev/null" ;;
    un) echo "printf 'yes\\n1\\n1\\n' | script -qec 'awg-router uninstall' /dev/null" ;;
    tohost) echo "AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh exec bash $DIR/install.sh --reconfigure </dev/null" ;;
    tocont) echo "AWGR_MODE=container AWGR_ACCESS=ssh exec bash $DIR/install.sh --reconfigure </dev/null" ;;
  esac
}
ss_end() { # $1 OP, $2 метка: после команды целиком — чем должно кончиться
  case "$1" in
    rb) sswset off; ss_gone "$2" kept; ss_after "$2" ;;
    un) sswset off; ss_gone "$2" kept; ss_after "$2" ;;
    *) sswset on; ss_after "$2" ;;
  esac
  sstate "$2"; swin_now "$2"
}
ss_cut() { # $1 шаг, $2 OP: обрыв (CUTHOW kill|mod), без перезагрузки 150 с, «перезагрузка», та же команда снова
  local point=$1 op=$2 log pg t cmd
  cmd=$(ss_cmd "$op"); log="$LOGS/sscut-$op-$point.log"
  note "cut $point during $op"; base; smark
  setsid bash -c "$cmd" >"$log" 2>&1 &
  pg=$!
  python3 "$HERE/cut.py" "$point" "${CUTHOW:-kill}" "$pg" "$log" 900 | tee -a "$LOGS/results.txt"
  for t in $(seq 1 600); do pgrep -f 'install.sh' >/dev/null || pgrep -f 'python3 -m app\.(leave|uninstall|linkup|movehost)' >/dev/null || break; sleep 1; done
  tail -n 8 "$log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  sleep 5; state "cut $point: right after"; sstate "cut $point: right after"; swin_now "cut $point $op: until the installer is gone"
  note "no reboot: 150 s"; sleep 150
  win "cut $point: 150 s without a reboot"; sstate "cut $point: no reboot"; swin_now "cut $point $op: 150 s without a reboot"
  spoll_up
  ss_reboot "cut $point $op: after the reboot" bypanel
  note "the same command again"; smark
  [ "$(ssw)" = on ] || sswset on    # панель снова (та же команда её запускает) — вход работает, пока команда его не уберёт
  if [ "$op" = un ] && [ ! -x /usr/local/bin/awg-router ]; then
    res "cut $point: the helper awg-router is gone — bash install.sh --uninstall again"
    printf 'yes\n1\n1\n' | timeout 600 script -qec "bash $DIR/install.sh --uninstall" /dev/null >"$log.again" 2>&1
  else
    timeout 2400 bash -c "${cmd/exec /}" >"$log.again" 2>&1
  fi
  res "cut $point: again rc=$?"; hide_secrets "$DIR"; tail -n 8 "$log.again" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  spoll_up
  case "$op" in rb) t=$(wait_panel 1.26.0 300) ;; un) t=0 ;; *) t=$(wait_panel 1.27.0 300) ;; esac
  res "cut $point: after the same command the panel: $(ver 2>/dev/null || echo none) (${t:-NOT up}s)"
  t=$(wait_s2 150) && res "cut $point: the AmneziaWG client reaches S2 (${t}s)" || res "cut $point: S2 NOT reached"
  sleep 15; win "cut $point: end"; state "cut $point: end"
  ss_end "$op" "cut $point $op: after the same command again"
}
ss_ssh() { # $1 шаг: обрыв SSH (настоящий sshd) во время отката
  local point=$1 log sp t
  mkdir -p /root/.ssh && chmod 700 /root/.ssh
  [ -f /root/.ssh/f2 ] || { ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/f2; cat /root/.ssh/f2.pub >>/root/.ssh/authorized_keys; }
  systemctl start ssh 2>/dev/null || systemctl start sshd 2>/dev/null
  log="$LOGS/ssh-$point.log"; note "ssh drop at $point during the rollback"; base; smark
  ssh -tt -i /root/.ssh/f2 -o StrictHostKeyChecking=no -o BatchMode=yes root@127.0.0.1 \
    "env AWGR_SRC_URL=$REL_URL awg-router update" </dev/null >"$log" 2>&1 &
  sp=$!
  python3 "$HERE/cut.py" "$point" ssh "$sp" "$log" 900 | tee -a "$LOGS/results.txt"
  for t in $(seq 1 900); do pgrep -f 'install.sh' >/dev/null || break; sleep 1; done
  res "ssh $point: the installer was alive ${t}s after the drop (all installer processes gone: $(pgrep -f install.sh >/dev/null && echo no || echo yes))"
  tail -n 15 "$DIR/data/router.log" 2>/dev/null | sed 's/^/router.log: /'
  t=$(wait_panel 1.26.0 300) && res "ssh $point: panel 1.26.0 sees the server after ${t}s" || res "ssh $point: panel 1.26.0 NOT up ($(ver))"
  t=$(wait_s2 150) && res "ssh $point: the client reaches S2 (${t}s)" || res "ssh $point: S2 NOT reached"
  sleep 15; win "ssh $point"; state "ssh $point"
  ss_end rb "ssh $point: the rollback finished by the same installer"
}

ss_chain() {
  local old t
  case "$1" in
    ssup|sshm)  # MODE own (ssup) или host (sshm)
      ss_setup rel || return 1
      ss_upd bpx 1.27.0 "update to another panel image (both boxes)"
      ss_acc local
      ss_upd br 1.27.0 "update to another panel image (local only)"
      ss_switch off
      old=$(imgid); smark; upd bpx 1.27.0
      res "switched off, update: the stopped input $(cst awg-router-socks)"; ss_img "switched off, update" "$old"; swin_now "switched off, update"
      ss_switch on
      ss_rb "rollback to 1.26.0"
      sleep 30; ss_after "1.26.0, 30 s"; swin_now "1.26.0, 30 s"
      ss_fwd "forward again"
      ss_reboot "1.27.0: reboot"
      if [ "$MODE" = host ]; then ss_uninst 'yes\n1\n1\n' keep kept; else ss_uninst 'yes\n1\n' keep kept; fi
      ss_reboot "after the uninstall (kept)"; ss_gone "after the uninstall (kept), reboot" kept
      ss_reinstall "a new install over the kept one"
      ss_uninst 'yes\n2\n2\n' remove gone
      ss_reboot "after the uninstall (removed)"; ss_gone "after the uninstall (removed), reboot" gone ;;
    ssmode)  # MODE own: контейнер → хост → контейнер; MODE host: хост → контейнер → хост
      ss_setup br || return 1
      ss_acc local
      if [ "$MODE" = host ]; then ss_reconf container; ss_reboot "container mode: reboot"; ss_reconf host; ss_reboot "host mode again: reboot"
      else ss_reconf host; ss_reboot "host mode: reboot"; ss_reconf container; ss_reboot "container mode again: reboot"; fi
      ss_acc both ;;
    ssbad)  # «новая панель не запустилась»
      ss_setup rel || return 1
      ss_acc local
      old=$(imgid); smark; upd bad 1.27.0
      res "bad: the panel image now is $([ "$(imgid)" = "$old" ] && echo "the previous one" || echo "ANOTHER")"
      ss_after "bad: the previous panel back"; sstate "bad"; swin_now "bad: the panel that never starts"
      old=$(imgid); smark; upd late 1.27.0
      res "late from 1.27.0: the panel image now is $([ "$(imgid)" = "$old" ] && echo "the previous one" || echo "ANOTHER")"
      ss_after "late from 1.27.0"; sstate "late from 1.27.0"; ss_img "late from 1.27.0" ""; swin_now "late from 1.27.0"
      ss_rb "rollback to 1.26.0"
      smark; sswset on; note "late from 1.26.0: the new panel makes the SOCKS5 input, then dies"
      AWGR_SRC_URL="file://$LOGS/late.tgz" timeout 2400 awg-router update </dev/null >"$LOGS/update-late-126.log" 2>&1
      res "late from 1.26.0: rc=$?"; hide_secrets "$DIR"; tail -n 12 "$LOGS/update-late-126.log"
      grep -iE 'SOCKS|leave|did not start|routing back' "$LOGS/update-late-126.log" | head -8 | sed 's/^/late says: /'
      grep -E 'socks|SOCKS' "$DIR/data/router.log" 2>/dev/null | tail -n 6 | sed 's/^/router.log: /'
      t=$(wait_panel 1.26.0 300) && res "late from 1.26.0: panel 1.26.0 sees the server after ${t}s" || res "late from 1.26.0: 1.26.0 NOT up ($(ver))"
      sswset off
      t=$(wait_s2 150) && res "late from 1.26.0: the client reaches S2 (${t}s)" || res "late from 1.26.0: S2 NOT reached"
      sleep 15; win "late from 1.26.0"; state "late from 1.26.0"
      res "late from 1.26.0: did the late panel make the SOCKS5 input: $(grep -c 'awg-router-socks\|SOCKS5' "$DIR/data/router.log" 2>/dev/null) lines in router.log; spoll saw listening: $(awk -v t="$(cat "$LOGS/swin.t0")" '$1 > t && /tcp=yes/' "$LOGS/spoll.log" | wc -l) lines"
      ss_gone "late from 1.26.0" kept; ss_after "late from 1.26.0"; swin_now "late from 1.26.0"
      ss_fwd "forward again after late" ;;
    sscut)  # CUT — шаг, OP — команда (rb, un, tohost, tocont, upd)
      ss_setup "$([ "${OP:-rb}" = rb ] && echo rel || echo br)" || return 1
      ss_acc local
      ss_cut "${CUT:-sx0}" "${OP:-rb}" ;;
    ssssh)
      ss_setup rel || return 1
      ss_acc local
      ss_ssh "${CUT:-sx0}" ;;
    ssoff)  # выключенный AmneziaWG (MODE own|app) и включённый SOCKS5
      ss_setup rel || return 1
      awg_off "ssoff"; offview "off"; base; sleep 20; win "off (the AmneziaWG client must get nowhere)"
      ss_upd bpx 1.27.0 "AmneziaWG off: update"; offview "off, after an update"
      res "ssoff: router inputs: $(docker network inspect -f '{{range $k, $v := .Containers}}{{$v.Name}},{{end}}' awgr-link 2>/dev/null)"
      win "off, after an update (must get nowhere)"
      ss_rb "AmneziaWG off: rollback (switches it on)"; offview "rollback with AmneziaWG off"
      t=$(wait_s2 60) && res "ssoff: rollback — the AmneziaWG client reaches S2 (${t}s)" || res "ssoff: rollback — S2 NOT reached"
      ss_reboot "1.26.0: reboot"; offview "rollback, reboot"
      ss_fwd "forward again"; offview "forward again"
      awg_off "before uninstall"
      if [ "$MODE" = app ]; then ss_uninst 'yes\n1\n' keep kept; else ss_uninst 'yes\n1\n' keep kept; fi
      offview "after uninstall"; ss_reboot "after the uninstall"; offview "uninstall, reboot" ;;
    ssoffhm)  # выключенный AmneziaWG, включённый SOCKS5: режим хоста и обратно
      ss_setup rel || return 1
      ss_acc local
      awg_off "ssoffhm"; offview "off before host mode"
      ss_reconf host; offview "host mode, off"; hostleft "host mode, off"
      ss_reboot "host mode, off: reboot"; offview "host mode, off, reboot"
      ss_reconf container; offview "container mode again, off"
      awg_on "ssoffhm"; offview "container mode, switched on"
      t=$(wait_s2 90) && res "ssoffhm: switched on — S2 (${t}s)" || res "ssoffhm: switched on — S2 NOT reached" ;;
    ssnoimg)  # без образа панели (MODE own|host): app.uninstall не идёт — вход убирает только оболочка установщика
      ss_setup br || return 1
      ss_acc local
      docker image rm -f awg-router:latest >/dev/null 2>&1; res "ssnoimg: the panel image tag removed: $(docker image inspect awg-router:latest >/dev/null 2>&1 && echo LEFT || echo gone)"
      if [ "$MODE" = host ]; then ss_uninst 'yes\n1\n1\n' keep kept; else ss_uninst 'yes\n1\n' keep kept; fi
      grep -iE 'image is gone' "$LOGS/uninstall-keep.log" | head -2 | sed 's/^/uninstall says: /'
      ss_reboot "ssnoimg: after the uninstall"; ss_gone "ssnoimg: after the uninstall, reboot" kept ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
