# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд этапа 2.5, часть 4б: новая установка с выключенными протоколами (части 3б и 3в) на настоящем установщике.
# Подключается из st.sh (клиент AmneziaWG, сайт, окна, «перезагрузка», SOCKS5 — ss.sh). Цепочки:
#   niup   — новая установка ветки (MODE own|host|app): AmneziaWG (кроме контейнера не панелью), WireGuard и SOCKS5 выключены,
#            ни один порт не слушает (niwatch.py раз в 0,05 с — всё время до первого включения), у выключенных WireGuard и
#            SOCKS5 порт и подсеть; клиент AmneziaWG, добавленный выключенному, никуда не ходит; SOCKS5 — ни одна сторона не
#            входит; правки до включения (порт и подсеть WireGuard и SOCKS5, порт AmneziaWG); запуск руками выключенного —
#            панель его останавливает, клиент никуда; включение каждого из панели — клиент AmneziaWG (на новом порте),
#            WireGuard (на новых порте и подсети), пользователи SOCKS5 (на новом порте) доходят, мимо выходов 0;
#            «перезагрузка» — так и работают; что видит Docker
#   nikeep — новая установка, AmneziaWG и WireGuard включены, клиенты; удаление «оставить» (VAR: own — keep: настройки остаются
#            сами, bare: потом папку настроек data/ убрали руками; host — сервер оставлен, настройки убраны, keep — и
#            настройки оставлены; app — настройки убраны); новая установка поверх: клиенты оставленного работают без
#            включения, выключено только то, что новое
#   nicut  — обрыв новой установки на шаге CUT (cut.py: ni0 — конфиг нового сервера сделан, контейнера нет; ni1 — запись выключателя есть, контейнера нет; ni2 — контейнер создан,
#            страж ещё не закрыт; ni3 — до первого запуска панели; ni4 — первое состояние панели записано, установщик ждёт её;
#            nih1 — режим хоста: панель делает сервер): сразу, 60 с без перезагрузки, «перезагрузка», та же команда — всё
#            выключено, ни один порт не слушал ни разу; дальше — как niup
#   nissh  — обрыв SSH (настоящий sshd, ssh -tt) на шаге CUT: установщик доделывает сам; дальше — как niup
# Строки итога — «RESULT …»; строка с «FAIL» — нарушение (NI-… — флаги для сводки). Удалить с веткой audit-tmp-25h.
NI_AWGP=4712; NI_AWGP2=4799; NI_WGP=7311; NI_WGNET=10.77.7.0/24; NI_SP=7322; NI_SNET=10.78.8.0/24; NI_PANEL=9447
NI_OWNG="$DIR/awg-server/data/awgr-guard-awg0.nft"

ni_cmd() { # команда новой установки (та же у первого запуска и у повтора); AWGR_PORT, AWGR_APP — чтобы под ssh -tt ничего не спрашивал
  case "$MODE" in
    app)  echo "env AWGR_MODE=container AWGR_APP=keep AWGR_ACCESS=ssh AWGR_ENGINE=go AWGR_PORT=$NI_PANEL bash $DIR/install.sh" ;;
    host) echo "env AWGR_INSTALL=host AWGR_ACCESS=ssh AWGR_ENGINE=go AWGR_AWG_PORT=$NI_AWGP AWGR_PORT=$NI_PANEL bash $DIR/install.sh" ;;
    *)    echo "env AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=go AWGR_AWG_PORT=$NI_AWGP AWGR_PORT=$NI_PANEL bash $DIR/install.sh" ;;
  esac
}
ni_srv() { api GET server 2>/dev/null; }
ni_sw() { ni_srv | jqp 'json.dumps([d.get("awg_on"), (d.get("wg") or {}).get("on"), (d.get("socks") or {}).get("on")])' 2>/dev/null; }
ni_wgp() { sed -n 's/^ListenPort *= *//p' "$WGD/awgw0.conf" 2>/dev/null | head -1; }
ni_wgnet() { sed -n 's/^Address *= *//p' "$WGD/awgw0.conf" 2>/dev/null | cut -d, -f1 | head -1; }
ni_sp() { sed -n 's/^ListenPort *= *//p' "$SDIR/socks.conf" 2>/dev/null | head -1; }
ni_snet() { sed -n 's/^Address *= *//p' "$SDIR/socks.conf" 2>/dev/null | cut -d, -f1 | head -1; }
ni_ports() { # порты серверов → файл для niwatch.py (прежние и новые — всё, что не должно слушать до включения)
  local a="" w s
  [ "$MODE" != app ] && a="awg:$NI_AWGP awg2:$NI_AWGP2"
  w=$(ni_wgp); s=$(ni_sp)
  { echo "$a"; [ -n "$w" ] && echo "wg:$w"; echo "wg2:$NI_WGP"; [ -n "$s" ] && echo "socks:$s"; echo "socks2:$NI_SP"
    cat "$LOGS/ni-ports-seen" 2>/dev/null; } | tr ' ' '\n' | grep . | sort -u >"$LOGS/ni-ports.t"
  grep -E '^(wg|socks):' "$LOGS/ni-ports.t" >>"$LOGS/ni-ports-seen" 2>/dev/null
  tr '\n' ' ' <"$LOGS/ni-ports.t" >"$LOGS/ni-ports"
}
ni_watch_start() {
  ni_ports
  pgrep -f "m6/niwatch.py" >/dev/null || nohup python3 "$HERE/niwatch.py" "$LOGS/ni-ports" 14400 >>"$LOGS/niwatch.log" 2>&1 &
  date +%s.%N >"$LOGS/ni-t0"
}
ni_watch_report() { # $1 метка: с начала (ni-t0) до этого мига — поднималось ли что-нибудь и слушал ли хоть один порт
  local t0 t1 bad
  t0=$(cat "$LOGS/ni-t0" 2>/dev/null || echo 0); t1=$(date +%s.%N)
  bad=$(awk -v t0="$t0" -v t1="$t1" -v app="$([ "$MODE" = app ] && echo 1 || echo 0)" '
    $1 >= t0 && $1 <= t1 {
      b = ""
      for (i = 2; i <= NF; i++) {
        if (app == 0 && ($i == "awg=running" || $i == "awg0=1")) b = b " " $i
        if ($i == "wg=running" || $i == "awgw0=1" || $i == "socks=running") b = b " " $i
        if ($i ~ /^listen=\[.+\]$/) b = b " " $i
      }
      if (b != "") print $1 b
    }' "$LOGS/niwatch.log" | head -5)
  res "$1: niwatch $(awk -v t0="$t0" -v t1="$t1" '$1 >= t0 && $1 <= t1' "$LOGS/niwatch.log" | wc -l) changes over $(python3 -c "print(round($t1 - $t0))")s"
  if [ -n "$bad" ]; then res "$1: FAIL NI-UP something ran or a port listened before switching on: $(echo "$bad" | tr '\n' ';' | cut -c1-500)"
  else res "$1: nothing ran and no port listened before switching on (as it must)"; fi
}
ni_listen() { # $1 порт → «tcp»/«udp»/пусто: кто слушает на хосте
  local o=""
  ss -Hlun 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$" && o="udp"
  ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$" && o="$o tcp"
  echo "$o"
}
ni_view() { # $1 метка: что видит панель и что стоит (выключатели, записи, контейнеры и службы, файлы, кто слушает)
  local sw own g h wgc sc p l=""
  sw=$(ni_sw); own=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' amnezia-awg2 2>/dev/null | head -1)
  g=$(head -1 "$NI_OWNG" 2>/dev/null | cut -c1-40)
  h="$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1)"
  wgc=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router-wg 2>/dev/null | head -1)
  sc=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router-socks 2>/dev/null | head -1)
  for p in $(tr ' ' '\n' <"$LOGS/ni-ports" 2>/dev/null | cut -d: -f2 | sort -u); do
    [ -n "$(ni_listen "$p")" ] && l="$l $p($(ni_listen "$p" | xargs))"
  done
  res "$1: switches=${sw:-no-panel} panel=$(cst awg-router) state.json=$([ -f "$DIR/data/state.json" ] && echo yes || echo no) new-install.json=[$(cat "$DIR/data/new-install.json" 2>/dev/null | tr -d '\n ')] awg-off.json=[$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("mode"), d.get("name", d.get("unit", "")))' "$DIR/data/awg-off.json" 2>/dev/null)]"
  res "$1: own=[${own:-none}] guard=[${g:-none}] host_awg0=$h/$([ -d /sys/class/net/awg0 ] && echo up || echo none) wg=[${wgc:-none}] wg_service=$(hsvc) socks=[${sc:-none}] wg_files=$(ni_wgp)/$(ni_wgnet) socks_files=$(ni_sp)/$(ni_snet) listening=[${l# }] gate=[$(nft list table inet awgr_gate 2>/dev/null | grep -oE 'elements = \{[^}]*\}' | tr -d '\n' | cut -c1-80)]"
}
ni_quiet() { # $1 метка, $2 какие выключены (по умолчанию «awg wg socks», у контейнера не панелью — без awg): у них ничего
  # не работает и ни один их порт не слушает (NI-OPEN)
  local bad="" p offs="${2:-awg wg socks}"
  [ "$MODE" = app ] && offs=${offs//awg/}
  ni_ports
  if [[ " $offs " == *" awg "* ]]; then
    [ "$(docker container inspect -f '{{.State.Running}}' amnezia-awg2 2>/dev/null)" = true ] && bad="$bad own-running"
    [ -d /sys/class/net/awg0 ] && bad="$bad host-awg0"
    systemctl is-active -q awg-quick@awg0 2>/dev/null && bad="$bad host-service"
  fi
  if [[ " $offs " == *" wg "* ]]; then
    [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ] && bad="$bad wg-input"
    [ -d /sys/class/net/awgw0 ] && bad="$bad awgw0"
  fi
  [[ " $offs " == *" socks "* ]] && [ "$(docker container inspect -f '{{.State.Running}}' awg-router-socks 2>/dev/null)" = true ] && bad="$bad socks-input"
  for p in $(tr ' ' '\n' <"$LOGS/ni-ports" | grep -E "^($(echo $offs | sed 's/ /|/g'))2?:" | cut -d: -f2 | sort -u); do
    [ -n "$(ni_listen "$p")" ] && bad="$bad listen:$p"
  done
  if [ -z "$bad" ]; then res "$1: quiet — nothing runs, no server port listens (as it must)"
  else res "$1: FAIL NI-OPEN:$bad"; fi
}
ni_off() { # $1 метка, $2 ожидаемые выключатели [AmneziaWG, WireGuard, SOCKS5]: выключенные — с файлами, три разных порта, тишина
  local sw ap wp sp
  sw=$(ni_sw)
  [ "$sw" = "$2" ] && res "$1: switches [AmneziaWG, WireGuard, SOCKS5] = $sw (as it must)" \
    || res "$1: FAIL NI-SWITCH switches [AmneziaWG, WireGuard, SOCKS5] = $sw, want $2"
  for _ in $(seq 1 30); do [ -n "$(ni_wgp)" ] && [ -n "$(ni_sp)" ] && break; sleep 2; done
  ap=$(ni_srv | jqp 'd.get("port") or ""' 2>/dev/null); wp=$(ni_wgp); sp=$(ni_sp)
  if [ -n "$wp" ] && [ -n "$(ni_wgnet)" ]; then res "$1: WireGuard has its port $wp and subnet $(ni_wgnet) (api: $(ni_srv | jqp 'str((d.get("wg") or {}).get("port")) + " " + str((d.get("wg") or {}).get("address"))' 2>/dev/null))"
  else res "$1: FAIL NI-NOFILES WireGuard has no port or subnet"; fi
  if [ -n "$sp" ] && [ -n "$(ni_snet)" ]; then res "$1: SOCKS5 has its port $sp and subnet $(ni_snet) (api: $(ni_srv | jqp 'str((d.get("socks") or {}).get("port")) + " " + str((d.get("socks") or {}).get("address"))' 2>/dev/null))"
  else res "$1: FAIL NI-NOFILES SOCKS5 has no port or subnet"; fi
  if [ -n "$ap" ] && [ -n "$wp" ] && [ -n "$sp" ] && [ "$ap" != "$wp" ] && [ "$ap" != "$sp" ] && [ "$wp" != "$sp" ]; then
    res "$1: three different ports: AmneziaWG $ap, WireGuard $wp, SOCKS5 $sp"
  else res "$1: FAIL NI-PORTS the ports are not all different: AmneziaWG ${ap:-?}, WireGuard ${wp:-?}, SOCKS5 ${sp:-?}"; fi
  local offs; offs=$(python3 -c 'import json,sys; w=json.loads(sys.argv[1]); print(" ".join(n for n, on in zip(("awg", "wg", "socks"), w) if not on))' "$2")
  case "$MODE:$offs" in
    own:*awg*) [ "$(docker container inspect -f '{{.State.Running}} {{.HostConfig.RestartPolicy.Name}}' amnezia-awg2 2>/dev/null)" = "false no" ] \
           && res "$1: own container made, not running, policy no" || res "$1: FAIL NI-OWN own container: $(cst amnezia-awg2)" ;;
    host:*awg*) systemctl is-enabled -q awg-quick@awg0 2>/dev/null && res "$1: FAIL NI-HOST the AmneziaWG service is enabled" \
            || res "$1: the AmneziaWG service is not enabled" ;;
  esac
  ni_ports; ni_view "$1"; ni_quiet "$1" "$offs"; iview "$1"
}
ni_ready() { # $1 метка: панель ветки видит сервер
  local t; t=$(wait_panel 1.27.0 300) && { res "$1: the panel 1.27.0 sees the server after ${t}s"; return 0; }
  res "$1: FAIL the panel does NOT see the server ($(ver))"; ni_view "$1"
  res "$1: api state raw: $(api GET state 2>&1 | tr -d '\n' | cut -c1-400)"
  res "$1: api server raw: $(api GET server 2>&1 | tr -d '\n' | cut -c1-400)"
  docker logs --tail 60 awg-router 2>&1 | sed 's/^/panel log: /' | cut -c1-260
  res "$1: data=[$(ls "$DIR/data" 2>/dev/null | tr '\n' ' ')] installing=$([ -f "$DIR/data/installing" ] && echo yes || echo no)"
  return 1
}
ni_install() { # новая установка без обрыва (контейнер «как у приложения» — до неё)
  local t0 rc
  mkdir -p "$DIR" && tar -xzf "$LOGS/br.tgz" --strip-components=1 -C "$DIR"
  [ "$MODE" = app ] && [ ! -f "$LOGS/app-image" ] && { app_container || return 1; }
  t0=$(date +%s); note "a new install: $(ni_cmd)"
  bash -c "$(ni_cmd) </dev/null" >"$LOGS/ni-install-$t0.log" 2>&1; rc=$?
  hide_secrets "$DIR"; tail -n 8 "$LOGS/ni-install-$t0.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  res "new install rc=$rc in $(( $(date +%s) - t0 ))s docker=$(docker version -f '{{.Server.Version}}') arch=$(uname -m)"
  res "new install says: $(grep -E 'switched off|Off, no ports|AmneziaWG will be|WireGuard will' "$LOGS/ni-install-$t0.log" | sed 's/\x1b\[[0-9;]*m//g' | tr '\n' ';' | cut -c1-400)"
}
ni_reboot() { # $1 метка: «перезагрузка» без ожидания клиентов (их ещё может не быть)
  local u ufwon=0
  note "reboot (no clients awaited)"
  if [ "$MODE" = host ] || [ -f "$HOSTCONF" ]; then
    ufw status 2>/dev/null | grep -q 'Status: active' && ufwon=1
    systemctl stop docker.socket docker 2>/dev/null
    for u in awg-router-wg awg-quick@awg0; do systemctl stop "$u" 2>/dev/null; done
    ip link del awgw0 2>/dev/null; ip link del awg0 2>/dev/null
    nft flush ruleset
    [ "$ufwon" = 1 ] && ufw --force enable >/dev/null 2>&1
    for u in awg-quick@awg0 awg-router-wg; do
      if systemctl is-enabled -q "$u" 2>/dev/null; then systemctl start "$u" 2>/dev/null; res "$1: $u enabled — started at boot: $(systemctl is-active "$u")"; fi
    done
    systemctl start docker
  else
    systemctl restart docker
  fi
  for _ in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
  hnet_again; sleep 25
}
ni_slow_on() { # обёртка docker: окна ni2 (после docker create своего контейнера) и ni3 (до docker compose up) — ~4 с
  local real; real=$(PATH=/usr/sbin:/usr/bin:/sbin:/bin command -v docker)
  if [ -z "$real" ]; then res "no Docker yet (the installer puts it in): no docker wrapper, windows as they are"; return 0; fi
  cat >/usr/local/sbin/docker <<WRAP
#!/bin/bash
# стенд 2.5/4б (audit/m6/ni.sh): окна ni2, ni3 шире, пока есть /run/awgr-slow
if [ -f /run/awgr-slow ] && [ "\$1" = compose ] && [ "\${2:-}" = up ]; then sleep 4; fi
"$real" "\$@"; rc=\$?
if [ -f /run/awgr-slow ] && [ "\$1" = create ] && [ "\${2:-}" = --name ] && [ "\${3:-}" = amnezia-awg2 ]; then sleep 4; fi
if [ -f /run/awgr-slow ] && [ "\$1" = tag ] && [ "\${3:-}" = amnezia-awg2 ]; then sleep 4; fi
exit \$rc
WRAP
  chmod 755 /usr/local/sbin/docker; touch /run/awgr-slow
  res "slow docker wrapper on (which docker now: $(command -v docker))"
}
ni_routing() { # мёртвый выход «По умолчанию» (резерв «Блокировать»), S2 — «Напрямую»
  local k1 k2 conf body eid lid
  k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "dead-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  eid=$(api POST upstreams "$body" | jqp 'd["id"]')
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S2/32\", \"name\": \"site2\"}" | jqp 'd["id"]')
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}]}" >/dev/null
  echo "$eid" >"$LOGS/eid"; echo "$lid" >"$LOGS/lid"
  res "routing: the dead exit by default ($eid), S2 Direct ($lid)"
}
ni_prep() { # мёртвый выход, клиент AmneziaWG (выключенному — тоже), сайт, стороны SOCKS5 с пробами; выключенный — клиент 25 с
  # никуда не ходит
  local pk t hs
  ni_routing
  pk=$(api POST users '{"name":"f2-client"}' | jqp 'd["public_key"]') || { res "ni_prep: FAIL no AmneziaWG client: $pk"; return 1; }
  echo "$pk" >"$LOGS/pk"; res "ni_prep: an AmneziaWG client added ($([ "$MODE" = app ] && echo "the app's server is on" || echo "to the switched-off server"))"
  sleep 3; client_conf "$pk"
  site_up; client_up
  socks_net; ss_site; sswset off; saccset both; sportfile; sprobes_up; smark
  if [ "$MODE" = app ]; then
    t=$(wait_s2 90) && res "ni_prep: the client of the app's server reaches S2 after ${t}s" || res "ni_prep: FAIL the client of the app's server does NOT reach S2"
  else
    sleep 25
    hs=$(ip netns exec ucli /usr/local/bin/f2-awg show ucli0 latest-handshakes 2>/dev/null | awk '{print $2}')
    if [ "$(awk '$2 == "P" && $4 == "OK"' "$LOGS/probe.log" | wc -l)" = 0 ] && [ "${hs:-0}" = 0 ]; then
      res "ni_prep: the client of the switched-off AmneziaWG gets nowhere for 25 s (no handshake) — as it must"
    else res "ni_prep: FAIL NI-CLIENT the client of the switched-off AmneziaWG got through (handshake=$hs, S2 ok=$(awk '$2 == "P" && $4 == "OK"' "$LOGS/probe.log" | wc -l))"; fi
  fi
  ss_after "ni_prep: SOCKS5 off"; swin_now "ni_prep: SOCKS5 off"
  base
}
ni_edit_off() { # правки до включения: порт и подсеть WireGuard и SOCKS5, порт AmneziaWG (кроме контейнера не панелью)
  local r
  r=$(api PUT server "{\"wg\": {\"port\": $NI_WGP, \"address\": \"$NI_WGNET\"}}"); res "edit while off: WireGuard port $NI_WGP subnet $NI_WGNET → $(echo "$r" | cut -c1-160)"
  r=$(api PUT server "{\"socks\": {\"port\": $NI_SP, \"address\": \"$NI_SNET\"}}"); res "edit while off: SOCKS5 port $NI_SP subnet $NI_SNET → $(echo "$r" | cut -c1-160)"
  if [ "$MODE" != app ]; then
    r=$(api PUT server "{\"port\": $NI_AWGP2}"); res "edit while off: AmneziaWG port $NI_AWGP2 → $(echo "$r" | cut -c1-160)"
  fi
  sleep 8
  [ "$(ni_wgp)" = "$NI_WGP" ] && python3 -c 'import ipaddress,sys; sys.exit(0 if ipaddress.ip_interface(sys.argv[1]).network.subnet_of(ipaddress.ip_network(sys.argv[2])) else 1)' "$(ni_wgnet)" "$NI_WGNET" 2>/dev/null \
    && res "edit while off: WireGuard's file has port $NI_WGP and $(ni_wgnet)" || res "edit while off: FAIL NI-EDIT WireGuard's file: port $(ni_wgp) $(ni_wgnet)"
  [ "$(ni_sp)" = "$NI_SP" ] && python3 -c 'import ipaddress,sys; sys.exit(0 if ipaddress.ip_interface(sys.argv[1]).network.subnet_of(ipaddress.ip_network(sys.argv[2])) else 1)' "$(ni_snet)" "$NI_SNET" 2>/dev/null \
    && res "edit while off: SOCKS5's file has port $NI_SP and $(ni_snet)" || res "edit while off: FAIL NI-EDIT SOCKS5's file: port $(ni_sp) $(ni_snet)"
  [ "$MODE" != app ] && res "edit while off: AmneziaWG api: $(ni_srv | jqp 'json.dumps({k: d.get(k) for k in ("awg_on", "port", "pending")})' 2>/dev/null)"
  sportfile; ni_ports
  sleep 5; ni_quiet "after the edits while off"
  ss_after "after the edits while off: SOCKS5 off"; swin_now "after the edits while off"
}
ni_byhand() { # выключенный AmneziaWG запущен руками: панель останавливает, клиент никуда (ворота)
  [ "$MODE" = app ] && return 0
  local t0 st
  base; t0=$(date +%s)
  if [ "$MODE" = host ]; then systemctl start awg-quick@awg0 2>/dev/null; res "by hand: systemctl start awg-quick@awg0 → $(systemctl is-active awg-quick@awg0)"
  else docker start amnezia-awg2 >/dev/null 2>&1; res "by hand: docker start amnezia-awg2 → $(cst amnezia-awg2)"; fi
  sleep 15
  if [ "$MODE" = host ]; then st="$(systemctl is-active awg-quick@awg0)/$([ -d /sys/class/net/awg0 ] && echo awg0 || echo no-awg0)"
    case "$st" in active*|*/awg0) res "by hand: FAIL NI-BYHAND the switched-off service still runs after 15 s ($st)" ;; *) res "by hand: stopped by the panel ($st)" ;; esac
  else st=$(cst amnezia-awg2)
    case "$st" in running*) res "by hand: FAIL NI-BYHAND the switched-off container still runs after 15 s ($st)" ;; *) res "by hand: stopped by the panel ($st)" ;; esac
  fi
  win "by hand (the client of the switched-off server must get nowhere)"
  [ "$(awk -v t="$t0" '$1 > t && $2 == "P" && $4 == "OK"' "$LOGS/probe.log" | wc -l)" = 0 ] && res "by hand: the client got nowhere (as it must)" \
    || res "by hand: FAIL NI-BYHAND the client reached S2 while it was switched off"
  res "by hand: switches after = $(ni_sw)"
}
ni_on_awg() { # включение AmneziaWG в панели: клиент с новым портом доходит, прежний порт молчит
  [ "$MODE" = app ] && return 0
  local t
  base; awg_on "switch on AmneziaWG"
  client_port "$NI_AWGP2"
  grep -q "^Endpoint *=.*:$NI_AWGP2\$" "$LOGS/client-orig.conf" && res "AmneziaWG on: the client's config from the panel names port $NI_AWGP2" \
    || res "AmneziaWG on: FAIL NI-EDIT the client's config from the panel: $(grep '^Endpoint' "$LOGS/client-orig.conf" | sed 's/=.*:/= …:/')"
  t=$(wait_s2 120) && res "AmneziaWG on: the client reaches S2 on port $NI_AWGP2 after ${t}s" || res "AmneziaWG on: FAIL the client does NOT reach S2 on port $NI_AWGP2"
  if [ "$MODE" = host ]; then
    res "AmneziaWG on: service $(systemctl is-active awg-quick@awg0)/$(systemctl is-enabled awg-quick@awg0) ufw $NI_AWGP2/udp: $(ufw status 2>/dev/null | grep -cE "^$NI_AWGP2/udp +ALLOW") rules"
  else res "AmneziaWG on: container $(cst amnezia-awg2) guard=[$(head -1 "$NI_OWNG" 2>/dev/null | cut -c1-40)]"; fi
  [ -n "$(ni_listen "$NI_AWGP")" ] && res "AmneziaWG on: FAIL the old port $NI_AWGP listens ($(ni_listen "$NI_AWGP"))" || res "AmneziaWG on: the old port $NI_AWGP is silent"
  sleep 10; win "AmneziaWG switched on (S1 behind the dead exit — nothing)"
}
ni_on_wg() { # включение WireGuard: на порте и подсети, которые поменяли выключенному; клиент доходит
  local r a
  base; wgbase
  r=$(api PUT server '{"wg": {"on": true}}'); res "switch on WireGuard: $(echo "$r" | cut -c1-160)"
  wg_up || { res "WireGuard on: FAIL no client"; return 1; }
  [ "$(ni_wgp)" = "$NI_WGP" ] && res "WireGuard on: runs on the port set while off ($NI_WGP)" || res "WireGuard on: FAIL NI-EDIT the port is $(ni_wgp), set $NI_WGP while off"
  a=$(sed -n 's/^Address *= *\([^,]*\).*/\1/p' "$LOGS/wg-orig.conf")
  python3 -c 'import ipaddress,sys; sys.exit(0 if ipaddress.ip_interface(sys.argv[1]).network.subnet_of(ipaddress.ip_network(sys.argv[2])) else 1)' "$a" "$NI_WGNET" 2>/dev/null \
    && res "WireGuard on: the client's address $a is in the subnet set while off" || res "WireGuard on: FAIL NI-EDIT the client's address $a is not in $NI_WGNET"
  grep -q "^Endpoint *=.*:$NI_WGP\$" "$LOGS/wg-orig.conf" && res "WireGuard on: the client's config names port $NI_WGP" || res "WireGuard on: FAIL the client's config: $(grep '^Endpoint' "$LOGS/wg-orig.conf" | sed 's/=.*:/= …:/')"
  win "WireGuard switched on (AmneziaWG clients notice nothing)"
}
ni_on_socks() { # включение SOCKS5: на порте и подсети, которые поменяли выключенному; пользователи доходят, SITE1 — никто
  ss_on
  [ "$(ni_sp)" = "$NI_SP" ] && res "SOCKS5 on: runs on the port set while off ($NI_SP)" || res "SOCKS5 on: FAIL NI-EDIT the port is $(ni_sp), set $NI_SP while off"
  res "SOCKS5 on: api address=$(ni_srv | jqp '(d.get("socks") or {}).get("address")' 2>/dev/null) listening=$(ni_listen "$NI_SP" | xargs)"
}
ni_rest() { # $1 метка: от готовой панели после новой установки — до включённых протоколов и «перезагрузки»
  local want='[false, false, false]'
  [ "$MODE" = app ] && want='[true, false, false]'
  ni_ready "$1" || return 1
  ni_off "$1" "$want"
  ni_prep || return 1
  ni_edit_off
  ni_watch_report "$1: before switching on"
  ni_byhand
  ni_on_awg; ni_on_wg; ni_on_socks
  state "all switched on"; wwin "all switched on"
  ss_reboot "after the reboot"; wg_back "after the reboot"
  res "end: switches = $(ni_sw)"; iview "end"
}

ni_cut() { # $1 шаг cut.py, $2 kill|ssh: обрыв новой установки; kill — сразу, 60 с без перезагрузки, «перезагрузка», та же команда
  local point=$1 how=$2 log pg sp t rc
  mkdir -p "$DIR" && tar -xzf "$LOGS/br.tgz" --strip-components=1 -C "$DIR"
  [ "$MODE" = app ] && { app_container || return 1; }
  ni_slow_on
  log="$LOGS/ni-$how-$point.log"; note "$how at $point during a new install"
  if [ "$how" = ssh ]; then
    mkdir -p /root/.ssh && chmod 700 /root/.ssh
    [ -f /root/.ssh/f2 ] || { ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/f2; cat /root/.ssh/f2.pub >>/root/.ssh/authorized_keys; }
    systemctl start ssh 2>/dev/null || systemctl start sshd 2>/dev/null
    # Enter раз в 5 с — ответ «по умолчанию» на вопрос, если он всё-таки будет (под ssh -tt есть терминал)
    { while sleep 5; do printf '\n'; done; } | ssh -tt -i /root/.ssh/f2 -o StrictHostKeyChecking=no -o BatchMode=yes root@127.0.0.1 "$(ni_cmd)" >"$log" 2>&1 &
    sp=$!
    python3 "$HERE/cut.py" "$point" ssh "$sp" "$log" 1500 | tee -a "$LOGS/results.txt"
    rm -f /run/awgr-slow
    for t in $(seq 1 900); do pgrep -f 'install.sh' >/dev/null || break; sleep 1; done
    res "ssh $point: the installer was alive ${t}s after the drop (all installer processes gone: $(pgrep -f install.sh >/dev/null && echo no || echo yes))"
    tail -n 6 "$log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  else
    setsid bash -c "exec $(ni_cmd) </dev/null" >"$log" 2>&1 &
    pg=$!
    python3 "$HERE/cut.py" "$point" kill "$pg" "$log" 1500 | tee -a "$LOGS/results.txt"
    rm -f /run/awgr-slow
  fi
  rm -f /usr/local/sbin/docker
  hide_secrets "$DIR"
  sleep 3; ni_view "$how $point: right after"; ni_quiet "$how $point: right after"
  [ "$how" = kill ] || return 0
  sleep 60; ni_view "cut $point: 60 s without a reboot"; ni_quiet "cut $point: 60 s without a reboot"
  ni_reboot "cut $point"; ni_view "cut $point: after the reboot"; ni_quiet "cut $point: after the reboot"
  if [ "${VAR:-}" = norec ]; then rm -f "$DIR/data/awg-off.json"; res "cut $point: the switch record removed by hand (the state a broken installer leaves)"; fi
  note "the same command again"
  bash -c "$(ni_cmd) </dev/null" >"$LOGS/ni-cut-$point-again.log" 2>&1; rc=$?
  hide_secrets "$DIR"; tail -n 8 "$LOGS/ni-cut-$point-again.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  res "cut $point: the same command again rc=$rc; it says: $(grep -E 'switched off|Off, no ports|AmneziaWG will be|AmneziaWG server in|AmneziaWG:' "$LOGS/ni-cut-$point-again.log" | sed 's/\x1b\[[0-9;]*m//g' | tr '\n' ';' | cut -c1-400)"
}

ni_keep_answers() { # ответы удаления «оставить» для VAR и MODE
  case "$MODE:${VAR:-}" in
    own:*) echo 'yes\n1\n' ;;          # свой контейнер оставлен: вопроса о настройках нет (они остаются)
    host:keep) echo 'yes\n1\n1\n' ;;   # сервер и настройки оставлены
    host:*) echo 'yes\n1\n2\n' ;;      # сервер оставлен, настройки убраны
    app:*) echo 'yes\n2\n' ;;          # сервер — приложения; настройки убраны
  esac
}
ni_keep_want() { # выключатели после новой установки поверх оставленного
  case "$MODE:${VAR:-}" in
    own:*|host:keep) echo '[true, true, false]' ;;   # настройки целы (или ключи обоих серверов) — включены оба
    *) echo '[true, false, false]' ;;                # сервер AmneziaWG оставлен — его клиенты работают; WireGuard — новый
  esac
}
ni_keep() {
  local want0='[false, false, false]' wk0 wk1 rc t
  [ "$MODE" = app ] && want0='[true, false, false]'
  ni_install; ni_ready "first install" || return 1
  ni_off "first install" "$want0"
  ni_prep || return 1
  if [ "$MODE" != app ]; then
    base; awg_on "first install"
    t=$(wait_s2 120) && res "first install: AmneziaWG on, the client reaches S2 after ${t}s" || res "first install: FAIL the client does NOT reach S2"
  fi
  api PUT server '{"wg": {"on": true}}' >/dev/null; wg_up || return 1
  wk0=$(hmwg_keys); state "before the uninstall"
  note "uninstall: keep ($MODE ${VAR:-})"; base; wgbase
  printf "$(ni_keep_answers)" | timeout 600 script -qec "awg-router uninstall" /dev/null >"$LOGS/uninstall-keep.log" 2>&1; rc=$?
  tr -d '\r' <"$LOGS/uninstall-keep.log" | grep -iE 'Done|kept|removed|keeps' | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | head -8 | sed 's/^/uninstall says: /'
  res "uninstall keep rc=$rc: $DIR $([ -d "$DIR" ] && echo "kept [$(ls "$DIR" | tr '\n' ' ')]" || echo gone) wg_keys=$([ -f "$WGD/awgw0.conf" ] && echo kept || echo gone)"
  if [ "$MODE" = own ] && [ "${VAR:-}" = bare ]; then rm -rf "${DIR:?}/data"; res "the panel's settings (data/) removed by hand; the server's folder kept"; fi
  t=$(wait_s2 60) && res "after the uninstall: the AmneziaWG client reaches S2 (${t}s)" || res "after the uninstall: FAIL the AmneziaWG client does NOT reach S2"
  sleep 5; win "after the uninstall (S1 allowed: no panel)"; base; wgbase
  if [ "$MODE" = own ] && [ -n "${CUT:-}" ]; then docker rm -f amnezia-awg2 >/dev/null 2>&1; res "the AmneziaWG container removed by hand; its folder kept (Н35's path)"; fi
  note "a new install over the kept server"
  if [ -n "${CUT:-}" ]; then
    ni_cut "$CUT" kill
    for t in $(seq 1 150); do [ "$(docker container inspect -f '{{.State.Running}}' amnezia-awg2 2>/dev/null)" = true ] && break; sleep 1; done
    res "new install over, cut $CUT: own container $(cst amnezia-awg2); the panel says: $(docker logs awg-router 2>&1 | grep -oE 'container amnezia-awg2 was created and not started[^,]*' | head -1)"
  else ni_install; fi
  ni_ready "new install over" || return 1
  ni_off "new install over" "$(ni_keep_want)"
  case "$(api GET state 2>/dev/null | jqp 'str((d.get("routing") or {}).get("default"))' 2>/dev/null)" in
    up:*) res "new install over: the kept settings have the dead exit by default" ;;
    *) res "new install over: no settings kept — the dead exit again"; ni_routing; sleep 8 ;;
  esac
  sleep 5; base; wgbase
  t=$(wait_s2 120) && res "new install over: the old AmneziaWG client reaches S2 without switching anything on (${t}s)" || res "new install over: FAIL the old AmneziaWG client does NOT reach S2"
  wk1=$(hmwg_keys)
  if [ "$(ni_keep_want)" = '[true, true, false]' ]; then
    [ -n "$wk1" ] && [ "$wk1" = "$wk0" ] && res "new install over: the same WireGuard key" || res "new install over: FAIL NI-KEY WireGuard key ${wk0:0:8} → ${wk1:0:8}"
    wg_back "new install over"
  else
    res "new install over: WireGuard key ${wk0:0:8} → ${wk1:0:8} (new: the old keys went with the settings)"
    sleep 10; wwin "new install over (WireGuard off: its old client gets nowhere)"
  fi
  sleep 10; win "new install over"; state "new install over"
}

ni_norec() { # Н35: свой контейнер «создан, не запущен» без записи «выключен» и без прежней копии — панель запускает его сама
  local i t pk
  ni_ready "norec: after the same command" || return 1
  for i in $(seq 1 150); do [ "$(docker container inspect -f '{{.State.Running}}' amnezia-awg2 2>/dev/null)" = true ] && break; sleep 1; done
  res "norec: own container $(cst amnezia-awg2) (${i}s after the panel saw it); the panel says: $(docker logs awg-router 2>&1 | grep -oE 'container amnezia-awg2 was created and not started[^,]*' | head -1)"
  [ "$(ni_sw)" = "[true, false, false]" ] && res "norec: switches [true, false, false] — no record, AmneziaWG on (as it must)" \
    || res "norec: FAIL switches $(ni_sw)"
  ni_routing
  pk=$(api POST users '{"name":"f2-client"}' | jqp 'd["public_key"]') && echo "$pk" >"$LOGS/pk"
  sleep 3; client_conf "$pk"; site_up; client_up
  t=$(wait_s2 120) && res "norec: a client of the started server reaches S2 after ${t}s" || res "norec: FAIL a client does NOT reach S2"
  sleep 15; win "norec: started by the panel (S1 behind the dead exit — nothing)"; state "norec end"
}

ni_chain() {
  ufw_on
  ni_watch_start
  case "$1" in
    niup)   ni_install; ni_rest "new install" ;;
    nikeep) ni_keep ;;
    nicut)  ni_cut "${CUT:-ni2}" kill
            if [ "${VAR:-}" = norec ]; then ni_norec; else ni_rest "cut ${CUT:-ni2}: after the same command"; fi ;;
    nissh)  ni_cut "${CUT:-ni2}" ssh; ni_rest "ssh ${CUT:-ni2}: the installer finished by itself" ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
