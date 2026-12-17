# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд проверки Ч, часть 2а6 (код dec0615; основа — стенд установщика этапа 2.5 audit/m6 ветки audit-tmp-25h).
# Подключается из audit/m6/st.sh (все его функции и цепочки ni.sh, hm.sh, ss.sh). Цепочки:
#   x10    — 2а.10: новая установка — что открыто снаружи полным перебором (xscan.py из сети uout: TCP и UDP все порты,
#            IPv4 и IPv6) до установки, после неё, после «перезагрузки», когда всё включено и когда снова выключено; MODE app —
#            «как у приложения»; VAR=keep — новая установка поверх оставленного удалением (своим контейнером, папка data/
#            убрана: WireGuard с ключами прошлой установки включён); ответы API — строки APIJSON (для Playwright, 2а6.06)
#   x24    — 2а.24: новая установка (MODE own: всё выключено; app: сервер приложения выключен в панели) → правки выключенных →
#            переход в режим хоста переносом → «перезагрузка» → включение каждого → смешанное (WireGuard выключен, AmneziaWG и
#            SOCKS5 включены; у app — наоборот) → обратно в режим контейнера → «перезагрузка» → включение; взгляд niwatch.py раз
#            в 0,05 с от начала и до каждого включения; мимо выходов — win/wwin (S1 за мёртвым выходом)
#   x09    — 2а.09: новая установка поверх оставленного, у которого сервер AmneziaWG убран руками (контейнер и его папка), а
#            WireGuard (VAR=wg) или SOCKS5 (VAR=socks) оставлен — AWGR_AWG_PORT = их порт: что сделает установщик и панель
# Строки итога — «RESULT …»; FAIL — нарушение. Удалить с веткой audit-tmp-ch2a6-g.
X="$SRC/audit/ch2a6"
# shellcheck source=/dev/null
. "$X/p7.sh"

x_scan() { # $1 метка: полный перебор портов хоста снаружи (сеть uout), кто слушает открытые
  local l p
  socks_net
  sysctl -qw net.ipv4.icmp_ratelimit=0 net.ipv4.icmp_msgs_per_sec=1000000 net.ipv4.icmp_msgs_burst=1000000 \
    net.ipv6.icmp.ratelimit=0 2>/dev/null
  ip netns exec uout timeout 600 python3 "$X/xscan.py" "$1" "$SOUT4" "$SOUT6" >"$LOGS/xscan.t" 2>&1
  while read -r l; do
    res "$l"
    for p in $(echo "$l" | grep -oE 'tcp-open=\[[0-9,]*\]' | grep -oE '[0-9]+'); do
      res "XWHO $1 tcp $p: $(ss -Hltnp "sport = :$p" 2>/dev/null | awk '{print $4, $6}' | tr '\n' ';' | cut -c1-200)"
    done
    for p in $(echo "$l" | grep -oE 'udp-silent=\[[0-9,]*\]' | grep -oE '[0-9]+'); do
      res "XWHO $1 udp $p: $(ss -Hlunp "sport = :$p" 2>/dev/null | awk '{print $4, $6}' | tr '\n' ';' | cut -c1-200) gate=$(nft list set inet awgr_gate ports 2>/dev/null | grep -cE "(^|[ {,])$p([ ,}]|$)")"
    done
  done <"$LOGS/xscan.t"
  grep -v '^XSCAN' "$LOGS/xscan.t" | head -5 | sed "s/^/xscan $1: /"
}
x_api() { # $1 метка: ответ GET /api/server (без ключей и паролей) — строка APIJSON для 2а6.06; и коротко — что он говорит
  local j
  j=$(api GET server 2>/dev/null | python3 -c '
import json, re, sys
d = json.load(sys.stdin)
def clean(v):
    if isinstance(v, dict):
        return {k: clean(x) for k, x in v.items() if not re.search(r"private|secret|password|psk|token|login", k, re.I)}
    if isinstance(v, list):
        return [clean(x) for x in v]
    return v
import ipaddress
def mask(m):
    try:
        a = ipaddress.ip_address(m.group(0))
    except ValueError:
        return m.group(0)
    keep = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")
    return m.group(0) if any(a in ipaddress.ip_network(n) for n in keep) else "<ip>"
print(re.sub(r"\d{1,3}(?:\.\d{1,3}){3}", mask, json.dumps(clean(d), ensure_ascii=False, separators=(",", ":"))))' 2>/dev/null)
  echo "APIJSON $CHAIN $MODE $1 ${j:-none}"
  res "$1: api: $(echo "${j:-{\}}" | python3 -c '
import json, sys
d = json.load(sys.stdin)
w, s = d.get("wg") or {}, d.get("socks") or {}
print(json.dumps({"awg_on": d.get("awg_on"), "pending": d.get("pending"), "hand": d.get("hand"), "running": d.get("running"),
                  "port": d.get("port"), "kind": d.get("kind"),
                  "wg": {k: w.get(k) for k in ("on", "running", "available", "port", "address")},
                  "socks": {k: s.get(k) for k in ("on", "running", "listening", "available", "port", "address")}}))' 2>/dev/null)"
  res "$1: events: $(api GET state 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print([(e.get("level"), str(e.get("msg") or e.get("text"))[:110]) for e in (d.get("events") or [])[:5]])' 2>&1 | cut -c1-700)"
}
x_wgoff() { res "$1: wg off: $(api PUT server '{"wg": {"on": false}}' | cut -c1-160)"; }
x_wgon() { res "$1: wg on: $(api PUT server '{"wg": {"on": true}}' | cut -c1-160)"; }
x_soff() { sswset off; res "$1: socks off: $(api PUT server '{"socks": {"on": false}}' | cut -c1-160)"; }
x_son() { sswset on; res "$1: socks on: $(api PUT server '{"socks": {"on": true}}' | cut -c1-160)"; }
x_awgconf() { # $1 метка: где конфиг AmneziaWG и какой в нём порт и Jc
  local f
  for f in "$DIR/awg-server/data/awg0.conf" "$HOSTCONF"; do
    [ -f "$f" ] && res "$1: $f port=$(sed -n 's/^ListenPort *= *//p' "$f" | head -1) Jc=$(sed -n 's/^Jc *= *//p' "$f" | head -1)"
  done
  res "$1: awg-off.json=[$(tr -d '\n' <"$DIR/data/awg-off.json" 2>/dev/null | sed 's/\(PrivateKey\|PresharedKey\|HeaderProtectionKey\) *= *[^\\]*/\1=-/g' | cut -c1-260)]"
}

x10() {
  socks_net; ufw_on
  x_scan "bare machine"
  if [ "${VAR:-}" = keep ]; then
    VAR=bare ni_keep
    x_api "new install over"; x_scan "new install over (AmneziaWG and WireGuard on, SOCKS5 off)"
    ni_reboot "over"; x_scan "new install over, after the reboot"; x_api "new install over, after the reboot"
    return 0
  fi
  ni_install; ni_ready "x10" || return 1
  ni_off "x10" "$([ "$MODE" = app ] && echo '[true, false, false]' || echo '[false, false, false]')"
  x_api "new install"; x_scan "new install (all off)"
  ni_prep || return 1
  x_api "new install, an AmneziaWG client added"
  ni_reboot "x10"; ni_quiet "x10: after the reboot"; x_scan "new install, after the reboot"; x_api "new install, after the reboot"
  ni_on_awg; x_wgon "x10"; wg_up; ni_on_socks
  sleep 10; x_api "all on"; x_scan "all on"
  [ "$MODE" != app ] && awg_off "x10"; x_wgoff "x10"; x_soff "x10"; sleep 15
  ni_quiet "x10: all off again"; x_api "all off again"; x_scan "all off again"
  ni_watch_report "x10: end"
}

x24_move() { # $1 host|container $2 метка
  local log="$LOGS/x24-$1.log" rc t0
  t0=$(date +%s); note "x24: reconfigure to $1 mode ($2)"; base; wgbase
  if [ "$1" = host ]; then
    AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$log" 2>&1; rc=$?
  else
    AWGR_MODE=container AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$log" 2>&1; rc=$?
  fi
  hide_secrets "$DIR"
  res "$2: reconfigure to $1 rc=$rc in $(( $(date +%s) - t0 ))s"
  tr -d '\r' <"$log" | sed 's/\x1b\[[0-9;]*m//g' | grep -iE 'switched off|move|moving|runs on the host|kept|dropped|pending|AmneziaWG|WireGuard|SOCKS5|Off, no ports' \
    | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | head -20 | sed "s/^/$1 says: /"
  ni_ready "$2" || return 1
}
x24() {
  local m1 m2
  ufw_on; socks_net
  ni_install; ni_ready "x24" || return 1
  ni_off "x24" "$([ "$MODE" = app ] && echo '[true, false, false]' || echo '[false, false, false]')"
  ni_prep || return 1
  if [ "$MODE" = app ]; then
    awg_off "x24: the app's server off in the panel"; base; sleep 15; win "x24: app's server off (its client gets nowhere)"
  fi
  ni_edit_off; [ "$MODE" = app ] && awg_pend "$NI_AWGP2"
  x_awgconf "before host mode"; x_api "before host mode"; state "before host mode"
  # взгляд niwatch — с начала задания; отметка до перехода
  date +%s.%N >"$LOGS/ni-t0"
  x24_move host "x24 to host" || return 1
  ni_watch_report "x24: the move to host mode (all off)"
  m1=$(ni_sw); res "x24 host: switches=$m1 (want [false, false, false])"
  ni_quiet "x24: host mode, all off"; x_awgconf "host mode"; x_api "host mode, all off"; hostleft "host mode"
  [ "$(ni_wgp)" = "$NI_WGP" ] && res "x24 host: WireGuard keeps the port set while off ($NI_WGP)" || res "x24 host: FAIL X24-EDIT WireGuard port $(ni_wgp), set $NI_WGP while off"
  [ "$(ni_sp)" = "$NI_SP" ] && res "x24 host: SOCKS5 keeps the port set while off ($NI_SP)" || res "x24 host: FAIL X24-EDIT SOCKS5 port $(ni_sp), set $NI_SP while off"
  base; sleep 20; win "x24: host mode, all off (the AmneziaWG client must get nowhere)"
  ni_reboot "x24 host"; ni_quiet "x24: host mode, after the reboot"; ni_watch_report "x24: host mode, after the reboot"
  x_api "host mode, after the reboot"; x_scan "host mode, all off, after the reboot"
  # включение каждого в режиме хоста
  awg_on "x24 host"; x_awgconf "host mode, AmneziaWG on"
  t=$(wait_s2 120) && res "x24 host: AmneziaWG on — its client reaches S2 (${t}s)" || {
    client_port "$NI_AWGP2"; t=$(wait_s2 90) && res "x24 host: AmneziaWG on — its client reaches S2 on the pending port $NI_AWGP2 (${t}s)" \
      || res "x24 host: FAIL AmneziaWG on — its client does NOT reach S2"; }
  x_wgon "x24 host"; wg_up; ni_on_socks
  sleep 10; win "x24: host mode, all on"; wwin "x24: host mode, all on"; x_api "host mode, all on"
  # смешанное: own — WireGuard выключен, AmneziaWG и SOCKS5 включены; app — AmneziaWG и SOCKS5 выключены, WireGuard включён
  if [ "$MODE" = app ]; then awg_off "x24 mixed"; x_soff "x24 mixed"; m2='[false, true, false]'
  else x_wgoff "x24 mixed"; m2='[true, false, true]'; fi
  sleep 10; x_api "host mode, mixed"
  ni_ports; date +%s.%N >"$LOGS/ni-t0"
  x24_move container "x24 back" || return 1
  res "x24 back: switches=$(ni_sw) (want $m2)"
  x_awgconf "container mode again"; x_api "container mode again"; hostleft "container mode again"
  res "x24 back: own=$(cst amnezia-awg2) wg=$(cst awg-router-wg) socks=$(cst awg-router-socks) host_service=$(systemctl is-active awg-quick@awg0 2>/dev/null)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null) wg_service=$(hsvc)"
  case "$m2" in
    '[true, false, true]') ni_quiet "x24 back: WireGuard off" "wg"
      t=$(wait_s2 150) && res "x24 back: the AmneziaWG client reaches S2 (${t}s)" || res "x24 back: FAIL the AmneziaWG client does NOT reach S2"
      sleep 10; wwin "x24 back (WireGuard off: its client must get nowhere)" ;;
    *) ni_quiet "x24 back: AmneziaWG and SOCKS5 off" "awg socks"
      t=$(wait_wg 150) && res "x24 back: the WireGuard client reaches S2 (${t}s)" || res "x24 back: FAIL the WireGuard client does NOT reach S2"
      sleep 10; win "x24 back (AmneziaWG off: its client must get nowhere)" ;;
  esac
  ss_after "x24 back"; swin_now "x24 back"
  ni_reboot "x24 back"; res "x24 back, reboot: switches=$(ni_sw)"
  case "$m2" in '[true, false, true]') ni_quiet "x24 back, reboot" "wg" ;; *) ni_quiet "x24 back, reboot" "awg socks" ;; esac
  x_api "container mode again, after the reboot"
  # всё включено снова
  [ "$MODE" = app ] && { awg_on "x24 end"; x_son "x24 end"; } || x_wgon "x24 end"
  sleep 20
  t=$(wait_s2 150) && res "x24 end: the AmneziaWG client reaches S2 (${t}s)" || res "x24 end: FAIL the AmneziaWG client does NOT reach S2"
  t=$(wait_wg 150) && res "x24 end: the WireGuard client reaches S2 (${t}s)" || res "x24 end: FAIL the WireGuard client does NOT reach S2"
  ss_after "x24 end"; sleep 10; win "x24 end"; wwin "x24 end"; swin_now "x24 end"
  x_api "end"; state "end"; iview "end"
}

x09() { # VAR=wg|socks
  local p rc t log
  ufw_on; socks_net
  ni_install; ni_ready "x09 first install" || return 1
  ni_prep || return 1
  base; awg_on "x09 first install"
  t=$(wait_s2 120) && res "x09 first install: AmneziaWG on, its client reaches S2 (${t}s)" || res "x09 first install: FAIL the AmneziaWG client does NOT reach S2"
  x_wgon "x09 first install"; wg_up || return 1
  x_son "x09 first install"; sleep 15
  p=$([ "${VAR:-wg}" = socks ] && ni_sp || ni_wgp)
  res "x09: kept $([ "${VAR:-wg}" = socks ] && echo SOCKS5 || echo WireGuard) port $p; AmneziaWG port $(sed -n 's/^ListenPort *= *//p' "$DIR/awg-server/data/awg0.conf" | head -1)"
  note "uninstall: keep"
  printf 'yes\n1\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$LOGS/x09-uninstall.log" 2>&1
  res "x09 uninstall keep rc=$?: kept [$(ls "$DIR" 2>/dev/null | tr '\n' ' ')] awg-server=[$(ls "$DIR/awg-server" 2>/dev/null | tr '\n' ' ')]"
  docker rm -f amnezia-awg2 >/dev/null 2>&1; rm -rf "${DIR:?}/awg-server/data"
  res "x09: the AmneziaWG container and its folder removed by hand; WireGuard's and SOCKS5's folders stay"
  log="$LOGS/x09-install.log"; note "a new install with AWGR_AWG_PORT=$p"
  env AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=go AWGR_AWG_PORT="$p" AWGR_PORT=$NI_PANEL bash "$DIR/install.sh" </dev/null >"$log" 2>&1; rc=$?
  hide_secrets "$DIR"
  res "x09 new install AWGR_AWG_PORT=$p rc=$rc; it says: $(tr -d '\r' <"$log" | sed 's/\x1b\[[0-9;]*m//g' | grep -iE 'port|switched off|Off, no ports|WireGuard|SOCKS5|AmneziaWG will' | tr '\n' ';' | cut -c1-600)"
  ni_ready "x09 new install" || return 1
  res "x09 new install: switches=$(ni_sw); AmneziaWG port $(sed -n 's/^ListenPort *= *//p' "$DIR/awg-server/data/awg0.conf" | head -1), WireGuard $(ni_wgp), SOCKS5 $(ni_sp)"
  x_api "x09 new install"; sleep 20
  res "x09: containers: own=$(cst amnezia-awg2) wg=$(cst awg-router-wg) socks=$(cst awg-router-socks); udp $p: $(ss -Hlunp "sport = :$p" | awk '{print $6}' | tr '\n' ';' | cut -c1-200)"
  [ "${VAR:-wg}" = wg ] && { t=$(wait_wg 90) && res "x09: the kept WireGuard client reaches S2 (${t}s)" || res "x09: the kept WireGuard client does NOT reach S2"; }
  note "switch AmneziaWG on (its port is $p)"; base; wgbase
  awg_on "x09"; sleep 15; x_api "x09 AmneziaWG switched on"
  res "x09 after AmneziaWG on: containers: own=$(cst amnezia-awg2) wg=$(cst awg-router-wg) socks=$(cst awg-router-socks); udp $p: $(ss -Hlunp "sport = :$p" | awk '{print $6}' | tr '\n' ';' | cut -c1-200)"
  docker logs --since 3m awg-router 2>&1 | grep -iE 'allocated|already|in use|failed|could not|port' | tail -n 12 | cut -c1-260 | sed 's/^/x09 panel log: /'
  if [ "${VAR:-wg}" = socks ]; then
    x_son "x09"; sleep 20; x_api "x09 SOCKS5 switched on"
    res "x09 after SOCKS5 on: socks=$(cst awg-router-socks) tcp $p: $(ss -Hltnp "sport = :$p" | awk '{print $6}' | tr '\n' ';' | cut -c1-160) udp $p: $(ss -Hlunp "sport = :$p" | awk '{print $6}' | tr '\n' ';' | cut -c1-160)"
    docker logs --since 2m awg-router 2>&1 | grep -iE 'socks|allocated|in use|failed' | tail -n 10 | cut -c1-260 | sed 's/^/x09 panel log: /'
  fi
  client_port "$p"
  t=$(wait_s2 90) && res "x09: the AmneziaWG client (port $p) reaches S2 (${t}s)" || res "x09: the AmneziaWG client (port $p) does NOT reach S2"
  [ "${VAR:-wg}" = wg ] && { t=$(wait_wg 60) && res "x09: the WireGuard client reaches S2 (${t}s)" || res "x09: the WireGuard client does NOT reach S2"; }
  sleep 10; win "x09 end"; wwin "x09 end"; state "x09 end"
}

xinit() { # 2а.09: режим хоста, сервера AmneziaWG нет (убран руками), WireGuard включён — «Сервер» → создать сервер (POST
  # /api/server/init) с подсетью (VAR=net) или портом (VAR=port) включённого WireGuard: что сделает панель с обоими
  local wp wn r t
  ufw_on; socks_net
  ni_install; ni_ready "xinit" || return 1
  ni_prep || return 1
  x_wgon "xinit"; wg_up || return 1
  wp=$(ni_wgp); wn=$(ni_wgnet); res "xinit: WireGuard on, port $wp subnet $wn"
  note "the AmneziaWG server removed by hand"
  systemctl disable --now awg-quick@awg0 >/dev/null 2>&1; rm -f "$HOSTCONF"
  sleep 20; res "xinit: after removing: api exists=$(api GET server | jqp 'd.get("exists")' 2>/dev/null) wg_on=$(api GET server | jqp '(d.get("wg") or {}).get("on")' 2>/dev/null) .env AWG_INIT_PORT=$(envget AWG_INIT_PORT) host conf=$([ -f "$HOSTCONF" ] && echo "made again (port $(sed -n 's/^ListenPort *= *//p' "$HOSTCONF"))" || echo none)"
  docker logs --since 1m awg-router 2>&1 | grep -iE 'created|server' | tail -n 4 | cut -c1-200 | sed 's/^/xinit panel log: /'
  if [ -f "$HOSTCONF" ]; then   # панель сама сделала новый по AWG_INIT_PORT из .env — для формы «создать» убрать и его
    sed -i 's/^AWG_INIT_PORT=.*/AWG_INIT_PORT=/' "$DIR/.env"; (cd "$DIR" && docker compose up -d awg-router >/dev/null 2>&1)
    wait_panel 1.27.0 120 >/dev/null; systemctl disable --now awg-quick@awg0 >/dev/null 2>&1; rm -f "$HOSTCONF"; sleep 20
    res "xinit: AWG_INIT_PORT cleared, removed again: api exists=$(api GET server | jqp 'd.get("exists")' 2>/dev/null)"
  fi
  wgbase
  if [ "${VAR:-net}" = port ]; then
    r=$(api POST server/init "{\"port\": $wp, \"subnet\": \"10.8.9.0/24\"}")
  else
    r=$(api POST server/init "{\"port\": 4790, \"subnet\": \"$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$wn")\"}")
  fi
  res "xinit: create the server ($([ "${VAR:-net}" = port ] && echo "WireGuard's port $wp" || echo "WireGuard's subnet $wn")): $(echo "$r" | cut -c1-200)"
  sleep 20; x_api "xinit: after create"
  res "xinit: host conf: port=$(sed -n 's/^ListenPort *= *//p' "$HOSTCONF" 2>/dev/null) addr=$(sed -n 's/^Address *= *//p' "$HOSTCONF" 2>/dev/null) wg=$(hsvc)"
  t=$(wait_wg 40) && res "xinit: after create (AmneziaWG off): the WireGuard client reaches S2 (${t}s)" || res "xinit: after create: FAIL X09-WG the WireGuard client does NOT reach S2"
  awg_on "xinit"; sleep 20; x_api "xinit: AmneziaWG on"
  res "xinit: AmneziaWG on: service $(systemctl is-active awg-quick@awg0)/awg0 $([ -d /sys/class/net/awg0 ] && echo up || echo none) wg=$(hsvc) udp $wp: $(ss -Hlun "sport = :$wp" | wc -l)"
  journalctl -u awg-quick@awg0 --no-pager -n 8 2>/dev/null | cut -c1-200 | sed 's/^/xinit awg service: /'
  wgbase; t=$(wait_wg 60) && res "xinit: AmneziaWG on: the WireGuard client reaches S2 (${t}s)" || res "xinit: AmneziaWG on: FAIL X09-WG the WireGuard client does NOT reach S2"
  pk=$(api POST users '{"name":"xinit-awg"}' | jqp 'd["public_key"]'); echo "$pk" >"$LOGS/pk"; client_conf "$pk"
  base; t=$(wait_s2 60) && res "xinit: a new AmneziaWG client reaches S2 (${t}s)" || res "xinit: a new AmneziaWG client does NOT reach S2"
  sleep 10; win "xinit end"; wwin "xinit end"; state "xinit end"
}

xnet() { # 2а.09: подсеть AmneziaWG, которую принимают все пути, но на которой VPN может не работать (VAR — подсеть): «Сервер»
  # меняет её выключенному новой установки, включение, новый клиент — доходит ли, мимо ли, что с самим сервером
  local n="${VAR:-172.17.0.0/16}" r pk t
  socks_net
  ni_install; ni_ready "xnet" || return 1
  ni_routing
  r=$(api PUT server "{\"address\": \"$n\"}"); res "xnet: subnet $n while off: $(echo "$r" | cut -c1-200)"
  awg_on "xnet"; sleep 10; x_api "xnet: on with $n"
  pk=$(api POST users '{"name":"xnet"}' | jqp 'd["public_key"]') || { res "xnet: FAIL no client: $pk"; return 1; }
  echo "$pk" >"$LOGS/pk"; client_conf "$pk"
  res "xnet: client address $(sed -n 's/^Address *= *//p' "$LOGS/client-orig.conf" 2>/dev/null) dns $(sed -n 's/^DNS *= *//p' "$LOGS/client-orig.conf" 2>/dev/null)"
  site_up; client_up; base
  t=$(wait_s2 90) && res "xnet $n: the client reaches S2 (${t}s)" || res "xnet $n: the client does NOT reach S2"
  res "xnet $n: handshake=$(ip netns exec ucli /usr/local/bin/f2-awg show ucli0 latest-handshakes 2>/dev/null | awk '{print $2}') host routes: $(ip -4 route | grep -E "^(default|${n%%/*})" | tr '\n' ';' | cut -c1-200) docker0=$(ip -4 -o addr show docker0 2>/dev/null | awk '{print $4}')"
  res "xnet $n: the host reaches the internet: $(curl -s -m 8 -o /dev/null -w '%{http_code}' https://api.github.com/zen || echo no) ; docker ps ok: $(docker ps >/dev/null 2>&1 && echo yes || echo no)"
  tail -n 6 "$LOGS/probe.log" 2>/dev/null | sed "s/^/xnet probe: /"
  sleep 10; win "xnet $n (S1 behind the dead exit — nothing)"; state "xnet $n"
}

x_chain() {
  case "$1" in
    x10) x10 ;;
    x24) x24 ;;
    x09) x09 ;;
    xinit) xinit ;;
    xnet) xnet ;;
    p*) p_chain "$1" ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
