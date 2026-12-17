# shellcheck shell=bash
# ВРЕМЕННЫЙ: решения по проверке Ч, часть 7 — порт и подсеть сервера одной проверкой на всех путях. Подключается из x.sh. Цепочки:
#   p09    — Ч2а6.03: новая установка поверх оставленных с AWGR_AWG_PORT = порт WireGuard (VAR=wg) или SOCKS5 (VAR=socks) — отказ до
#            изменений; та же команда без порта — сервер на своём порту, оставленные работают
#   p13    — Ч6.13: оставленный WireGuard на 10.8.1.0/24, новый AmneziaWG (MODE own — свой контейнер, VAR=host — на хосте) берёт
#            другую подсеть; оба клиента доходят
#   pinit  — Ч2а6.01: «Создать сервер» в режиме хоста: порт и подсеть WireGuard — отказ у поля, свободные — сервер, оба клиента;
#            VAR=auto — сервер по AWG_INIT_PORT, равному порту WireGuard, делает сама панель: свободный порт и подсеть
#   pnet   — Ч2а6.05: подсеть сети Docker, петля, групповая, сеть самого сервера — отказ у поля, сервер на прежней работает
#   pmove  — Ч2а6.04: правка порта, подсети и маскировки выключенного переезжает «контейнер → хост → контейнер» и применяется
#            включением (VAR=back — обратно в контейнер до включения; VAR=edith — правка сделана на хосте)
#   pkeep  — Ч6.12: выключенному сменили подсеть и порт, добавили клиента, новый порт заняла другая программа — включение вернуло
#            прежний порт, а подсеть осталась: клиент доходит
# Строки итога — «RESULT …»; FAIL — нарушение. Удалить с веткой audit-tmp-ch2a6-g.
p_awg() { # $1 метка: порт, подсеть, S1 сервера AmneziaWG — по API и по файлу
  x_awgconf "$1"
  res "$1: api: $(api GET server 2>/dev/null | jqp 'json.dumps({k: d.get(k) for k in ("awg_on", "pending", "port", "address", "running", "kind")})' 2>/dev/null)"
}
p_port() { api GET server 2>/dev/null | jqp 'd.get("port")' 2>/dev/null; }
p_client() { # $1 метка: новый клиент AmneziaWG (ключи сервера могли смениться) — доходит ли; $2 порт клиенту, если не из конфига
  local pk t; pk=$(api POST users "{\"name\":\"p-$RANDOM\"}" | jqp 'd["public_key"]') || { res "$1: FAIL no client: $pk"; return 1; }
  echo "$pk" >"$LOGS/pk"; client_conf "$pk"
  [ -n "${2:-}" ] && sed -i "s/^Endpoint = \(.*\):[0-9]*$/Endpoint = \1:$2/" "$LOGS/ucli0.conf"
  res "$1: new client: address $(sed -n 's/^Address *= *//p' "$LOGS/client-orig.conf") endpoint port $(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/ucli0.conf")"
  site_up; client_up; base
  t=$(wait_s2 90) && res "$1: the new AmneziaWG client reaches S2 (${t}s)" || res "$1: FAIL the new AmneziaWG client does NOT reach S2"
}
p_refused() { # $1 метка, $2 ответ, $3 ключ, $4 поле
  local r; r=$(printf '%s' "$2" | tr -d ' \\')
  if [[ "$r" == *"\"$3\""* ]] && [[ "$r" == *"\"field\":\"$4\""* ]]; then res "$1: refused at the field $4: $3"
  else res "$1: FAIL want $3 at the field $4: $(printf '%s' "$r" | cut -c1-260)"; fi
}
p_says() { tr -d '\r' <"$1" | sed 's/\x1b\[[0-9;]*m//g; s/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*\([^/0-9]\)/<ip>\1/g' | grep -iE "$2" | tail -n "${3:-12}" | sed 's/^/says: /'; }

p_kept() { # установка, клиенты обоих, удаление «оставить», сервер AmneziaWG убран руками
  ufw_on; socks_net
  ni_install; ni_ready "first install" || return 1
  if [ "${1:-}" = net ]; then
    res "AmneziaWG to 10.8.0.0/24: $(api PUT server '{"address": "10.8.0.0/24"}' | cut -c1-160)"
    awg_on "AmneziaWG on 10.8.0.0/24"; sleep 5; awg_off "AmneziaWG off again"      # прежняя подсеть ждущей правки занята до включения
    res "WireGuard to 10.8.1.0/24: $(api PUT server '{"wg": {"address": "10.8.1.0/24"}}' | cut -c1-160)"
  fi
  ni_prep || return 1
  x_wgon "first install"; wg_up || return 1
  x_son "first install"; sleep 15
  P_WG=$(ni_wgp); P_SX=$(ni_sp)
  res "kept: WireGuard $P_WG $(ni_wgnet), SOCKS5 $P_SX $(ni_snet)"
  printf 'yes\n1\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$LOGS/p-uninstall.log" 2>&1
  res "uninstall keep rc=$?: awg-server=[$(ls "$DIR/awg-server" 2>/dev/null | tr '\n' ' ')]"
  docker rm -f amnezia-awg2 >/dev/null 2>&1; rm -rf "${DIR:?}/awg-server/data"
  mkdir -p "$DIR" && tar -xzf "$LOGS/br.tgz" --strip-components=1 -C "$DIR"
}
p_new() { # $1 метка, дальше переменные: новая установка поверх
  local m="$1" rc log; shift; log="$LOGS/p-new-$(date +%s).log"
  env AWGR_ACCESS=ssh AWGR_ENGINE=go AWGR_PORT=$NI_PANEL "$@" bash "$DIR/install.sh" </dev/null >"$log" 2>&1; rc=$?
  hide_secrets "$DIR"; res "$m: install [$*] rc=$rc"
  p_says "$log" 'port|WireGuard|SOCKS5|AmneziaWG|Off, no|taken|pick another|✗'
  P_LOG="$log"; return "$rc"
}
p_both() { # $1 метка: WireGuard оставленного доходит; AmneziaWG включить — его новый клиент тоже; SOCKS5 слушает свой порт
  local t
  t=$(wait_wg 120) && res "$1: the kept WireGuard client reaches S2 (${t}s)" || res "$1: FAIL the kept WireGuard client does NOT reach S2"
  ni_routing; sleep 8; awg_on "$1"; p_awg "$1"; p_client "$1"
  x_son "$1"; sleep 20; x_api "$1"
  [ "$(api GET server | jqp '(d.get("socks") or {}).get("listening")')" = True ] && res "$1: SOCKS5 listens on its port $(ni_sp)" || res "$1: FAIL SOCKS5 does not listen on $(ni_sp)"
  t=$(wait_wg 60) && res "$1: with AmneziaWG on, the WireGuard client reaches S2 (${t}s)" || res "$1: FAIL with AmneziaWG on, the WireGuard client does NOT reach S2"
  base; wgbase; sleep 20; win "$1 end"; wwin "$1 end"; state "$1 end"
}

p09() { # VAR=wg|socks
  local p
  p_kept || return 1
  p=$([ "${VAR:-wg}" = socks ] && echo "$P_SX" || echo "$P_WG")
  if p_new "port of the kept ${VAR:-wg}" AWGR_INSTALL=container AWGR_AWG_PORT="$p"; then res "p09: FAIL the installer took the port $p"
  else grep -qE "Port $p is the (WireGuard|SOCKS5) server's, pick another" "$P_LOG" && res "p09: the installer refuses the port $p and says whose it is" || res "p09: FAIL refused for another reason"; fi
  res "p09: after the refusal: containers [$(docker ps -a --format '{{.Names}}' | tr '\n' ' ')] awg-server=[$(ls "$DIR/awg-server" 2>/dev/null | tr '\n' ' ')]"
  p_new "no port named" AWGR_INSTALL=container || { res "p09: FAIL the install without a port"; return 1; }
  ni_ready "p09" || return 1
  res "p09: ports: AmneziaWG $(p_port), WireGuard $(ni_wgp), SOCKS5 $(ni_sp)"
  p_both "p09"
}
p13() {
  p_kept net || return 1
  if [ "${VAR:-}" = host ]; then p_new "a new server next to the kept" AWGR_INSTALL=host; else p_new "a new server next to the kept" AWGR_INSTALL=container; fi || { res "p13: FAIL the install"; return 1; }
  ni_ready "p13" || return 1
  p_awg "p13"; grep -h '^created' "$DIR/data/awg-init.log" 2>/dev/null | sed 's/^/says: /'
  case "$(api GET server | jqp 'd.get("address")')" in 10.8.1.*) res "p13: FAIL the new AmneziaWG took WireGuard's subnet" ;; *) res "p13: the new AmneziaWG has a subnet of its own: $(api GET server | jqp 'd.get("address")')" ;; esac
  p_both "p13"
}
pinit() {
  local wp wn r t
  ufw_on; socks_net
  ni_install; ni_ready "pinit" || return 1
  ni_prep || return 1
  x_wgon "pinit"; wg_up || return 1
  wp=$(ni_wgp); wn=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$(ni_wgnet)")
  systemctl disable --now awg-quick@awg0 >/dev/null 2>&1; rm -f "$HOSTCONF"; sleep 20
  res "pinit: the AmneziaWG server removed by hand: api exists=$(api GET server | jqp 'd.get("exists")') can_init=$(api GET server | jqp 'd.get("can_init")') host conf=$([ -f "$HOSTCONF" ] && echo "made again" || echo none)"
  if [ "${VAR:-}" = auto ]; then
    sed -i '/^AWG_INIT_SUBNET=/d; s/^AWG_INIT_PORT=.*/AWG_INIT_PORT='"$wp"'/' "$DIR/.env"; echo "AWG_INIT_SUBNET=$wn" >>"$DIR/.env"
    rm -f "$DIR/data/init-server"; (cd "$DIR" && docker compose up -d --force-recreate awg-router >/dev/null 2>&1)
    wait_panel 1.27.0 120 >/dev/null; sleep 20; docker exec awg-router env | grep AWG_INIT | sed 's/^/pinit env: /'
  else
    p_refused "pinit: WireGuard's port" "$(api POST server/init "{\"port\": $wp, \"subnet\": \"10.8.9.0/24\"}")" srv.port_busy port
    p_refused "pinit: WireGuard's subnet" "$(api POST server/init "{\"port\": 4790, \"subnet\": \"$wn\"}")" srv.subnet_wg address
    p_refused "pinit: SOCKS5's port" "$(api POST server/init "{\"port\": $(ni_sp), \"subnet\": \"10.8.9.0/24\"}")" srv.port_busy port
    p_refused "pinit: Docker's network" "$(api POST server/init '{"port": 4790, "subnet": "172.17.0.0/16"}')" srv.subnet_here address
    res "pinit: after the refusals: host conf $([ -f "$HOSTCONF" ] && echo "FAIL made" || echo "not made")"
    r=$(api POST server/init '{"port": 4790, "subnet": "10.8.9.0/24"}'); res "pinit: create with free ones: $r"; sleep 15
  fi
  p_awg "pinit: after create"
  [ "$(p_port)" != "$wp" ] && res "pinit: AmneziaWG $(p_port), WireGuard $wp" || res "pinit: FAIL both on $wp"
  docker logs --since 2m awg-router 2>&1 | grep -iE 'ev.server_created|subnet_clash|wg_input_failed' | tail -n 4 | cut -c1-200 | sed 's/^/pinit panel log: /'
  t=$(wait_wg 60) && res "pinit: after create the WireGuard client reaches S2 (${t}s)" || res "pinit: FAIL after create the WireGuard client does NOT reach S2"
  awg_on "pinit"; sleep 15; p_awg "pinit: on"; p_client "pinit"
  wgbase; t=$(wait_wg 60) && res "pinit: both on: the WireGuard client reaches S2 (${t}s)" || res "pinit: FAIL both on: the WireGuard client does NOT reach S2"
  sleep 20; win "pinit end"; wwin "pinit end"; state "pinit end"
}
pnet() {
  local own n
  socks_net; ni_install; ni_ready "pnet" || return 1
  ni_routing
  own=$(ip -4 -o addr show "$(ip -4 route show default | awk '{print $5; exit}')" | awk '{print $4; exit}')
  n=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1].split("/")[0] + "/24", strict=False))' "$own")
  docker network create --subnet 172.30.0.0/24 p7net >/dev/null
  p_refused "pnet: docker0" "$(api PUT server '{"address": "172.17.0.0/16"}')" srv.subnet_here address
  p_refused "pnet: a Docker network of a person" "$(api PUT server '{"wg": {"address": "172.30.0.0/24"}}')" srv.subnet_here wg.address
  p_refused "pnet: the server's own address" "$(api PUT server "{\"address\": \"$n\"}")" srv.subnet_here address
  p_refused "pnet: loopback" "$(api PUT server '{"address": "127.0.0.0/24"}')" srv.bad_subnet address
  p_refused "pnet: multicast" "$(api PUT server '{"socks": {"address": "224.0.0.0/24"}}')" srv.bad_subnet socks.address
  p_refused "pnet: a foreign field" "$(api PUT server '{"wg": {"client_dns": "9.9.9.9"}}')" err.bad_value wg.client_dns
  res "pnet: 10.8.5.0/24: $(api PUT server '{"address": "10.8.5.0/24"}' | cut -c1-160)"
  awg_on "pnet"; sleep 10; p_awg "pnet"; p_client "pnet"
  sleep 10; win "pnet end"; state "pnet end"
}
pmove() { # MODE own
  local want=$NI_AWGP2 r
  ufw_on; socks_net; ni_install; ni_ready "pmove" || return 1
  ni_routing
  edit() { r=$(api PUT server "{\"port\": $NI_AWGP2, \"address\": \"10.50.0.0/24\", \"params\": {\"S1\": \"77\"}}"); res "pmove: edit while off ($1): $(echo "$r" | cut -c1-200)"; }
  [ "${VAR:-}" = edith ] || edit container
  p_awg "pmove: before host mode"
  x24_move host "pmove to host" || return 1
  [ "${VAR:-}" = edith ] && edit host
  p_awg "pmove: host mode"
  if [ "${VAR:-}" = back ] || [ "${VAR:-}" = edith ]; then
    x24_move container "pmove back" || return 1
    p_awg "pmove: container mode again"
    res "pmove: Docker publishes [$(docker inspect -f '{{range $k, $v := .HostConfig.PortBindings}}{{$k}} {{end}}' amnezia-awg2 2>/dev/null)] (the port it last ran on, $NI_AWGP)"
  fi
  [ "$(api GET server | jqp 'd.get("pending")')" = True ] && res "pmove: the edit still waits for switching on" || res "pmove: FAIL the edit does not wait any more"
  base; awg_on "pmove"; sleep 10; p_awg "pmove: on"
  [ "$(p_port)" = "$want" ] && res "pmove: on with the new port $want" || res "pmove: FAIL on with the port $(p_port), set $want while off"
  case "$(api GET server | jqp 'd.get("address")')" in 10.50.0.*) res "pmove: on with the new subnet" ;; *) res "pmove: FAIL the subnet is $(api GET server | jqp 'd.get("address")')" ;; esac
  p_client "pmove"
  if ufw status 2>/dev/null | grep -q 'Status: active'; then res "pmove: ufw: $(ufw status | grep -E "^($NI_AWGP|$NI_AWGP2)/udp" | tr -s ' ' | tr '\n' ';')"; fi
  sleep 20; win "pmove end"; ni_reboot "pmove"
  t=$(wait_s2 150) && res "pmove: after a reboot the client reaches S2 (${t}s)" || res "pmove: FAIL after a reboot the client does NOT reach S2"
  sleep 10; win "pmove after the reboot"; state "pmove end"
}
pkeep() { # MODE own|host
  local t
  socks_net; ni_install; ni_ready "pkeep" || return 1
  ni_routing
  res "pkeep: edit while off: $(api PUT server "{\"port\": $NI_AWGP2, \"address\": \"10.50.0.0/24\"}" | cut -c1-200)"
  python3 -c 'import socket, sys, time
s = [socket.socket(f, socket.SOCK_DGRAM) for f in (socket.AF_INET,)]
s[0].bind(("0.0.0.0", int(sys.argv[1])))
time.sleep(3600)' "$NI_AWGP2" & P_BUSY=$!
  sleep 1; res "pkeep: UDP $NI_AWGP2 taken by another program: $(ss -Hlunp "sport = :$NI_AWGP2" | awk '{print $6}' | cut -c1-80)"
  local pk; pk=$(api POST users '{"name":"pkeep"}' | jqp 'd["public_key"]'); echo "$pk" >"$LOGS/pk"; client_conf "$pk"
  res "pkeep: a client added while off: address $(sed -n 's/^Address *= *//p' "$LOGS/client-orig.conf") port $(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/ucli0.conf")"
  awg_on "pkeep"; sleep 30; p_awg "pkeep: on"
  docker logs --since 3m awg-router 2>&1 | grep -iE 'awg_on_back|awg_on_failed|previous' | tail -n 4 | cut -c1-240 | sed 's/^/pkeep panel log: /'
  [ "$(p_port)" = "$NI_AWGP" ] && res "pkeep: the previous port is back ($NI_AWGP)" || res "pkeep: FAIL the port is $(p_port), want $NI_AWGP"
  case "$(api GET server | jqp 'd.get("address")')" in 10.50.0.*) res "pkeep: the subnet of the client stays" ;; *) res "pkeep: FAIL the subnet is $(api GET server | jqp 'd.get("address")') — the client has an address of 10.50.0.0/24" ;; esac
  site_up; client_up; client_port "$NI_AWGP"; base
  t=$(wait_s2 90) && res "pkeep: the client added while off reaches S2 on the previous port (${t}s)" || res "pkeep: FAIL the client does NOT reach S2"
  sleep 15; win "pkeep end"; kill "$P_BUSY" 2>/dev/null; state "pkeep end"
}
p_chain() {
  case "$1" in p09|p13|pinit|pnet|pmove|pkeep) "$1" ;; *) return 99 ;; esac
}
