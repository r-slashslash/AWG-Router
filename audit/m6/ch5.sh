# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд проверки Ч, часть 4б (установщик: новая установка, переходы режима). Подключается из st.sh. Цепочки:
#   c5init — новая установка сразу в режиме хоста (AWG_INIT_PORT в окружении панели) → свой контейнер, обрыв CUT (hm7, hm8, lh), потом
#            AFTER (4б.10, 4б.13)
#   c5back — «контейнер → хост» (move_server), обрыв CUT (mh1…mh5), «перезагрузка», потом VAR: same — та же команда, update (4б.11, 4б.12)
#   c5shm  — режим хоста с SOCKS5: обновления без него, с включённым, с выключенным; второй контейнер рядом; обрыв sh1 (4б.14)
#   c5mode — AWGR_MODE=host рядом с работающим контейнером приложения: VAR new | reconf | true (4б.15)
#   c5env  — опечатки в AWGR_* (4б.16)
#   c5for  — чужой сервер хоста: VAR move | this | new, V6=1 — двойной стек (4б.17)
#   c5ctrl — Ctrl+C на вопросах после «новый сервер вместо этого» (4б.18)
#   c5apt — мёртвый источник apt и модуль ядра при новой установке
#   c5noenv — установка без HOME и терминала, «curl | bash» (4б.19)
#   c5upmode — 1.26.0 → ветка и переход режима одной командой (4б.20)
#   c5h35  — свой контейнер «создан, ни разу не запущен» (4б.02)
# Удалить с веткой audit-tmp-ch4b-inst.
HDIR=/etc/amnezia/amneziawg
c5_key() { [ -f "$1" ] && sed -n 's/^PrivateKey *= *//p' "$1" | head -1 | /usr/local/bin/f2-awg pubkey 2>/dev/null | cut -c1-8; }
c5_peers() { [ -f "$1" ] && grep -c '^\[Peer\]' "$1"; }
c5_who() { # $1 метка: где лежит сервер клиентов (ключ и число клиентов в каждой папке) и что видит панель
  local f s=""
  for f in "$HOSTCONF" "$DIR/awg-server/data/awg0.conf" "$HDIR".moved-*/awg0.conf "$HDIR".removed-*/awg0.conf "$DIR"/awg-server/data.old-*/awg0.conf; do
    [ -f "$f" ] && s="$s ${f#/}=$(c5_key "$f")/$(c5_peers "$f")clients/port$(srvport "$f")"
  done
  res "$1: who: servers:[$s ] the clients' server key=$(cut -c1-8 "$LOGS/hostkey" 2>/dev/null)"
  res "$1: who: containers=[$(docker ps -a --format '{{.Names}}={{.State}}' 2>/dev/null | grep -E 'amnezia|awg-router' | sort | tr '\n' ' ')] policies=[$(for c in awg-router awg-router-net amnezia-awg2; do echo "$c:$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' $c 2>/dev/null)"; done | tr '\n' ' ')] env_mode=$(envget AWG_MODE) marks=[$(ls "$DIR/data" 2>/dev/null | grep -E 'host-move|mode-from|awg-off' | tr '\n' ' ')]"
  res "$1: who: panel sees: $(api GET state 2>/dev/null | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except ValueError: print("no panel"); sys.exit()
if "_err" in d: print("no panel:", d["_err"][:60]); sys.exit()
u=d.get("users") or d.get("clients") or []
print("version", (d.get("version") or {}).get("current"), "clients", len(u), [x.get("name") for x in u][:6], "target", (d.get("target") or {}).get("kind"), "error", str(d.get("target_error"))[:120])' 2>&1 | tail -1)"
  docker logs --since 20m awg-router 2>&1 | grep -E 'ev\.(server_created|target_lost|container_recovered)|created and not started' | tail -3 | cut -c1-220 | sed "s/^/panel log: /"
}
eval "$(declare -f hm_view | sed '1s/hm_view/hm_view0/')"
hm_view() { hm_view0 "$@"; c5_who "$1"; }

c5_gap() { # $1 метка, $2 с какой строки probe-wg.log: самый долгий перерыв клиента WireGuard
  tail -n +"$2" "$LOGS/probe-wg.log" | python3 -c '
import sys
last = None; gap = 0.0; n = ok = 0
for ln in sys.stdin:
    f = ln.split()
    if len(f) < 4 or f[1] != "P": continue
    n += 1; t = float(f[0])
    if f[3] == "OK":
        ok += 1
        if last is not None: gap = max(gap, t - last)
        last = t
print(f"WireGuard client: probes {n}, answered {ok}, longest gap {gap:.1f} s")' | sed "s/^/RESULT $CHAIN $MODE $1: /" | tee -a "$LOGS/results.txt"
}
c5_run() { # $1 журнал, остальное — команда: без терминала
  local log=$1 rc; shift
  timeout 2400 "$@" </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; return $rc
}
c5_cut() { # $1 шаг, $2 метка, остальное — команда
  local point=$1 label=$2 log pg; shift 2
  log="$LOGS/c5cut-$point.log"; note "cut $point: $label"; base; wgbase
  setsid bash -c 'exec "$@" </dev/null' _ "$@" >"$log" 2>&1 &
  pg=$!
  python3 "$HERE/cut.py" "$point" "${CUTHOW:-kill}" "$pg" "$log" 900 | tee -a "$LOGS/results.txt"
  sleep 2; hide_secrets "$DIR"; c4_says "$log" "cut $point" 10
}
c5_after() { # $1 метка: клиенты, окно, где что
  local t
  t=$(wait_s2 "${2:-150}") && res "$1: the AmneziaWG client reaches S2 (${t}s)" || res "$1: the AmneziaWG client does NOT reach S2 in ${2:-150}s"
  t=$(wait_wg 60) && res "$1: the WireGuard client reaches S2 (${t}s)" || res "$1: the WireGuard client does NOT reach S2"
  sleep 10; win "$1"; wwin "$1"; hm_view "$1"
}

# ------------------------------------------------------------------ контейнер приложения с клиентом, которого панель не знает
c5_client_of() { # $1 «контейнер» | папка с awg0.conf на хосте, $2 адрес клиента /32, $3 порт → конфиг клиента стенда ucli
  local where=$1 addr=$2 port=$3 conf priv pub srvpub
  if [ "$where" = app ]; then conf=$(docker exec amnezia-awg2 cat /opt/amnezia/awg/awg0.conf); else conf=$(cat "$where/awg0.conf"); fi
  priv=$(/usr/local/bin/f2-awg genkey); pub=$(echo "$priv" | /usr/local/bin/f2-awg pubkey)
  srvpub=$(echo "$conf" | sed -n 's/^PrivateKey *= *//p' | head -1 | /usr/local/bin/f2-awg pubkey)
  if [ "$where" = app ]; then
    printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "$pub" "$addr" | docker exec -i amnezia-awg2 sh -c 'cat >>/opt/amnezia/awg/awg0.conf'
    docker exec amnezia-awg2 bash -c 'awg syncconf awg0 <(awg-quick strip /opt/amnezia/awg/awg0.conf)'
  else
    printf '\n### Client phone\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32%s\n' "$pub" "$addr" "${4:+,$4}" >>"$where/awg0.conf"
  fi
  # маскировка клиента — вся, как у сервера (3.1: и HeaderProtectionKey, RandomTrailers …), кроме своих строк сервера
  { echo "[Interface]"; echo "PrivateKey = $priv"
    echo "$conf" | awk '/^\[Peer\]/ {exit} /^[A-Za-z]/ && !/^(PrivateKey|Address|ListenPort|DNS|MTU|Table|SaveConfig|Pre|Post)/'
    printf '\n[Peer]\nPublicKey = %s\nEndpoint = %s:%s\nAllowedIPs = %s/32, %s/32\nPersistentKeepalive = 5\n' "$srvpub" "$(hostip)" "$port" "$S1" "$S2"; } >"$LOGS/ucli0.conf"
  echo "$addr/32" >"$LOGS/client-addr"; echo "$srvpub" >"$LOGS/hostkey"; echo "$srvpub" >"$LOGS/appkey0"
}
c5_tools() { # программы AmneziaWG — из образа ветки (до установки панели)
  [ -x /usr/local/bin/f2-awg ] && return 0
  docker pull -q "$PANEL_REF" >/dev/null; docker create --name c5x "$PANEL_REF" >/dev/null
  docker cp c5x:/usr/bin/awg /usr/local/bin/f2-awg; docker cp c5x:/usr/bin/amneziawg-go /usr/local/bin/f2-awg-go; docker cp c5x:/usr/bin/awg-quick /usr/local/bin/f2-awg-quick
  docker rm c5x >/dev/null
}
c5_foreign() { # чужой сервер AmneziaWG на хосте: программы в /usr/bin, служба как у пакета amneziawg-tools, свои PostUp; рядом awg1 — туннель человека
  local a6="" c6="" wan; wan=$(ip -4 route show default | awk '{print $5; exit}')
  [ "${V6:-0}" = 1 ] && { a6=",fd42:42:42::1/64"; c6="fd42:42:42::2/128"; }
  c5_tools
  cp /usr/local/bin/f2-awg /usr/bin/awg; cp /usr/local/bin/f2-awg-quick /usr/bin/awg-quick; cp /usr/local/bin/f2-awg-go /usr/bin/amneziawg-go
  cat >/lib/systemd/system/awg-quick@.service <<'U'
[Unit]
Description=WireGuard via wg-quick(8) for %I
After=network-online.target nss-lookup.target
Wants=network-online.target nss-lookup.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/awg-quick up %i
ExecStop=/usr/bin/awg-quick down %i
Environment=WG_ENDPOINT_RESOLUTION_RETRIES=infinity
Environment=WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go
[Install]
WantedBy=multi-user.target
U
  mkdir -p "$HDIR"; chmod 700 "$HDIR"
  cat >"$HDIR/awg0.conf" <<C
[Interface]
Address = 10.66.66.1/24$a6
ListenPort = 51820
PrivateKey = $(/usr/local/bin/f2-awg genkey)
Jc = 4
Jmin = 40
Jmax = 70
S1 = 52
S2 = 61
H1 = 1148371
H2 = 2148371
H3 = 3148371
H4 = 4148371
PostUp = iptables -I FORWARD -i awg0 -j ACCEPT; iptables -I FORWARD -o awg0 -j ACCEPT; iptables -t nat -A POSTROUTING -s 10.66.66.0/24 -j MASQUERADE
PostDown = iptables -D FORWARD -i awg0 -j ACCEPT; iptables -D FORWARD -o awg0 -j ACCEPT; iptables -t nat -D POSTROUTING -s 10.66.66.0/24 -j MASQUERADE
C
  cat >"$HDIR/awg1.conf" <<C
[Interface]
Address = 10.77.0.1/24
ListenPort = 51999
PrivateKey = $(/usr/local/bin/f2-awg genkey)
[Peer]
PublicKey = $(/usr/local/bin/f2-awg genkey | /usr/local/bin/f2-awg pubkey)
AllowedIPs = 10.77.0.2/32
C
  [ "${HOOK:-0}" = 1 ] && sed -i 's/^PostUp = /PostUp = iptables -t nat -A PREROUTING -p tcp --dport 8099 -j DNAT --to 10.66.66.2:80; /' "$HDIR/awg0.conf"
  chmod 600 "$HDIR"/*.conf
  c5_client_of "$HDIR" 10.66.66.2 51820 "$c6"
  systemctl daemon-reload; systemctl enable --now awg-quick@awg0 awg-quick@awg1 2>&1 | tail -2
  sysctl -qw net.ipv4.ip_forward=1; [ "${V6:-0}" = 1 ] && sysctl -qw net.ipv6.conf.all.forwarding=1
  res "foreign: awg0 $(systemctl is-active awg-quick@awg0), awg1 $(systemctl is-active awg-quick@awg1), Address $(sed -n 's/^Address *= *//p' "$HDIR/awg0.conf"), wan $wan"
}
c5_probe_up() { site_up; touch "$LOGS/prep-done"; client_up; local t; t=$(wait_s2 60) && res "$1: the client reaches S2 (${t}s)" || { res "$1: FAIL the client does not reach S2 from the start"; ip netns exec ucli /usr/local/bin/f2-awg show ucli0 | grep -vE 'key'; }; sleep 3; base; }
c5_place() { # $1 метка, $2 --reconfigure или пусто: AWGR_MODE=host AWGR_MOVE=yes AWGR_REPLACE=yes; VAR=fail — служба не поднимается, CUT — обрыв и перезагрузка
  local l=$1 a=$2 cmd old; old="$(c5_key "$HOSTCONF")/$(systemctl is-enabled awg-quick@awg0 2>/dev/null)/$(systemctl is-active awg-quick@awg0)"
  cmd="env AWGR_MODE=host AWGR_MOVE=yes AWGR_REPLACE=yes AWGR_ACCESS=ssh AWGR_ENGINE=go bash $DIR/install.sh $a"
  base
  if [ "${VAR:-}" = fail ]; then
    note "$l: the service on the host can't start"; mkdir -p /etc/systemd/system/awg-quick@awg0.service.d
    # не поднимается только перенесённый сервер (порт 4711): прежнему ничего не мешает
    printf '[Service]\nExecStartPre=/bin/sh -c "! grep -q 4711 /etc/amnezia/amneziawg/awg0.conf"\n' >/etc/systemd/system/awg-quick@awg0.service.d/fail.conf; systemctl daemon-reload
    # shellcheck disable=SC2086
    c5_run "$LOGS/c5place0.log" $cmd; rc=$?; c4_says "$LOGS/c5place0.log" "replace, the service can't start" 40
    t=$(wait_s2 150) && res "$l fail: the container's client reaches S2 (${t}s)" || res "$l fail: FAIL the container's client does NOT reach S2"
    res "$l fail: rc=$rc mode=$(envget AWG_MODE); the host's server before $old, now $(c5_key "$HOSTCONF")/$(systemctl is-enabled awg-quick@awg0 2>/dev/null)/$(systemctl is-active awg-quick@awg0); aside: $(ls -d "$HDIR".removed-* 2>/dev/null | wc -l)"
    sleep 8; win "$l fail"; hm_view "$l fail"; rm -rf /etc/systemd/system/awg-quick@awg0.service.d; systemctl daemon-reload; base
  fi
  if [ -n "${CUT:-}" ]; then
    # shellcheck disable=SC2086
    c5_cut "$CUT" "$l: replace the host's server" $cmd
    reboot_emu; sleep 40; hm_view "$l cut $CUT: after the reboot"
    # shellcheck disable=SC2086
    c5_run "$LOGS/c5place1.log" ${CUTNEXT:-env AWGR_ACCESS=ssh AWGR_ENGINE=go AWGR_MODE=host AWGR_MOVE=yes bash $DIR/install.sh $a}; rc=$?; c4_says "$LOGS/c5place1.log" "the next run" 40
    t=$(wait_s2 150) && res "$l cut $CUT: the next run (without AWGR_REPLACE): rc=$rc, the container's client reaches S2 (${t}s)" || res "$l cut $CUT: the next run: rc=$rc, FAIL the container's client does NOT reach S2"
    res "$l cut $CUT: the host's server before $old, now $(c5_key "$HOSTCONF")/$(systemctl is-enabled awg-quick@awg0 2>/dev/null)/$(systemctl is-active awg-quick@awg0); aside: $(ls -d "$HDIR".removed-* 2>/dev/null | wc -l)"
    hm_view "$l cut $CUT: the next run"; base
  fi
  log="$LOGS/c5place.log"
  # shellcheck disable=SC2086
  c5_run "$log" $cmd; rc=$?; c4_says "$log" "replace the host's server" 40
  res "$l + AWGR_REPLACE=yes: rc=$rc mode=$(envget AWG_MODE)"; t=$(wait_panel 1.27.0 120)
  t=$(wait_s2 150) && res "$l + AWGR_REPLACE=yes: the container's client reaches S2 (${t}s)" || res "$l + AWGR_REPLACE=yes: FAIL the container's client does NOT reach S2"
  sleep 8; win "$l + AWGR_REPLACE=yes"; hm_view "$l + AWGR_REPLACE=yes"
  res "$l: the panel's clients $(api GET state 2>/dev/null | jqp '[c.get("name") for c in d["clients"]]'); aside: $(for f in "$HDIR".removed-*/awg0.conf; do [ -f "$f" ] && c5_key "$f"; done | tr '\n' ' ')"
  # shellcheck disable=SC2086
  c5_run "$LOGS/c5place3.log" $cmd; rc=$?; res "$l: the same command once more: rc=$rc, the key on the host $(c5_key "$HOSTCONF"), aside: $(ls -d "$HDIR".removed-* 2>/dev/null | wc -l)"
  reboot_emu; t=$(wait_s2 150) && res "$l: after a reboot the client reaches S2 (${t}s)" || res "$l: after a reboot FAIL the client does NOT reach S2"
}
c5_awg1() { res "$1: the person's own tunnel awg1: service $(systemctl is-active awg-quick@awg1)/$(systemctl is-enabled awg-quick@awg1 2>/dev/null) link=$([ -d /sys/class/net/awg1 ] && echo up || echo none) conf=$([ -f "$HDIR/awg1.conf" ] && echo in-place || echo "GONE ($(ls -d "$HDIR".*/awg1.conf 2>/dev/null | tr '\n' ' '))")"; }
c5_wipe() { # чистая машина для следующей установки в том же задании
  docker ps -aq --filter name=awg --filter name=amnezia | xargs -r docker rm -f >/dev/null 2>&1; docker network rm awgr-link >/dev/null 2>&1; docker volume rm awgr-router >/dev/null 2>&1
  systemctl disable --now awg-quick@awg0 awg-router-wg >/dev/null 2>&1; rm -f "$WGUNIT"; rm -rf "$DIR" "$HDIR"; rm -f /usr/local/bin/awg-router
}
c5_unpack() { mkdir -p "$DIR" && tar -xzf "$LOGS/br.tgz" --strip-components=1 -C "$DIR"; }

c5_chain() {
  local t rc log n0 c i0 v
  case "$1" in
    c5init)
      MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1
      res "c5init: AWG_INIT_PORT: .env=[$(envget AWG_INIT_PORT)] the running panel=[$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' awg-router | sed -n 's/^AWG_INIT_PORT=//p')]"
      [ "${NOINIT:-0}" = 1 ] && { note "an update first: the installer clears AWG_INIT_PORT"; upd bpx 1.27.0; res "c5init: after an update the running panel has AWG_INIT_PORT=[$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' awg-router | sed -n 's/^AWG_INIT_PORT=//p')]"; }
      hm_snap; hm_cutrun "${CUT:-hm7}" "${AFTER:-reboot}"
      hm_cmp "files after the cut and what followed" "$LOGS/host-before.conf" "$([ "$(envget AWG_MODE)" = host ] && echo "$HOSTCONF" || echo "$DIR/awg-server/data/awg0.conf")" ;;
    c5back)
      ufw_on
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1
      if [ "${PRE:-}" = appmove ]; then    # решения Ч, 3б: рядом лежит «-app-» давнего переноса — его никто не возвращает
        c5_run "$LOGS/c5pre.log" env AWGR_APP=move AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update; res "pre: the app's container into ours: rc=$?"
        t=$(wait_s2 120) && res "pre: S2 (${t}s)" || res "pre: S2 NOT reached"
      fi
      [ "${OFFAWG:-0}" = 1 ] && { awg_off "c5back"; sleep 12; }
      appkey >"$LOGS/hostkey"; hm_view "before the move to the host"
      c5_cut "${CUT:-mh2}" "container → host" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure
      sleep 6; hm_view "cut ${CUT:-mh2}: right after"
      if [ "${AFTER:-reboot}" = reboot ]; then
        reboot_emu; sleep 60; c5_after "cut ${CUT:-mh2}: after the reboot" 30
      else c5_after "cut ${CUT:-mh2}: no reboot" 100; fi
      log="$LOGS/c5back-again.log"; base; wgbase
      case "${VAR:-same}" in
        same) note "the same command again"; c5_run "$log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; rc=$? ;;
        tty) note "the person: awg-router reconfigure in a terminal, Enter everywhere"
             python3 "$HERE/ptyrun.py" "$log" 1500 "AWGR_ACCESS=ssh AWGR_ENGINE=go awg-router reconfigure" 'Enter a number \[1\]: =>\n' 'Panel port \[[0-9]*\]: =>\n'; rc=$?; hide_secrets "$DIR" ;;
        update) note "another command: awg-router update"; c5_run "$log" env AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update; rc=$? ;;
        rollback) note "решения Ч, часть 4: откат на 1.26.0 посреди оборванного перехода — отказ, потом та же команда и откат"
                  oi_snap; c5_run "$log" env AWGR_SRC_URL="$REL_URL" awg-router update; rc=$?
                  c4_says "$log" "rollback in the middle" 12; oi_same "cut ${CUT:-mh2}: the rollback in the middle"
                  if [ "$rc" != 0 ] && grep -q 'Finish it first' "$log" && [ "$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$DIR/app/version.py")" = 1.27.0 ]; then
                    res "cut ${CUT:-mh2}: the rollback in the middle is refused, the folder stays of 1.27.0 (as it must)"
                  else res "cut ${CUT:-mh2}: the rollback in the middle: rc=$rc mark=[$(ls "$DIR"/data/mode-from "$DIR"/data/host-move 2>/dev/null | sed 's,.*/,,' | tr '\n' ' ')] folder $(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$DIR/app/version.py")"; fi
                  c5_after "cut ${CUT:-mh2}: after the refusal" 60
                  c5_run "$LOGS/c5back-fin.log" env AWGR_ACCESS=ssh awg-router reconfigure; res "cut ${CUT:-mh2}: the move finished: rc=$? mode=$(envget AWG_MODE)"
                  c5_after "cut ${CUT:-mh2}: the move finished" 120
                  c5_run "$log" env AWGR_SRC_URL="$REL_URL" awg-router update; rc=$? ;;
        uninst) note "решения Ч, часть 3 (Ч6.03): удаление после обрыва — «оставить серверы, убрать настройки»"
                # спросили ли о сервере AmneziaWG и целы ли его ключи: ответ — по тексту вопроса
                python3 "$HERE/ptyrun.py" "$log" 900 "awg-router uninstall" 'Type yes: =>yes\n' 'The AmneziaWG server in(?s:.*)Enter a number \[1\]: =>1\n' \
                  'Panel settings in(?s:.*)Enter a number \[1\]: =>2\n'; rc=$?; hide_secrets "$DIR" ;;
      esac
      c4_says "$log" "again" 34; res "cut ${CUT:-mh2}: then ${VAR:-same}: rc=$rc"
      [ "${UFW:-0}" = 1 ] && res "cut ${CUT:-mh2}: then ${VAR:-same}: ufw lets the server's port in: $(ufw status | grep -cE "^$(srvport "$HOSTCONF")/udp .*ALLOW") rule(s)"
      if [ "${VAR:-}" = uninst ]; then
        res "cut ${CUT:-mh2}: uninstall asked about the AmneziaWG server: $(tr -d '\r' <"$log" | grep -cE 'The AmneziaWG server in|was not made by the panel and stays') times; keys: container $([ -f "$DIR/awg-server/data/awg0.conf" ] && echo there || echo gone), host $([ -f "$HOSTCONF" ] && echo there || echo none); containers=[$(docker ps -a --format '{{.Names}}={{.State}}' | grep -E 'amnezia|awg-router' | sort | tr '\n' ' ')]"
        t=$(wait_s2 150) && res "cut ${CUT:-mh2}: after the uninstall the client reaches S2 (${t}s)" || res "cut ${CUT:-mh2}: after the uninstall FAIL S2 NOT reached"
        reboot_emu; t=$(wait_s2 150) && res "cut ${CUT:-mh2}: the uninstall and a reboot: S2 (${t}s)" || res "cut ${CUT:-mh2}: the uninstall and a reboot: FAIL S2 NOT reached"
        return 0
      fi
      c5_after "cut ${CUT:-mh2}: then ${VAR:-same}" 120
      reboot_emu; c5_after "cut ${CUT:-mh2}: then ${VAR:-same}, one more reboot" 60 ;;
    c5shm)
      MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1
      c5_upd() { # $1 архив, $2 метка: обновление и что со службой WireGuard
        local n1 a0 a1 l; n1=$(( $(wglines) + 1 )); wgbase
        a0=$(cat /sys/class/net/awgw0/ifindex 2>/dev/null); i0=$(cat /sys/class/net/awg0/ifindex 2>/dev/null)
        upd "$1" 1.27.0; l=$(lastlog "$1"); a1=$(cat /sys/class/net/awgw0/ifindex 2>/dev/null)
        t=$(wait_wg 120) || res "$2: the WireGuard client does NOT come back in 120s"
        c5_gap "$2" "$n1"; wwin "$2"
        res "$2: the installer says «Removing the router of the container mode»: $(grep -c 'Removing the router of the container mode' "$l") times; awgw0 $([ "$a0" = "$a1" ] && echo "the same interface" || echo "ANOTHER interface (its service was removed and made again)"); awg0 $([ "$i0" = "$(cat /sys/class/net/awg0/ifindex 2>/dev/null)" ] && echo the same || echo another)"
        grep -A3 'Removing the router of the container mode' "$l" | sed 's/^/says: /'
        tail -n 12 "$DIR/data/router.log" 2>/dev/null | sed 's/^/router.log: /'
      }
      c5_upd bpx "SOCKS5 never switched on"
      ss_on; c5_upd br "SOCKS5 on"
      ss_after "SOCKS5 on, after the update"
      ss_switch off; c5_upd bpx "SOCKS5 switched off (its container is there)"
      ss_switch on
      note "an AmneziaWG container next to the host server, not led by the panel"
      app_container; docker update --restart unless-stopped amnezia-awg2 >/dev/null
      v=$(docker inspect -f '{{.State.StartedAt}}/{{.HostConfig.RestartPolicy.Name}}' amnezia-awg2)
      c5_upd br "SOCKS5 on, another container next to it"
      res "another container: before $v, after $(docker inspect -f '{{.State.StartedAt}}/{{.HostConfig.RestartPolicy.Name}}' amnezia-awg2)"
      docker rm -f amnezia-awg2 >/dev/null
      c5_cut sh1 "an update in host mode with SOCKS5 on" env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update
      hm_view "cut sh1: right after"; reboot_emu; sleep 60; c5_after "cut sh1: after the reboot" 30; hwg "cut sh1: after the reboot"
      upd bpx 1.27.0; c5_after "cut sh1: the same update again" 120 ;;
    c5mode)
      c5_tools; site_up; app_container || return 1
      c5_client_of app 10.8.2.2 4711; c5_probe_up "an app's container with its client, no panel yet"
      log="$LOGS/c5mode.log"; c5_unpack
      case "${VAR:-new}" in
        new) note "a new install with AWGR_MODE=host"; c5_run "$log" env AWGR_MODE=host AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$? ;;
        true) note "a new install with AWGR_MODE=host AWGR_MOVE=true"; c5_run "$log" env AWGR_MODE=host AWGR_MOVE=true AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$? ;;
        yes) note "control: AWGR_MOVE=yes"; c5_run "$log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$? ;;
        reconf) c5_run "$log" env AWGR_MODE=container AWGR_APP=keep AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; res "first install rc=$?"; t=$(wait_s2 120) && res "the panel leads the container: S2 (${t}s)" || res "the panel leads the container: S2 NOT reached"
                note "reconfigure with AWGR_MODE=host"; c5_run "$log" env AWGR_MODE=host AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" --reconfigure; rc=$? ;;
        side) note "a new server on the host next to it: AWGR_INSTALL=host"; c5_run "$log" env AWGR_MODE=host AWGR_INSTALL=host AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$? ;;
        tty) note "a new install with AWGR_MODE=host in a terminal, Enter everywhere"
             python3 "$HERE/ptyrun.py" "$log" 1500 "AWGR_MODE=host AWGR_ACCESS=ssh AWGR_ENGINE=go bash $DIR/install.sh" 'Enter a number \[1\]: =>\n' 'Panel port \[[0-9]*\]: =>\n'; rc=$?; hide_secrets "$DIR" ;;
      esac
      c4_says "$log" "install" 60; res "c5mode ${VAR:-new}: rc=$rc, .env mode=$(envget AWG_MODE)"
      t=$(wait_s2 60) && res "c5mode ${VAR:-new}: the app's client reaches S2 (${t}s)" || res "c5mode ${VAR:-new}: the app's client does NOT reach S2 any more"
      mvview "c5mode ${VAR:-new}"; hm_view "c5mode ${VAR:-new}"
      case "${VAR:-new}" in new|reconf)     # решения Ч, 4б (Ч4б.06): отказ ничего не тронул; та же команда с названным словом — переносит
        res "c5mode ${VAR:-new}: refused: rc=$rc (must be 1), .env mode=[$(envget AWG_MODE)], the container $(docker inspect -f '{{.State.Status}} started {{.State.StartedAt}}' amnezia-awg2)"
        log="$LOGS/c5mode2.log"; base; a=""; [ "${VAR:-new}" = reconf ] && a="--reconfigure"
        # shellcheck disable=SC2086
        c5_run "$log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" $a; rc=$?
        c4_says "$log" "with the word it named" 40; res "c5mode ${VAR:-new}, then AWGR_MOVE=yes: rc=$rc mode=$(envget AWG_MODE)"
        t=$(wait_s2 120) && res "c5mode ${VAR:-new}, then AWGR_MOVE=yes: the app's client reaches S2 (${t}s)" || res "c5mode ${VAR:-new}, then AWGR_MOVE=yes: FAIL the app's client does NOT reach S2"
        sleep 8; win "c5mode then move"; hm_view "c5mode then move" ;;
      esac ;;
    c5env)
      for v in "AWGR_INSTALL=container AWGR_ACCESS=SSH" "AWGR_MODE=Docker AWGR_ACCESS=ssh" "AWGR_INSTALL=docker AWGR_ACCESS=ssh" "AWGR_INSTALL=container AWGR_ACCESS=tunnel" "AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=module" "AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_PORT=0080" "AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_AWG_PORT=70000"; do
        note "a new install: $v"; c5_unpack; log="$LOGS/c5env.log"
        # shellcheck disable=SC2086
        c5_run "$log" env $v bash "$DIR/install.sh"; rc=$?
        c4_says "$log" "install" 16
        res "c5env [$v]: rc=$rc .env: mode=[$(envget AWG_MODE)] access=[$(envget PANEL_ACCESS)] listens=[$(envget PANEL_HOST)] tls=[$(envget TLS_MODE)]; TCP listener of the panel: [$(ss -Hltnp 2>/dev/null | grep ":$(envget PANEL_PORT) " | awk '{print $4}' | sed 's/:[0-9]*$//' | tr '\n' ' ')] containers=[$(docker ps -a --format '{{.Names}}={{.State}}' | grep -E 'amnezia|awg-router' | tr '\n' ' ')]"
        c5_wipe
      done ;;
    c5for)
      c5_foreign; c5_probe_up "a foreign server on the host, no panel yet"; c5_awg1 "before the install"
      c5_unpack; log="$LOGS/c5for.log"
      c5_ans() { python3 "$HERE/ptyrun.py" "$log" 1500 "$1" "What should the panel manage\\?(?s:.*)Enter a number \\[1\\]: =>$2\\n" \
        'Where should the new tunnels run\?(?s:.*)Enter a number \[1\]: =>1\n' 'How will you open the panel\?(?s:.*)Enter a number \[1\]: =>2\n' \
        'Which AmneziaWG engine(?s:.*)Enter a number \[1\]: =>2\n' 'Panel port \[[0-9]*\]: =>\n'; rc=$?; hide_secrets "$DIR"; c4_says "$log" "$3" 44; res "c5for $3: rc=$rc mode=$(envget AWG_MODE)"; }
      case "${VAR:-move}" in
        move) c5_ans "bash $DIR/install.sh" 2 "install, answer 2 (move into the panel's container)" ;;
        new) c5_ans "bash $DIR/install.sh" 3 "install, answer 3 (a new server instead)" ;;
        this) c5_ans "bash $DIR/install.sh" 1 "install, answer 1 (this server)"
              t=$(wait_panel 1.27.0 120); t=$(wait_s2 90) && res "this server: S2 (${t}s)" || res "this server: S2 NOT reached"
              sleep 10; win "this server"; hm_view "this server"; c5_awg1 "this server"
              res "this server: hooks now: $(grep -cE '^Post(Up|Down)' "$HOSTCONF") lines; NAT rules of 10.66.66.0/24: $(iptables -t nat -S POSTROUTING | grep -c '10.66.66.0/24'); unit $(systemctl show -p FragmentPath --value awg-quick@awg0)"
              : >"$log"; c5_ans "awg-router reconfigure" 2 "reconfigure, answer 2 (move)" ;;
      esac
      grep -c "commands didn't move: they stay in" "$log" | sed "s/^/RESULT $CHAIN $MODE c5for ${VAR:-move}: the line about the person's own commands (HOOK=${HOOK:-0}): /" | tee -a "$LOGS/results.txt"
      t=$(wait_s2 90) && res "c5for ${VAR:-move}: the client reaches S2 (${t}s)" || res "c5for ${VAR:-move}: the client does NOT reach S2 in 90s"
      sleep 8; win "c5for ${VAR:-move}"; hm_view "c5for ${VAR:-move}"; hostleft "c5for ${VAR:-move}"; c5_awg1 "c5for ${VAR:-move}: after"
      tail -n 25 "$DIR/data/awg-run.log" 2>/dev/null | sed 's/^/awg-run.log: /'; cat "$DIR/data/awg-new.log" 2>/dev/null | sed 's/^/awg-new.log: /'
      note "a reboot of the machine as far as the services go: awg1"
      systemctl restart awg-quick@awg1 2>&1 | tail -1; c5_awg1 "c5for ${VAR:-move}: the service of awg1 started again (as at a boot)"
      reboot_emu; c5_after "c5for ${VAR:-move}: after the reboot" 90; c5_awg1 "c5for ${VAR:-move}: after the reboot" ;;
    c5ctrl)
      MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; hm_snap
      log="$LOGS/c5ctrl.log"
      python3 "$HERE/ptyrun.py" "$log" 600 "awg-router reconfigure" 'What should the panel manage\?(?s:.*)Enter a number \[1\]: =>3\n' \
        'Where should the new tunnels run\?(?s:.*)Enter a number \[1\]: =>2\n' 'How will you open the panel\?(?s:.*)Enter a number \[1\]: =>'"$([ "${VAR:-int}" = hup ] && echo '<close>' || echo '\x03')"; rc=$?
      c4_says "$log" "reconfigure" 30; res "c5ctrl ${VAR:-int}: $([ "${VAR:-int}" = hup ] && echo 'the terminal closed (SSH dropped)' || echo Ctrl+C) at «How will you open the panel?»: rc=$rc; installer alive: $(pgrep -f 'install.sh --reconfigure' >/dev/null && echo yes || echo no)"
      sleep 25; c5_after "c5ctrl: 25 s after Ctrl+C" 30
      note "the person runs it again and takes the recommended answers"; c4_reconf "c5ctrl: again"; c5_after "c5ctrl: again" 60 ;;
    c5noimg)   # решения Ч, 3б (Ч4б.09): «новый сервер вместо этого», а образ не скачался и не собрался; потом та же команда с образом
      MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; hm_snap
      tar -xzf "$LOGS/nobuild.tgz" --strip-components=1 -C "$DIR"; log="$LOGS/c5noimg.log"; base; wgbase
      c5_run "$log" env AWGR_REPLACE=yes AWGR_INSTALL="${VAR:-container}" AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" --reconfigure; rc=$?
      c4_says "$log" "reconfigure, no image" 24; res "c5noimg: a new server instead, the image can't be had: rc=$rc"
      c5_after "c5noimg: after the failed command" 60
      reboot_emu; c5_after "c5noimg: after a reboot" 60
      hm_cmp "c5noimg: the server on the host" "$LOGS/host-before.conf" "$HOSTCONF"
      tar -xzf "$LOGS/br.tgz" --strip-components=1 -C "$DIR"; log="$LOGS/c5noimg2.log"
      c5_run "$log" env AWGR_REPLACE=yes AWGR_INSTALL="${VAR:-container}" AWGR_AWG_PORT="$(srvport "$LOGS/host-before.conf")" AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" --reconfigure; rc=$?
      c4_says "$log" "reconfigure, the image is there" 40; res "c5noimg: the same command with the image and the old server's port: rc=$rc"
      t=$(wait_panel 1.27.0 120); sleep 15; hm_view "c5noimg: a new server"; res "c5noimg: data/init-server [$(cat "$DIR/data/init-server" 2>/dev/null)]" ;;
    c5upcut)   # решения Ч, 3б (Ч4б.01, путь 1): 1.26.0 сразу на хосте → ветка и режим контейнера одной командой, питание пропало в конце переноса
      install_from_rel; prep 1.26.0 || return 1; hm_snap
      res "c5upcut: AWG_INIT_PORT of the running 1.26.0 panel=[$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' awg-router | sed -n 's/^AWG_INIT_PORT=//p')]"
      c5_cut "${CUT:-hm7}" "1.26.0 on the host → the branch in container mode" env AWGR_MODE=container AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update
      sleep 6; hm_view "cut ${CUT:-hm7}: right after"; reboot_emu; sleep 60; c5_after "cut ${CUT:-hm7}: after the reboot" 30
      log="$LOGS/c5upcut2.log"; c5_run "$log" env AWGR_MODE=container AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update; rc=$?
      c4_says "$log" "again" 34; res "c5upcut: the same command again: rc=$rc mode=$(envget AWG_MODE)"; t=$(wait_panel 1.27.0 120)
      c5_after "cut ${CUT:-hm7}: the same command again" 120
      hm_cmp "files after the cut and the same command" "$LOGS/host-before.conf" "$DIR/awg-server/data/awg0.conf"
      reboot_emu; c5_after "cut ${CUT:-hm7}: one more reboot" 90; hostleft "c5upcut: the end" ;;
    c5noenv)
      note "no HOME, no terminal, through a pipe (cloud-init)"; log="$LOGS/c5noenv.log"
      setsid env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin AWGR_SRC_URL="file://$LOGS/br.tgz" bash -c "cat $SRC/install.sh | bash" >"$log" 2>&1; rc=$?
      hide_secrets "$DIR"; c4_says "$log" "install" 60
      res "c5noenv: rc=$rc mode=$(envget AWG_MODE) access=$(envget PANEL_ACCESS) containers=[$(docker ps -a --format '{{.Names}}={{.State}}' | grep -E 'amnezia|awg-router' | tr '\n' ' ')]"
      prep 1.27.0 && wg_up; sleep 5; win "c5noenv"; hm_view "c5noenv" ;;
    c5upmode)  # MODE host: 1.26.0 в режиме хоста → ветка в режиме контейнера; MODE own: наоборот
      install_from_rel; prep 1.26.0 || return 1
      if [ "$MODE" = host ]; then hm_snap; v="AWGR_MODE=container"; else appkey >"$LOGS/hostkey"; v="AWGR_MODE=host AWGR_MOVE=yes"; fi
      base; note "an update to the branch and the other mode at once: $v"; log="$LOGS/c5upmode.log"
      # shellcheck disable=SC2086
      c5_run "$log" env $v AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update; rc=$?
      c4_says "$log" "update" 40; res "c5upmode: rc=$rc mode=$(envget AWG_MODE) panel=$(ver)"
      t=$(wait_panel 1.27.0 120); c5_after "c5upmode" 120
      wg_up; reboot_emu; c5_after "c5upmode: after the reboot" 90; hostleft "c5upmode: after the reboot"
      note "back to 1.26.0"; upd rel 1.26.0; c5_after "c5upmode: the rollback" 90 ;;
    c5mvt)     # перенос контейнера приложения в свой, обрыв в хвосте (панель ещё стоит, политика уже «unless-stopped»), «перезагрузка»
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; appkey >"$LOGS/hostkey"; appkey >"$LOGS/appkey0"
      c5_cut mvt "the app's container into ours, the tail" env AWGR_APP=move AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update
      sleep 6; hm_view "cut mvt: right after"; reboot_emu; sleep 60; c5_after "cut mvt: after the reboot" 30; mvview "cut mvt: after the reboot"
      note "the same update again"; upd bpx 1.27.0; c5_after "cut mvt: the same update again" 120; mvview "cut mvt: end" ;;
    c5own)     # свой контейнер, AWGR_MODE=host без AWGR_MOVE
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; appkey >"$LOGS/hostkey"; log="$LOGS/c5own.log"; base; wgbase
      c5_run "$log" env AWGR_MODE=host AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; rc=$?
      c4_says "$log" "reconfigure" 40; res "c5own: asked for host mode, rc=$rc (must be 1), .env mode=$(envget AWG_MODE)"; c5_after "c5own" 120
      log="$LOGS/c5own2.log"; base; wgbase     # решения Ч, 4б: слово, которое назвал отказ
      c5_run "$log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; rc=$?
      c4_says "$log" "with AWGR_MOVE=yes" 40; res "c5own then AWGR_MOVE=yes: rc=$rc mode=$(envget AWG_MODE)"; t=$(wait_panel 1.27.0 120); c5_after "c5own then AWGR_MOVE=yes" 120 ;;
    c5both)    # режим хоста → контейнер приложения (сервер хоста остановлен, папка на месте) → AWGR_MODE=host AWGR_MOVE=yes: чей сервер ведёт панель
      MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; hm_snap
      app_container; log="$LOGS/c5both.log"
      c5_run "$log" env AWGR_MODE=container AWGR_APP=keep AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; rc=$?; c4_says "$log" "to the container" 24
      res "c5both: the panel leads the app's container now: rc=$rc mode=$(envget AWG_MODE)"; t=$(wait_panel 1.27.0 120)
      local pk; pk=$(api POST users '{"name":"app-client"}' | jqp 'd["public_key"]'); sleep 4; client_conf "$pk"
      ip netns exec ucli ip addr flush dev ucli0; ip netns exec ucli /usr/local/bin/f2-awg setconf ucli0 "$LOGS/ucli0.conf"; ip netns exec ucli ip addr add "$(cat "$LOGS/client-addr")" dev ucli0
      ip netns exec ucli ip route replace "$S1/32" dev ucli0; ip netns exec ucli ip route replace "$S2/32" dev ucli0
      appkey >"$LOGS/hostkey"; t=$(wait_s2 90) && res "c5both: a client of the app's container reaches S2 (${t}s)" || res "c5both: a client of the app's container does NOT reach S2"
      hm_view "c5both: container mode"; base; log="$LOGS/c5both2.log"
      c5_run "$log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; rc=$?; c4_says "$log" "move to the host" 30
      res "c5both: AWGR_MODE=host AWGR_MOVE=yes: rc=$rc mode=$(envget AWG_MODE)"; t=$(wait_panel 1.27.0 120); c5_after "c5both: after AWGR_MOVE=yes" 60; c4_ctl "c5both: after AWGR_MOVE=yes"
      # решения Ч, 4б (Ч4б.11): отказ ничего не тронул; AWGR_REPLACE=yes — прежний в сторону, сервер контейнера на его место
      c5_place "c5both" "--reconfigure" ;;
    c5two)     # новая установка: на хосте чужой сервер РАБОТАЕТ, рядом контейнер приложения с клиентом стенда
      c5_foreign; app_container || return 1; site_up
      c5_client_of app 10.8.2.2 4711; c5_probe_up "a server on the host and an app's container, both running, no panel"
      c5_unpack; log="$LOGS/c5two.log"
      c5_run "$log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; c4_says "$log" "a new install: move to the host" 30
      res "c5two: AWGR_MOVE=yes: rc=$rc (must be 1) .env mode=[$(envget AWG_MODE)] host server: $(systemctl is-active awg-quick@awg0) key=$(c5_key "$HOSTCONF")"
      c5_place "c5two" "" ;;
    c5h35)     # свой контейнер «создан, ни разу не запущен»: без записи — панель запускает сама; с записью, чужой, с отметкой перехода — нет
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1
      c5_created() { # тот же контейнер — создан заново и не запущен
        docker inspect amnezia-awg2 >"$LOGS/own.json"; docker rm -f amnezia-awg2 >/dev/null
        docker create --name amnezia-awg2 --restart always --log-driver none --entrypoint dumb-init --no-healthcheck --cap-add=NET_ADMIN --cap-add=SYS_MODULE --device /dev/net/tun \
          -p 4712:4712/udp -v /lib/modules:/lib/modules -v "${1:-$DIR/awg-server/data}:/opt/amnezia/awg" --sysctl net.ipv4.conf.all.src_valid_mark=1 --sysctl net.ipv4.conf.all.rp_filter=2 amnezia-awg2 /opt/amnezia/start.sh >/dev/null
      }
      c5_see() { local i; for i in $(seq 1 "$2"); do [ "$(docker inspect -f '{{.State.Running}}' amnezia-awg2 2>/dev/null)" = true ] && break; sleep 1; done; res "$1: the container is $(cst amnezia-awg2) after ${i}s"; }
      base; c5_created; c5_see "no record: ours" 110; t=$(wait_s2 60) && res "no record: the client (${t}s)" || res "no record: the client does NOT reach S2"; win "no record: ours"
      docker stop -t 2 awg-router >/dev/null; c5_created; echo container >"$DIR/data/mode-from"; docker start awg-router >/dev/null; c5_see "a mode switch under way (mode-from)" 100
      rm -f "$DIR/data/mode-from"; c5_see "the mark gone" 60; wait_s2 60 >/dev/null
      mkdir -p /root/other; cp -a "$DIR/awg-server/data/." /root/other/; docker stop -t 2 awg-router >/dev/null; c5_created /root/other; docker start awg-router >/dev/null; c5_see "another folder (not ours)" 100
      docker stop -t 2 awg-router >/dev/null; c5_created; docker start awg-router >/dev/null; c5_see "ours again" 110; wait_s2 60 >/dev/null
      awg_off "h35"; docker stop -t 2 awg-router >/dev/null; c5_created; docker update --restart no amnezia-awg2 >/dev/null; docker start awg-router >/dev/null; c5_see "switched off in the panel" 100; win "h35: the end" ;;
    c5apt)     # в системе один мёртвый источник apt (чужой PPA без этого выпуска: 404) — ставится ли модуль ядра при новой установке
      c5_aptview() { apt-get update -qq >"$LOGS/apt.out" 2>&1; res "$1: apt-get update rc=$?: $(tail -n 2 "$LOGS/apt.out" | tr '\n' ' ' | cut -c1-260)"; apt-get install -y -qq --reinstall bc >/dev/null 2>&1; res "$1: apt-get install of a package rc=$?"; }
      c5_eng() { res "$1: module loaded [$(cat /sys/module/amneziawg/version 2>/dev/null)], package [$(dpkg-query -W -f '${Package}=${db:Status-Abbrev} ' amneziawg-dkms amneziawg 2>/dev/null)], engine in the panel [$(api GET server | jqp '[d.get("engine"), (d.get("kernel") or {}).get("state")]' 2>/dev/null)]"; }
      c5_aptview "a clean machine"
      [ "${VAR:-dead}" = dead ] && { echo 'deb [trusted=yes] https://ppa.launchpadcontent.net/amnezia/no-such-ppa/ubuntu noble main' >/etc/apt/sources.list.d/old-ppa.list; c5_aptview "with a dead source"; }
      c5_unpack; log="$LOGS/c5apt.log"
      c5_run "$log" env AWGR_INSTALL=container AWGR_ACCESS=ssh bash "$DIR/install.sh"; rc=$?
      c4_says "$log" "new install" 40; res "c5apt ${VAR:-dead}: rc=$rc"; grep -iE -A6 'kernel module' "$log" | head -24; c5_eng "c5apt ${VAR:-dead}: after the install"
      [ "${VAR:-dead}" = dead ] || return 0
      c5_run "$LOGS/k1.log" env AWGR_YES=y awg-router install-kernel; res "awg-router install-kernel, the source still there: rc=$?: $(tail -n 3 "$LOGS/k1.log" | tr '\n' ' ' | cut -c1-300)"
      rm -f /etc/apt/sources.list.d/old-ppa.list
      c5_run "$LOGS/k2.log" env AWGR_YES=y awg-router install-kernel; res "awg-router install-kernel, the source removed: rc=$?: $(tail -n 3 "$LOGS/k2.log" | tr '\n' ' ' | cut -c1-300)"; c5_eng "c5apt: the end" ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
