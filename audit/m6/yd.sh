# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд исправлений Я, чат 6г (переносы сервера между хостом и контейнером). Подключается из st.sh; задания — jobs8.json.
#   ydapp — контейнер не панелью → свой, VAR — его имя: свой не поднялся; порт занят; не поднимаются оба; вышло, потом свой остановлен и удалён
#   ydcut — тот же перенос убит на шаге CUT (ma1…ma5), панель одна 150 с, перезагрузка, та же команда; VAR — имя
#   ydhost — хост → свой контейнер не вышел, рядом WireGuard и SOCKS5 хоста; потом вышел
#   ydsrv — контейнер → хост не вышел (служба не запускается): назад за закрытым портом; выключенный — выключен; потом вышел
#   ydun  — удаление «оставить»: служба, остановленная прежним удалением, не запускается (host); контейнер, остановленный руками (own)
#   ydrb  — откат из режима хоста: какими словами; ydref — обновление, и новый контейнер не поднимается: прежний работал; прежний тоже не встаёт
#   ydfit — systemd-detect-virt не отвечает: открывается ли панель; ydclk — «Обновить» убито, часы назад на сутки: кончится ли «идёт»
# Удалить с ветками audit-tmp-yafix-6d-*.
yd_in() { docker exec "$1" sh -c 'ip link show awg0 || ip link show wg0' >/dev/null 2>&1 && echo up || echo DOWN; }
yd_cs() { res "$1: $(docker ps -a --format '{{.Names}}' | grep -E '^(amnezia-awg|awg-router)' | sort | while read -r c; do printf '%s=%s ' "$c" "$(cst "$c")"; done)marks=[$(ls "$DIR/data" | grep -xE 'mode-from|host-move|port-change.json|installing|awg-off.json|dns-nets' | tr '\n' ' ')] gate=$(nft list table inet awgr_gate 2>/dev/null | grep -c drop) autostart=[$(cat "$DIR/data/app-autostart.json" 2>/dev/null)]"; }
yd_run() { # $1 метка, остальное — команда
  local l=$1 rc; shift; c5_run "$LOGS/yd.log" "$@"; rc=$?; y8_nc "$LOGS/yd.log" | grep -vE '^ *$' | grep -aE '^ *!|✗|AmneziaWG|amnezia-awg' | tail -n 12 | cut -c1-520 | sed "s/^/says [$l]: /"; res "$l: rc=$rc"; return $rc
}
yd_mv() { yd_run "$1" env AWGR_APP=move AWGR_SRC_URL="file://$LOGS/$2.tgz" awg-router update; }
yd_end() { res "$1: $(y9_s2 "the client" "${2:-120}")"; yd_cs "$1"; win "$1"; wwin "$1"; wgbase; }
yd_grab() { # порт занят чужой программой, как только его отпустят, и пока есть /run/ydgrab
  touch /run/ydgrab; python3 - "$1" <<'PY' &
import os, socket, sys, time
while os.path.exists("/run/ydgrab"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", int(sys.argv[1])))
    except OSError:
        s.close(); time.sleep(0.005); continue
    print("the port is taken by another program", flush=True)
    while os.path.exists("/run/ydgrab"):
        time.sleep(0.1)
PY
}
yd_ids() { echo "wg=$(systemctl is-active awg-router-wg)/$(systemctl show -p ActiveEnterTimestampMonotonic --value awg-router-wg) socks=$(docker inspect -f '{{.Id}} {{.State.Status}} {{.State.StartedAt}}' awg-router-socks 2>/dev/null | cut -c1-12,65-95)"; }
yd_noserv() { # $1 on|off: служба сервера на хосте не запускается
  local d=/etc/systemd/system/awg-quick@awg0.service.d; if [ "$1" = on ]; then mkdir -p $d; printf '[Service]\nExecStartPre=/bin/false\n' >$d/yd.conf; else rm -rf $d; fi; systemctl daemon-reload; systemctl reset-failed awg-quick@awg0 2>/dev/null; :
}
yd_bad() { # $1 контейнер, $2 bad|good: маскировка, с которой сервер не поднимается; работающий её не читает
  docker cp "$1:/opt/amnezia/awg/awg0.conf" /root/yd.conf >/dev/null
  if [ "$2" = bad ]; then sed -i 's/^Jmin = .*/Jmin = 900/; s/^Jmax = .*/Jmax = 50/' /root/yd.conf; else sed -i 's/^Jmin = .*/Jmin = 40/; s/^Jmax = .*/Jmax = 70/' /root/yd.conf; fi
  docker cp /root/yd.conf "$1:/opt/amnezia/awg/awg0.conf" >/dev/null
}
yd_up() { local t0; t0=$(cut -d. -f1 /proc/uptime); while [ $(( $(cut -d. -f1 /proc/uptime) - t0 )) -lt "$1" ]; do sleep 1; done; }
yd_chain() {
  local a t rc k s0 w
  case "$1" in
    ydapp)
      export APPNAME=${VAR:-amnezia-awg2}; MODE=app; a=$APPNAME; y8_up || return 1; y9_wg; sleep 20; appkey "$a" >"$LOGS/appkey0"; yd_cs "ydapp: before"; base; wgbase
      yd_mv "ydapp: ours does not come up" sbad; yd_end "ydapp: ours did not come up"
      yd_grab 4711; yd_mv "ydapp: the port is taken" bpx; yd_cs "ydapp: the port is taken"; sleep 75; yd_cs "ydapp: +75 s"; res "ydapp: the port is still taken: $(y9_s2 "the client" 5); the other program's port is open to it: gate $(nft list table inet awgr_gate 2>/dev/null | grep -c 4711)"
      rm -f /run/ydgrab; t=$(cut -d. -f1 /proc/uptime); res "ydapp: the port is free: $(y9_s2 "the client" 200), nobody touched anything ($(( $(cut -d. -f1 /proc/uptime) - t )) s)"; yd_end "ydapp: the port is free"
      yd_bad "$a" bad; yd_mv "ydapp: neither comes up" brx; res "ydapp: awg0 in $a: $(yd_in "$a")"; yd_cs "ydapp: neither comes up"; yd_bad "$a" good; docker restart -t 2 "$a" >/dev/null; yd_end "ydapp: the config put right"
      yd_mv "ydapp: a good move" bpx; res "ydapp: key $([ "$(appkey amnezia-awg2)" = "$(cat "$LOGS/appkey0")" ] && echo same || echo CHANGED)"; yd_end "ydapp: a good move"
      docker stop -t 3 amnezia-awg2 >/dev/null; yd_up 150; yd_cs "ydapp: ours stopped by hand, 150 s later"; docker start amnezia-awg2 >/dev/null; yd_end "ydapp: ours started"
      docker rm -f amnezia-awg2 >/dev/null; yd_up 150; yd_cs "ydapp: ours removed, 150 s later"; res "ydapp: ours removed: $(y9_s2 "the client" 5); the panel says: $(api GET state | jqp 'json.dumps([d.get("servers"), d.get("target_error"), (d.get("target") or {}).get("error")], ensure_ascii=False)' | cut -c1-300)"; wwin "ydapp: ours removed (the WireGuard client)" ;;
    ydcut)
      export APPNAME=${VAR:-amnezia-awg2} NOBOOT=1 APPDNS=1; MODE=app; y8_up || return 1; y9_wg; appkey "$APPNAME" >"$LOGS/appkey0"; base; wgbase
      export AWGR_APP=move; cutrun "${CUT:-ma2}" bpx 1.27.0; unset AWGR_APP; yd_cs "ydcut $CUT: the end"; res "ydcut: key $([ "$(appkey amnezia-awg2)" = "$(cat "$LOGS/appkey0")" ] && echo same || echo CHANGED)"; dnsq "ydcut $CUT: the end" ;;
    ydhost)
      y8_up || return 1; y9_wg; y9_socks; sleep 20; upd sbad 1.27.0; sleep 20; s0=$(yd_ids); base; wgbase; res "ydhost: before: $s0"
      yd_run "ydhost: ours does not come up" env AWGR_MODE=container AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; sleep 20
      res "ydhost: WireGuard and SOCKS5 of the host $([ "$(yd_ids)" = "$s0" ] && echo "were not touched" || echo "WERE TAKEN DOWN: $(yd_ids)"); mode=$(envget AWG_MODE); left: $(y9_left)"; yd_end "ydhost: ours did not come up"
      upd br 1.27.0; base; wgbase; yd_run "ydhost: a good move" env AWGR_MODE=container AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; yd_end "ydhost: a good move" 150 ;;
    ydsrv)
      y8_up || return 1; y9_wg; sleep 15; appkey >"$LOGS/appkey0"; yd_cs "ydsrv: before"; yd_noserv on; k="env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure"; base; wgbase
      # shellcheck disable=SC2086
      yd_run "ydsrv: the service does not start" $k; sleep 10; res "ydsrv: mode=$(envget AWG_MODE), awg0 on the host: $(systemctl is-active awg-quick@awg0)"; yd_end "ydsrv: back in the container"
      awg_off "ydsrv"; yd_cs "ydsrv: switched off"; base; mkdir -p /etc/amnezia/amneziawg; chattr +i /etc/amnezia/amneziawg
      # shellcheck disable=SC2086
      yd_run "ydsrv: switched off, the files cannot be written" $k; chattr -i /etc/amnezia/amneziawg; sleep 30; res "ydsrv: switched off: mode=$(envget AWG_MODE)"; yd_cs "ydsrv: switched off, back"; res "ydsrv: switched off in the panel: $(y9_s2 "the client" 5)"; win "ydsrv: switched off"; awg_on "ydsrv"; yd_end "ydsrv: switched on"
      yd_noserv off
      # shellcheck disable=SC2086
      yd_run "ydsrv: a good move" $k; res "ydsrv: mode=$(envget AWG_MODE)"; yd_end "ydsrv: a good move" 150 ;;
    ydun)
      y8_up || return 1; k=/etc/amnezia/amneziawg/awgr-uninstall-stop
      if [ "$MODE" = host ]; then
        docker stop awg-router >/dev/null; : >$k; systemctl disable --now awg-quick@awg0 >/dev/null 2>&1; yd_noserv on
        y9_un "$LOGS/un.log"; res "ydun: uninstall «keep» after a cut one, the service does not start: rc=$?, the mark $([ -f $k ] && echo there || echo gone), the service $(systemctl is-active awg-quick@awg0)"; y8_nc "$LOGS/un.log" | tail -n 5 | sed 's/^/says: /'
        yd_noserv off; systemctl enable --now awg-quick@awg0 >/dev/null 2>&1; res "ydun: the command it printed: rc=$?, the service $(systemctl is-active awg-quick@awg0)"
      else
        docker stop -t 3 amnezia-awg2 >/dev/null; sleep 5; y9_un "$LOGS/un.log"; res "ydun: uninstall «keep», our container stopped by hand: rc=$?, it is $(cst amnezia-awg2)"; y8_nc "$LOGS/un.log" | tail -n 4 | sed 's/^/says: /'
        docker start amnezia-awg2 >/dev/null; res "ydun: started: $(y9_s2 "the client" 60)"
      fi ;;
    ydrb)
      y8_up || return 1; y9_wg; y9_socks; sleep 15; api PUT server '{"wg": {"on": false}}' >/dev/null; sleep 10; yd_run "ydrb: a rollback" env AWGR_SRC_URL="$REL_URL" awg-router update; w=$?
      res "ydrb: rc=$w, the panel $(wait_panel 1.26.0 150 >/dev/null; ver); words about a container: $(y8_nc "$LOGS/yd.log" | grep -c 'routing back into the AmneziaWG container'); first words: $(y8_nc "$LOGS/yd.log" | head -n 3 | tr '\n' '|' | cut -c1-300)"; res "ydrb: $(y9_s2 "the client" 120); left: $(y9_left)" ;;
    ydref)
      y8_up || return 1; sleep 10; base; yd_run "ydref: the new one does not come up" env AWGR_SRC_URL="file://$LOGS/sbad.tgz" awg-router update; yd_end "ydref: the old one"
      k="$DIR/awg-server/data/awg0.conf"; sed -i 's/^Jmin = .*/Jmin = 900/; s/^Jmax = .*/Jmax = 50/' "$k"; yd_run "ydref: neither comes up" env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update; res "ydref: awg0 $(yd_in amnezia-awg2)"
      yd_run "ydref: it lay before" env AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update; sed -i 's/^Jmin = .*/Jmin = 40/; s/^Jmax = .*/Jmax = 70/' "$k"; docker restart -t 2 amnezia-awg2 >/dev/null; yd_end "ydref: the config put right" ;;
    ydfit)
      y8_up || return 1; w=$(command -v systemd-detect-virt); mv "$w" "$w.keep"; printf '#!/bin/sh\nexec sleep 600\n' >"$w"; chmod 755 "$w"; base; docker restart -t 5 awg-router >/dev/null; t=$(cut -d. -f1 /proc/uptime)
      for k in 1 2 3 4 5 6; do s0=$(date +%s%N); rc=$(api GET state | jqp 'd.get("_err") or "the page opens, server " + str((d.get("target") or {}).get("name"))'); res "ydfit: +$(( $(cut -d. -f1 /proc/uptime) - t ))s: $rc, in $(( ($(date +%s%N) - s0) / 1000000 )) ms"; sleep 3; done
      res "ydfit: «Install»: $(api POST engine/install '{}' | cut -c1-200)"; mv -f "$w.keep" "$w"; yd_end "ydfit: the end" ;;
    ydclk)
      y9_mkv bold "$PANELO_REF" 1.25.9; install_from "$LOGS/bold.tgz"; y9_on; prep 1.25.9 || return 1; systemctl set-environment "AWGR_SRC_URL=file://$LOGS/bpx.tgz"; api POST update/check '{}' >/dev/null
      res "ydclk: pressed: $(api POST update/run '{}' | cut -c1-100)"; for k in $(seq 1 1200); do grep -q "Starting\|Updating the AmneziaWG" "$DIR/data/update.log" 2>/dev/null && break; sleep 0.1; done
      systemctl kill -s KILL awg-router-update; timedatectl set-ntp false; systemctl stop systemd-timesyncd chrony 2>/dev/null; date -s '-1 day' >/dev/null; res "ydclk: killed at «$(tail -n 1 "$DIR/data/update.log" | cut -c1-80)», the clock a day back"; docker start awg-router >/dev/null 2>&1; t=$(cut -d. -f1 /proc/uptime)
      while [ $(( $(cut -d. -f1 /proc/uptime) - t )) -lt 300 ]; do w=$(api GET state | jqp 'd["version"]["update"].get("state")'); [ "$w" = running ] || [ "$w" = None ] || [ -z "$w" ] || break; sleep 3; done
      res "ydclk: update=$w after $(( $(cut -d. -f1 /proc/uptime) - t ))s; press again: $(api POST update/run '{}' | cut -c1-120)"; for k in $(seq 1 200); do w=$(api GET state | jqp 'json.dumps([d["version"]["current"], d["version"]["update"]])'); case "$w" in *'"done"'*|*'"failed"'*) break ;; esac; [ $((k % 20)) = 1 ] && y8_nc "$DIR/data/update.log" | tail -n 1 | cut -c1-160 | sed "s/^/log +$((k * 3))s: /"; sleep 3; done; y8_nc "$DIR/data/update.log" | tail -n 15 | cut -c1-200 | sed 's/^/log: /'; res "ydclk: $w; $(y9_s2 "the client" 150)"; yd_cs "ydclk: the end" ;;
  esac
}
