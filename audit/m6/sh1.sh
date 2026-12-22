# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд проверки Ш, часть 1. Подключается из st.sh. Цепочки:
#   s1rep  — чужой сервер на хосте, новая установка AWGR_REPLACE=yes: VAR mode (с AWGR_MODE=container, Ш1.01) | ctl (без режима)
#   s1two  — свой контейнер и рядом amnezia-awg: AWGR_MODE=host AWGR_MOVE=yes AWGR_REPLACE=yes дважды (Ш1.02)
#   s1gone — выключенный AmneziaWG удалён уборкой Docker: VAR move (AWGR_MODE=host AWGR_MOVE=yes, Ш1.03) | upd (обновление)
#   s1unit — служба хоста не останавливается: VAR all | keep | tocont | rb, CUTHOW hang (ExecStop висит) | failed (ExecStop с ошибкой)
#   s1roff — обновление выключенного AmneziaWG убито между двумя переименованиями, панель работает (1.11)
#   s1rr   — обрыв CUT, потом обрыв самого возврата CUT2, потом та же команда (1.05)
#   s1cuts — два оборванных перехода подряд: «хост → контейнер» CUT и «контейнер → хост» CUT2, потом обновление (1.13)
#   s1stop — прежний сервер хоста остановлен, папка на месте, установщик убит (Ш1.04), потом другая команда
# Удалить с веткой audit-tmp-sh1-inst.

s1_srv() { # $1 метка: что на хосте и в контейнерах
  res "$1: host awg0: service $(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) link=$([ -d /sys/class/net/awg0 ] && echo up || echo none) key=$(c5_key "$HOSTCONF") clients=$(c5_peers "$HOSTCONF"); the clients' server key=$(cut -c1-8 "$LOGS/hostkey" 2>/dev/null); UDP listening: [$(ss -Hlnu | awk '{print $4}' | sed 's/.*://' | sort -un | tr '\n' ' ')]; containers=[$(docker ps -a --format '{{.Names}}={{.State}}' | grep -E 'amnezia|awg-router' | sort | tr '\n' ' ')]; marks=[$(ls "$DIR"/data/mode-from "$DIR"/data/host-move "$DIR"/data/port-change.json "$DIR"/data/uninstall-failed 2>/dev/null | sed 's,.*/,,' | tr '\n' ' ')] .env=[$(envget AWG_MODE)] aside=[$(ls -d "$HDIR".* 2>/dev/null | sed 's,.*amneziawg,,' | tr '\n' ' ')]"
}
s1_nat() { # $1 метка: остались ли правила NAT и пересылки серверов хоста
  res "$1: left of the host's servers: links=[$(ls /sys/class/net | grep -xE 'awg0|awgw0|awgs0' | tr '\n' ' ')] MASQUERADE=$(iptables -t nat -S POSTROUTING 2>/dev/null | grep -cE -- '-s 10\.[0-9.]+/24 .*MASQUERADE') FORWARD=$(iptables -S FORWARD 2>/dev/null | grep -cE -- '-[io] (awg0|awgw0) ') panel tables=[$(nft list tables 2>/dev/null | grep awgr | awk '{print $2":"$3}' | tr '\n' ' ')] jobs=[$(systemctl list-jobs --no-legend 2>/dev/null | awk '{print $2"/"$3"/"$4}' | grep -i awg | tr '\n' ' ')] wants=[$(ls /etc/systemd/system/multi-user.target.wants 2>/dev/null | grep -i awg | tr '\n' ' ')]"
}
s1_img() { res "$1: images: $(docker images --no-trunc --format '{{.Repository}}:{{.Tag}}={{.ID}}={{.Size}}' | grep -E 'awg-router|amnezia' | sed 's/sha256:\(.\{12\}\)[0-9a-f]*/\1/; s#ghcr.io/r-slashslash/##' | tr '\n' ' ')"; }
s1_rules() { res "$1: iptables: $( { iptables -S FORWARD; iptables -t nat -S POSTROUTING; } 2>/dev/null | grep -E 'awg|-s 10\.' | sort | uniq -c | tr -s ' ' | tr '\n' '|' | cut -c1-900)"; }
s1_second() { # второй контейнер AmneziaWG, не панелью: amnezia-awg, порт 4733
  local srv pan; rel_tgz || return 1; srv=$(rel_ref SERVER_IMAGE); pan=$(rel_ref PANEL_IMAGE)
  docker pull -q "$srv" >/dev/null; docker pull -q "$pan" >/dev/null; mkdir -p "$LOGS/second"
  docker run --rm --network none -v "$LOGS/second:/out" "$pan" python3 -m app.initserver --out /out --port 4733 --subnet 10.8.33.0/24
  printf '#!/bin/bash\nawg-quick up /opt/amnezia/awg/awg0.conf\niptables -t nat -A POSTROUTING -s 10.8.33.0/24 -j MASQUERADE\ntail -f /dev/null\n' >"$LOGS/second.sh"; chmod 755 "$LOGS/second.sh"
  docker create --name amnezia-awg --restart always --cap-add=NET_ADMIN --cap-add=SYS_MODULE --device /dev/net/tun -p 4733:4733/udp \
    --sysctl net.ipv4.conf.all.src_valid_mark=1 "$srv" >/dev/null
  docker cp "$LOGS/second/." amnezia-awg:/opt/amnezia/awg/; docker cp "$LOGS/second.sh" amnezia-awg:/opt/amnezia/start.sh
  docker start amnezia-awg >/dev/null; sleep 4
  res "the second container amnezia-awg: $(cst amnezia-awg), key $(c5_key "$LOGS/second/awg0.conf")"
}
s1_bad_stop() { # службы хоста не останавливаются: $1 hang (без срока) | hang90 (срок systemd) | failed (уже «failed») | late (ошибка — когда остановят)
  local u cmd='/bin/sleep 900' to=20; case "$1" in failed|late) cmd=/bin/false ;; hang) to=infinity ;; hang90) to=90 ;; esac
  for u in awg-quick@awg0 awg-router-wg; do
    mkdir -p "/etc/systemd/system/$u.service.d"
    printf '[Service]\nExecStop=\nExecStop=%s\nTimeoutStopSec=%s\n' "$cmd" "$to" >"/etc/systemd/system/$u.service.d/s1.conf"
  done
  systemctl daemon-reload
  if [ "$1" = failed ]; then systemctl stop awg-quick@awg0 awg-router-wg 2>/dev/null; sleep 2; fi
  res "the services can't be stopped ($1): awg0 $(systemctl is-active awg-quick@awg0)/link $([ -d /sys/class/net/awg0 ] && echo up || echo none), awgw0 $(systemctl is-active awg-router-wg)/link $([ -d /sys/class/net/awgw0 ] && echo up || echo none), module $([ -d /sys/module/amneziawg ] && echo loaded || echo none)"
}
s1_good_stop() { rm -rf /etc/systemd/system/awg-quick@awg0.service.d /etc/systemd/system/awg-router-wg.service.d; systemctl daemon-reload; }

s1_chain() {
  local t rc log t0 cmd n0 ok real
  case "$1" in
    s1rep)
      c5_foreign; c5_probe_up "a foreign server on the host, no panel yet"; c5_unpack; log="$LOGS/s1rep.log"
      if [ "${VAR:-mode}" = mode ]; then cmd="env AWGR_MODE=container AWGR_REPLACE=yes"; else cmd="env AWGR_REPLACE=yes"; fi
      # shellcheck disable=SC2086
      c5_run "$log" $cmd AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; c4_says "$log" "$cmd" 40
      res "s1rep: $cmd: rc=$rc; the installer names the old server: $(grep -cE 'old AmneziaWG server is stopped|server on the host' "$log") time(s)"
      t=$(wait_panel 1.27.0 120); s1_srv "s1rep ${VAR:-mode}"
      t=$(wait_s2 40) && res "s1rep ${VAR:-mode}: the OLD server's client still gets to S2 (${t}s)" || res "s1rep ${VAR:-mode}: the old server's client gets nowhere (it was replaced)"
      c5_run "$LOGS/s1rep2.log" env AWGR_MODE=container AWGR_REPLACE=yes AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; s1_srv "s1rep ${VAR:-mode}: the same command again rc=$?" ;;
    s1two)
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; appkey >"$LOGS/hostkey"; s1_second || return 1
      s1_srv "s1two: before"; cmd="env AWGR_MODE=host AWGR_MOVE=yes AWGR_REPLACE=yes AWGR_ACCESS=ssh bash $DIR/install.sh"
      for n0 in 1 2; do
        log="$LOGS/s1two$n0.log"; base
        # shellcheck disable=SC2086
        c5_run "$log" $cmd; rc=$?; c4_says "$log" "run $n0" 30; res "s1two: run $n0: rc=$rc"; t=$(wait_panel 1.27.0 120)
        s1_srv "s1two: run $n0"
        t=$(wait_s2 90) && res "s1two: run $n0: the client reaches S2 (${t}s)" || res "s1two: run $n0: the client does NOT reach S2 in 90s"
        res "s1two: run $n0: the panel's clients $(api GET state 2>/dev/null | jqp '[c.get("name") for c in d["clients"]]')"
      done ;;
    s1gone)
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; appkey >"$LOGS/hostkey"
      awg_off "s1gone"; docker container prune -f | tail -1; sleep 40; s1_srv "s1gone: switched off and pruned"
      log="$LOGS/s1gone.log"
      if [ "${VAR:-move}" = move ]; then c5_run "$log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh"; rc=$?
      else c5_run "$log" env AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update; rc=$?; fi
      c4_says "$log" "${VAR:-move}" 34; t=$(wait_panel 1.27.0 120); s1_srv "s1gone ${VAR:-move}: rc=$rc"
      res "s1gone: the keys kept in the panel's folder: $(c5_key "$DIR/awg-server/data/awg0.conf"), clients $(c5_peers "$DIR/awg-server/data/awg0.conf")"
      if [ "${VAR:-move}" = move ] && [ "$rc" != 0 ]; then      # сделать то, что сказал установщик: контейнер — снова, потом та же команда
        note "the installer's own advice"; c5_run "$LOGS/s1gone-a1.log" env AWGR_ACCESS=ssh bash "$DIR/install.sh"; res "s1gone: 'Make it again': rc=$?"; s1_srv "s1gone: made again"
        c5_run "$LOGS/s1gone-a2.log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh"; res "s1gone: the same command again: rc=$?"; c4_says "$LOGS/s1gone-a2.log" "again" 24
        t=$(wait_panel 1.27.0 120); s1_srv "s1gone: the same command again"
      fi
      awg_on "s1gone"; t=$(wait_s2 120) && res "s1gone ${VAR:-move}: switched on: the client reaches S2 (${t}s)" || res "s1gone ${VAR:-move}: switched on: the client does NOT reach S2 in 120s" ;;
    s1unit)
      ufw_on; MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; ss_on; hm_snap; appkey >/dev/null
      s1_nat "before"; s1_bad_stop "${CUTHOW:-hang}"; base; wgbase; log="$LOGS/s1unit.log"; t0=$(date +%s)
      case "${VAR:-all}" in
        all) python3 "$HERE/ptyrun.py" "$log" 900 "awg-router uninstall" 'Type yes: =>yes\n' 'The AmneziaWG server in(?s:.*)Enter a number \[1\]: =>2\n' 'Panel settings in(?s:.*)Enter a number \[1\]: =>2\n'; rc=$? ;;
        keep) python3 "$HERE/ptyrun.py" "$log" 900 "awg-router uninstall" 'Type yes: =>yes\n' 'The AmneziaWG server in(?s:.*)Enter a number \[1\]: =>1\n' 'Panel settings in(?s:.*)Enter a number \[1\]: =>1\n'; rc=$? ;;
        tocont) c5_run "$log" env AWGR_MODE=container AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; rc=$? ;;
        rb) c5_run "$log" env AWGR_SRC_URL="$REL_URL" awg-router update; rc=$? ;;
      esac
      c4_says "$log" "${VAR:-all}" 40; res "s1unit ${VAR:-all} ${CUTHOW:-hang}: rc=$rc in $(( $(date +%s) - t0 ))s"; hide_secrets "$DIR" 2>/dev/null
      s1_nat "s1unit ${VAR:-all}: after"; s1_srv "s1unit ${VAR:-all}: after"
      n0=$(plines); sleep 25; ok=$(tail -n +"$((n0 + 1))" "$LOGS/probe.log" | awk '$4 == "OK"' | wc -l)
      res "s1unit ${VAR:-all}: 25 s after: the AmneziaWG client's answers: $ok; WireGuard: $(wwin "x" 2>/dev/null | tail -1 | cut -c1-200)"
      win "s1unit ${VAR:-all}"
      if [ "${VAR:-all}" = tocont ] || [ "${VAR:-all}" = rb ]; then
        t=$(wait_s2 120) && res "s1unit ${VAR:-all}: the client reaches S2 (${t}s)" || res "s1unit ${VAR:-all}: the client does NOT reach S2"
        s1_good_stop; sleep 5; c4_ctl "s1unit ${VAR:-all}"
        note "the same command again, the services stop well"; base
        if [ "${VAR:-all}" = tocont ]; then c5_run "$log" env AWGR_MODE=container AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; else c5_run "$log" env AWGR_SRC_URL="$REL_URL" awg-router update; fi; rc=$?
        c4_says "$log" "again" 24; t=$(wait_s2 150) && res "s1unit ${VAR:-all}: again: rc=$rc the client reaches S2 (${t}s)" || res "s1unit ${VAR:-all}: again: rc=$rc the client does NOT reach S2"
        s1_srv "s1unit ${VAR:-all}: again"; s1_nat "s1unit ${VAR:-all}: again"
      fi ;;
    s1roff)
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; appkey >"$LOGS/hostkey"; awg_off "s1roff"; s1_srv "s1roff: off"
      real=$(command -v docker)
      cat >/usr/local/sbin/docker <<W
#!/bin/bash
case "\$1 \${2:-}" in "rename amnezia-awg2-next-"*) kill -9 \$(pgrep -f 'install.sh') ; exit 1 ;; esac
exec $real "\$@"
W
      chmod 755 /usr/local/sbin/docker; hash -r; log="$LOGS/s1roff.log"
      c5_run "$log" env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update; rc=$?; rm -f /usr/local/sbin/docker; hash -r
      c4_says "$log" "killed between the names" 12; s1_srv "s1roff: killed rc=$rc, right after"
      for t in 20 40 60 80 100; do sleep 20; res "s1roff: ${t} s: $(docker ps -a --format '{{.Names}}={{.State}}' | grep amnezia | tr '\n' ' ')panel $(api GET server 2>/dev/null | jqp 'str(d.get("awg_on")) + " " + str(d.get("servers_now") or d.get("awg_state") or "")' 2>/dev/null | cut -c1-120)"; done
      awg_on "s1roff"; t=$(wait_s2 120) && res "s1roff: switched on: S2 (${t}s)" || res "s1roff: switched on: FAIL S2 NOT reached"; s1_srv "s1roff: on"
      awg_off "s1roff"; upd bpx 1.27.0; s1_srv "s1roff: the next update"; awg_on "s1roff again"; t=$(wait_s2 120) && res "s1roff: after the next update: S2 (${t}s)" || res "s1roff: after the next update: FAIL S2 NOT reached" ;;
    s1rr)
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; appkey >"$LOGS/hostkey"
      c5_cut "${CUT:-mh3}" "container → host" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; s1_srv "s1rr: cut 1"
      c5_cut "${CUT2:-o:app.movehost+undo}" "the recovery itself" env AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update; s1_srv "s1rr: cut 2"
      [ "${AFTER:-reboot}" = reboot ] && { reboot_emu; sleep 40; }
      log="$LOGS/s1rr.log"; base; wgbase; c5_run "$log" env AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update; rc=$?; c4_says "$log" "the third run" 30
      res "s1rr: the third run: rc=$rc"; c5_after "s1rr: the third run" 120; s1_srv "s1rr: the third run"; c4_ctl "s1rr: the third run" ;;
    s1cuts)
      MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; hm_snap; c5_key "$HOSTCONF" >"$LOGS/hostkey"
      c5_cut "${CUT:-hm7}" "host → container" env AWGR_MODE=container AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; s1_srv "s1cuts: cut 1"
      c5_cut "${CUT2:-mh2}" "container → host" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; s1_srv "s1cuts: cut 2"
      reboot_emu; sleep 60; c5_after "s1cuts: after the reboot" 60; s1_srv "s1cuts: after the reboot"
      log="$LOGS/s1cuts.log"; base; wgbase; c5_run "$log" env AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update; rc=$?; c4_says "$log" "an update" 30
      res "s1cuts: an update: rc=$rc"; c5_after "s1cuts: an update" 120; s1_srv "s1cuts: an update"; c4_ctl "s1cuts: an update" ;;
    s1stop)
      c5_foreign; app_container || return 1; c5_probe_up "a server on the host with a client and an app's container, no panel"
      c5_unpack; real=$(command -v mv)
      # «systemctl stop» кончился — и установщик убит раньше, чем папка уйдёт в сторону
      printf '#!/bin/bash\ncase "$*" in "/etc/amnezia/amneziawg /etc/amnezia/amneziawg.removed-"*|*"/etc/amnezia/amneziawg/awg0.conf /etc/amnezia/amneziawg.removed-"*) kill -9 $(pgrep -f install.sh); exit 1 ;; esac\nexec %s "$@"\n' "$real" >/usr/local/sbin/mv; chmod 755 /usr/local/sbin/mv; hash -r
      c5_run "$LOGS/s1stop.log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_REPLACE=yes AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; rm -f /usr/local/sbin/mv; hash -r
      c4_says "$LOGS/s1stop.log" "killed" 12; s1_srv "s1stop: killed rc=$rc"
      note "the person gives up: the panel takes the container as it is"
      c5_run "$LOGS/s1stop2.log" env AWGR_MODE=container AWGR_APP=keep AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; c4_says "$LOGS/s1stop2.log" "the next command" 30
      s1_srv "s1stop: the next command rc=$rc"
      t=$(wait_s2 60) && res "s1stop: the client of the host's server reaches S2 (${t}s)" || res "s1stop: the client of the host's server does NOT reach S2 in 60s: nobody started it again" ;;
    s1lost)
      # 1.06: питание пропало через несколько секунд после записи .env: на диске .env уже новый, а data/mode-from — пустой (parts/1/probe/lostmark.sh)
      case "${VAR:-upd}" in
        app*) app_container || return 1; c5_probe_up "an app's container, no panel"; c5_unpack
              c5_run "$LOGS/s1lost0.log" env AWGR_MODE=container AWGR_APP=keep AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; hide_secrets "$DIR" 2>/dev/null; prep 1.27.0 || return 1
              sed -i 's/^AWG_MODE=.*/AWG_MODE=host/' "$DIR/.env"; cmd="env AWGR_MODE=host AWGR_MOVE=yes" ;;
        *) MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; hm_snap; c5_key "$HOSTCONF" >"$LOGS/hostkey"
              sed -i 's/^AWG_MODE=.*/AWG_MODE=container/' "$DIR/.env"; cmd="env AWGR_MODE=container" ;;
      esac
      : >"$DIR/data/mode-from"; res "s1lost: .env AWG_MODE=$(sed -n 's/^AWG_MODE=//p' "$DIR/.env"), mode-from $(stat -c %s "$DIR/data/mode-from") bytes"
      reboot_emu; sleep 45; s1_srv "s1lost: after the reboot"; t=$(wait_s2 60) && res "s1lost: after the reboot: the client reaches S2 (${t}s)" || res "s1lost: after the reboot: the client does NOT reach S2"
      log="$LOGS/s1lost.log"; base
      case "${VAR:-upd}" in
        *upd) c5_run "$log" env AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update; rc=$? ;;
        # shellcheck disable=SC2086
        *same) c5_run "$log" $cmd AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; rc=$? ;;
        *tty) python3 "$HERE/ptyrun.py" "$log" 900 "bash $DIR/install.sh --reconfigure" "${ASK:-Enter a number}=>1\n" 'Enter a number=>1\n' 'Enter a number=>1\n' 'Enter a number=>1\n'; rc=$? ;;
      esac
      c4_says "$log" "${VAR:-upd}" 44; res "s1lost ${VAR:-upd}: rc=$rc"; t=$(wait_panel 1.27.0 120); s1_srv "s1lost ${VAR:-upd}"
      t=$(wait_s2 60) && res "s1lost ${VAR:-upd}: the client reaches S2 (${t}s)" || res "s1lost ${VAR:-upd}: the client does NOT reach S2"
      base; sleep 25; win "s1lost ${VAR:-upd}: 25 s later"; s1_nat "s1lost ${VAR:-upd}"
      res "s1lost ${VAR:-upd}: the panel: $(api GET state 2>/dev/null | jqp 'str([c.get("name") for c in d["clients"]]) + " target " + str(d.get("target"))' | cut -c1-300)"; c4_ctl "s1lost ${VAR:-upd}"
      if [ "${AFTER:-}" = reboot ]; then
        reboot_emu; sleep 45; base; sleep 30; win "s1lost ${VAR:-upd}: one more reboot, 30 s"; s1_srv "s1lost ${VAR:-upd}: one more reboot"; s1_nat "s1lost ${VAR:-upd}: one more reboot"; c4_ctl "s1lost ${VAR:-upd}: one more reboot"
      fi ;;
    s1bad)
      # чужой сервер хоста на модуле ядра, его служба останавливается с ошибкой; новая установка AWGR_REPLACE=yes (retire_host_server)
      c5_unpack; env AWGR_YES=yes bash "$DIR/install.sh" --install-kernel </dev/null 2>&1 | tail -3; c5_foreign; c5_probe_up "a foreign server on the host (kernel module), no panel yet"
      s1_bad_stop "${CUTHOW:-late}"; log="$LOGS/s1bad.log"; t0=$(date +%s); if [ "${VAR:-cont}" = host ]; then cmd="env AWGR_MODE=host AWGR_REPLACE=yes"; else cmd="env AWGR_REPLACE=yes"; fi
      # shellcheck disable=SC2086
      c5_run "$log" $cmd AWGR_ACCESS=ssh AWGR_ENGINE=kernel bash "$DIR/install.sh"; rc=$?; c4_says "$log" "$cmd" 44; res "s1bad ${VAR:-cont}: rc=$rc in $(( $(date +%s) - t0 ))s"
      t=$(wait_panel 1.27.0 120); s1_srv "s1bad ${VAR:-cont}"; s1_nat "s1bad ${VAR:-cont}"
      t=$(wait_s2 40) && res "s1bad ${VAR:-cont}: the OLD server's client still gets to S2 (${t}s): the server named stopped works" || res "s1bad ${VAR:-cont}: the old server's client gets nowhere (as it must)"
      for t in 1 2 3; do sleep 20; s1_srv "s1bad ${VAR:-cont}: $((t * 20)) s later"; done ;;
    s1mark)
      # Ш1.07: оборванный перенос «хост → контейнер», удаление «оставить серверы», потом человек ставит на хост свой сервер — и снова панель
      MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; hm_snap; c5_key "$HOSTCONF" >"$LOGS/hostkey"
      c5_cut hm7 "host → container" env AWGR_MODE=container AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure
      log="$LOGS/s1mark-un.log"
      python3 "$HERE/ptyrun.py" "$log" 900 "awg-router uninstall" 'Type yes: =>yes\n' 'The AmneziaWG server in(?s:.*)Enter a number \[1\]: =>1\n' 'Panel settings in(?s:.*)Enter a number \[1\]: =>2\n'; rc=$?; hide_secrets "$DIR" 2>/dev/null
      c4_says "$log" "uninstall" 30; res "s1mark: uninstall rc=$rc; the mark: $([ -f "$DIR/data/host-move" ] && echo LEFT || echo gone)"; s1_srv "s1mark: uninstalled"
      c5_foreign; s1_srv "s1mark: the person's own server on the host"; n0=$(sha256sum "$HDIR/awg0.conf" | cut -c1-12)
      c5_unpack; log="$LOGS/s1mark.log"; c5_run "$log" env AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; c4_says "$log" "the panel again" 40
      s1_srv "s1mark: the panel again rc=$rc"
      res "s1mark: the person's server: service $(systemctl is-active awg-quick@awg0)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null), its config $([ "$(sha256sum "$HDIR/awg0.conf" 2>/dev/null | cut -c1-12)" = "$n0" ] && echo "in its place" || echo "NOT in its place: $(for f in "$HDIR".*/awg0.conf; do [ "$(sha256sum "$f" 2>/dev/null | cut -c1-12)" = "$n0" ] && echo "$f"; done)"), awg1 $(systemctl is-active awg-quick@awg1)" ;;
    s1tag)
      # обрыв «контейнер → хост» в ту секунду, когда маршрутизатор уже убран, а имя его образа ещё нет (mh6); та же команда без перезагрузки; потом обновление с другим образом
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; appkey >"$LOGS/hostkey"
      [ "${VAR:-cut}" = clean ] || { c5_cut mh6 "container → host" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; s1_img "s1tag: cut mh6"; }
      c5_run "$LOGS/s1tag.log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; res "s1tag: the same command rc=$?"; sleep 20; s1_img "s1tag: the same command"
      docker rm "$(docker ps -a --format '{{.Names}}' | grep -- '-moved-' | head -1)" >/dev/null 2>&1; res "s1tag: the kept container removed by the person"
      upd bpx 1.27.0; sleep 70; s1_img "s1tag: an update to another image"; upd br 1.27.0; sleep 70; s1_img "s1tag: one more update" ;;
    s1goless)
      # программа amneziawg-go сервера хоста убита (не хватило памяти): интерфейс пропал, а правила его PostUp — нет; панель поднимает сервер снова; потом «убрать всё»
      MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; hm_snap; s1_rules "s1goless: before"
      for n0 in 1 2; do
        res "s1goless: kill $n0: $(pgrep -af amneziawg-go | head -3 | tr '\n' '|' | cut -c1-160)"; pkill -9 -f 'amneziawg-go awg0'; sleep 3; s1_srv "s1goless: killed $n0"
        for t in 10 20 30 40 60 90; do sleep 10; [ -d /sys/class/net/awg0 ] && break; done; s1_srv "s1goless: up to ${t}s later"; s1_rules "s1goless: after kill $n0"
        t=$(wait_s2 60) && res "s1goless: kill $n0: the client reaches S2 (${t}s)" || res "s1goless: kill $n0: the client does NOT reach S2"
      done
      pkill -9 -f 'amneziawg-go awg0'; log="$LOGS/s1goless.log"
      python3 "$HERE/ptyrun.py" "$log" 900 "awg-router uninstall" 'Type yes: =>yes\n' 'The AmneziaWG server in(?s:.*)Enter a number \[1\]: =>2\n' 'Panel settings in(?s:.*)Enter a number \[1\]: =>2\n'; rc=$?
      c4_says "$log" "uninstall" 30; res "s1goless: remove everything rc=$rc"; s1_rules "s1goless: remove everything" ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
