# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд проверки Я, часть 8б (программы панели: откат, удаление, переносы, движок, кнопка «Обновить»). Подключается из st.sh; задания — jobs9.json.
#   y9btn  — настоящее нажатие «Обновить»: панель того же кода под номером 1.25.9 (на GitHub последний — 1.26.0), установщик берёт архив стенда;
#            VAR: ok | two (два нажатия) | oom (память задачи кончилась) | mute (GitHub молчит) | fail (не вышло, потом консоль) | full (диск полон)
#   y9flt  — сбой на каждом шаге: VAR=<leave|un|mv|link|port>+<refuse|late|kill>+<с>+<по>: команда человека, сбой, что стало, та же команда ещё раз, назад
#   y9eng  — движок кнопками: установка модуля, go → модуль → go, рядом чужой туннель на модуле
#   y9app  — контейнер приложения: app-autostart.json пуст после питания; перезагрузка; удаление; VAR=ctl — целый
#   y9port — порт панели занят; негодная переменная в .env; остановка с тремя серверами и выходами; панель замерла
#   y9dns  — перенос контейнера приложения с AmneziaDNS на хост: есть ли у его клиентов имена
#   y9bad  — удаление при испорченном state.json, конфиге не в UTF-8, полном диске
#   y9off  — откат, пока AmneziaWG выключен/пока его контейнер лежит; y9link — чужая сеть awgr-link
#   y9vm*  — в виртуальной машине: питание посреди обновления кнопкой и сразу после создания сервера
# Удалить с веткой audit-tmp-ya-8b.
y9_url() { echo "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/"; }
y9_poll() { python3 "$HERE/y9poll.py" "$(y9_url)" "$(envget PANEL_PASSWORD)" "$@" | sed 's/^/sees: /'; }
y9_mkv() { # $1 имя архива, $2 образ, $3 номер версии в коде (пусто — как есть)
  local t; t=$(mktemp -d); tar -xzf "$LOGS/br.tgz" -C "$t"; [ -n "${3:-}" ] && sed -i "s/^VERSION = .*/VERSION = \"$3\"/" "$t/awg-router/app/version.py"
  [ -n "$2" ] && printf 'PANEL_IMAGE=%s\n' "$2" >"$t/awg-router/IMAGES"; tar -C "$t" -czf "$LOGS/$1.tgz" awg-router; rm -rf "$t"
}
y9_on() { local i; for i in $(seq 1 90); do [ -n "$(ver)" ] && break; sleep 1; done; res "y9: the panel $(ver); switches on: $(api PUT server '{"awg_on": true, "wg": {"on": true}}' | cut -c1-80)"; touch "$LOGS/prep-done"; }
y9_wg() { wg_up >/dev/null 2>&1; local t; t=$(wait_wg 60) && res "y9: the WireGuard client reaches S2 (${t}s)" || res "y9: the WireGuard client does NOT reach S2"; }
y9_socks() { res "y9: SOCKS5 on: $(api PUT server '{"socks": {"on": true}}' | cut -c1-80)"; }
y9_left() { # что от 1.27.0 осталось на сервере, одной строкой
  {
    for c in awg-router-net awg-router-wg awg-router-socks; do docker container inspect $c >/dev/null 2>&1 && echo "container:$c"; done
    docker network inspect awgr-link >/dev/null 2>&1 && echo "net:awgr-link"; for f in link.json awg-off.json port-change.json mode-from host-move uninstall-failed; do [ -f "$DIR/data/$f" ] && echo "data:$f"; done
    nft list tables 2>/dev/null | awk '{print "host-table:" $2 ":" $3}' | grep awgr; ip rule show | grep -E '^(7000|69[0-9]{2}|19990|20[0-9]{3}):' | awk '{print "host-rule:" $1}'
    ls /sys/class/net | grep -E '^(awgr[0-9]|awgw0|awgs0|awlink0|awgq)' | sed 's/^/link:/'; [ -f "$WGUNIT" ] && echo "unit:awg-router-wg"; iptables-save 2>/dev/null | grep -oE 'awgr-[a-z]+-[0-9]+|-[io] (awgw0|awgs0)' | sort -u | tr ' ' '_' | sed 's/^/ipt:/'
    ls "$DIR/awg-server/data" 2>/dev/null | grep -E 'guard|hold|\.tmp|awgr-[0-9]' | sed 's/^/file:/'
    [ -n "$(pid_of amnezia-awg2)" ] && { in_ns amnezia-awg2 nft list tables 2>/dev/null | awk '{print "input-table:" $2 ":" $3}' | grep awgr; in_ns amnezia-awg2 ip rule show 2>/dev/null | grep -E '^(7000|20[0-9]{3}):' | awk '{print "input-rule:" $1}'; in_ns amnezia-awg2 ls /sys/class/net 2>/dev/null >/dev/null; }
    find "$DIR/data" "$DIR/awg-server" -maxdepth 2 \( -name '*.tmp' -o -name '*.awgr-*' \) 2>/dev/null | sed "s,$DIR/,tmp:,"
  } | tr '\n' ' '
}
y9_spec() { rm -f "$DIR/data/y9calls"; printf '{"id": "%s", "mod": "%s", "fn": "%s", "n": %s, "how": "%s"}\n' "$1-$RANDOM" "$2" "$3" "$4" "$5" >"$DIR/data/y9fault"; }
y9_fired() { grep '<<<' "$DIR/data/y9calls" 2>/dev/null | cut -f1-3 | tr '\t' ' ' | tail -1; }
y9_cmd() { # $1 вид, $2 туда|назад → команда человека
  case "$1-$2" in
    leave-go) echo "env AWGR_SRC_URL=$REL_URL awg-router update" ;; leave-back|un-back) echo "env AWGR_SRC_URL=file://$LOGS/bft.tgz awg-router update" ;;
    mvh-go|mvc-back) echo "env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure" ;; mvc-go|mvh-back) echo "env AWGR_MODE=container AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure" ;;
  esac
}
y9_un() { python3 "$HERE/ptyrun.py" "$1" 900 "awg-router uninstall" 'Type yes: =>yes\n' "The AmneziaWG server in(?s:.*)Enter a number \\[1\\]: =>${2:-1}\\n" 'Panel settings in(?s:.*)Enter a number \[1\]: =>1\n'; }
y9_s2() { local t; t=$(wait_s2 "$2") && echo "$1: S2 ${t}s" || echo "$1: S2 NOT reached in $2 s"; }

y9_flt() { # VAR = вид+как+с+по
  local kind how from to mod fn n total log rc rc2 rc3 want v0
  IFS=+ read -r kind how from to <<<"$VAR"; fn=""
  case "$kind" in leave) mod=app/leave.py ;; un) mod=app/uninstall.py ;; mvh|mvc) mod=app/movehost.py ;; port) mod=""; fn=recreate_with_port ;; link) mod=app/linkup.py ;; esac
  y9_mkv bft "$PANELF_REF"; y9_mkv bfx "$PANELG2_REF"
  install_from "$LOGS/bft.tgz"; prep 1.27.0 || return 1; y9_wg; y9_socks; sleep 15; [ "$kind" = mvc ] && ! hmode && { c5_run "$LOGS/pre.log" $(y9_cmd mvh go); y9_s2 "to the host first" 120; }
  log="$LOGS/flt.log"
  # сперва — без сбоя: сколько вызовов и какие
  y9_spec dry "$mod" "$fn" 0 none; v0=$(date +%s)
  case "$kind" in
    un) y9_un "$log"; rc=$? ;; port) api PUT server '{"port": 5001}' | cut -c1-120 ;; link) c5_run "$log" env AWGR_SRC_URL="file://$LOGS/bfx.tgz" awg-router update; rc=$? ;; *) c5_run "$log" $(y9_cmd "$kind" go); rc=$? ;;
  esac
  sleep 5; total=$(wc -l <"$DIR/data/y9calls" 2>/dev/null || echo 0); res "flt $kind: without a fault rc=${rc:-0} in $(( $(date +%s) - v0 ))s, $total calls; left: $(y9_left)"; cut -f1-3 "$DIR/data/y9calls" 2>/dev/null | sed 's/^/call: /'; rm -f "$DIR/data/y9fault"
  y9_back() { case "$kind" in un) c5_run "$LOGS/back.log" env AWGR_ACCESS=ssh bash -c "tar -xzf $LOGS/bft.tgz --strip-components=1 -C $DIR && bash $DIR/install.sh" ;; port|link) : ;; *) c5_run "$LOGS/back.log" $(y9_cmd "$kind" back) ;; esac; rc3=$?
    wait_panel 1.27.0 120 >/dev/null || res "flt $kind: back: the panel 1.27.0 is NOT up: $(y8_nc "$LOGS/back.log" | tail -n 2 | tr '\n' '|' | cut -c1-240)"; y9_s2 "back" 120 >"$LOGS/s2b"; grep -q NOT "$LOGS/s2b" && res "flt $kind: $(cat "$LOGS/s2b"); left: $(y9_left)"; }
  [ "$kind" = port ] && { client_port 5001 >/dev/null 2>&1; y9_s2 "port 5001" 60; }
  y9_back; n=$from; [ "$to" = end ] && to=$total; [ "$to" -gt "$total" ] && to=$total
  while [ "$n" -le "$to" ]; do
    base; wgbase; y9_spec "n$n" "$mod" "$fn" "$n" "$how"; v0=$(date +%s); want=1.27.0
    case "$kind" in
      un) y9_un "$log"; rc=$? ;; link) c5_run "$log" env AWGR_SRC_URL="file://$LOGS/$([ $((n % 2)) = 0 ] && echo bfx || echo bft).tgz" awg-router update; rc=$? ;;
      port) [ "$(api GET server | jqp 'd.get("port")')" = 5001 ] && v0=5002 || v0=5001; api PUT server "{\"port\": $v0}" >"$log" 2>&1; rc=$? ;; *) c5_run "$log" $(y9_cmd "$kind" go); rc=$? ;;
    esac
    y8_nc "$log" >"$LOGS/flt.txt"; res "flt $kind $how $n [$(y9_fired)]: rc=$rc says: $(grep -E '✗|!|not|Nothing|could|Trace|Error|error' "$LOGS/flt.txt" | tail -n 4 | tr '\n' '|' | cut -c1-420)"
    [ "$kind" = port ] && { sleep 20; v0=$(api GET server | jqp 'd.get("port")'); client_port "$v0" >/dev/null 2>&1; res "flt port $n: the port the panel shows now: $v0, Docker publishes: $(docker port amnezia-awg2 2>/dev/null | head -1 | sed 's/.*://')"; }
    res "flt $kind $how $n: $(y9_s2 "after the fault" 100); mode=$(envget AWG_MODE) panel=$(ver || echo NONE) left: $(y9_left)"; win "flt $kind $how $n: after the fault"
    if [ "$kind" != port ] && { [ "$rc" != 0 ] || [ "$kind" = link ]; }; then
      base; case "$kind" in un) y9_un "$log"; rc2=$? ;; link) c5_run "$log" env AWGR_SRC_URL="file://$LOGS/$([ $((n % 2)) = 0 ] && echo bfx || echo bft).tgz" awg-router update; rc2=$? ;; *) c5_run "$log" $(y9_cmd "$kind" go); rc2=$? ;; esac
      res "flt $kind $how $n: the same command again rc=$rc2: $(y8_nc "$log" | grep -E '✗|!|not|Nothing' | tail -n 2 | tr '\n' '|' | cut -c1-240); $(y9_s2 "S2" 100); left: $(y9_left)"; win "flt $kind $how $n: the same command again"
    fi
    rm -f "$DIR/data/y9fault"; y9_back; n=$((n + 1))
  done
  y8_cs "flt $kind: the end"
}

y9_chain() {
  local t rc log k w n0 pp
  case "$1" in
    y9btn)
      y9_mkv bold "$PANELO_REF" 1.25.9
      if [ "$VAR" = full ]; then truncate -s 120M /root/panel.img; mkfs.ext4 -q -F /root/panel.img; mkdir -p "$DIR"; mount -o loop /root/panel.img "$DIR"; fi
      install_from "$LOGS/bold.tgz"; y9_on; prep 1.25.9 || return 1; y9_wg
      systemctl set-environment "AWGR_SRC_URL=file://$LOGS/bpx.tgz"; res "y9btn: check: $(api POST update/check '{}' | cut -c1-200)"; base; wgbase; grep -c . "$DIR/data/update.log" 2>/dev/null
      case "$VAR" in
        ok) y9_poll 900 run; res "y9btn ok: $(api GET state | jqp 'json.dumps(d["version"])')"; stat -c 'update.log %a %U %s bytes, folder %n' "$DIR/data/update.log"; stat -c '%a %n' "$DIR/data" "$DIR"; res "y9btn: the log has a password line: $(grep -c 'Password' "$DIR/data/update.log"), the panel's secret path: $(grep -c "$(envget PANEL_BASE_PATH | tr -d / | head -c 40)" "$DIR/data/update.log")"
            y8_nc "$DIR/data/update.log" | tail -n 12 | sed 's/^/log: /'; res "y9btn: the page's log lines: $(api GET update/status | jqp 'json.dumps(d["log"][-6:], ensure_ascii=False)' | sed -E "s#$(envget PANEL_BASE_PATH | head -c 60)#/<path>#g" | cut -c1-700)" ;;
        two) y9_poll 900 run2; res "y9btn two: update.json=[$(cat "$DIR/data/update.json")] units: $(systemctl list-units --all --no-legend 'awg-router-update*' | tr -s ' ' | tr '\n' ';')" ;;
        oom|oom1) (for t in $(seq 1 600); do grep -q "Starting\|Updating the AmneziaWG" "$DIR/data/update.log" 2>/dev/null && break; sleep 0.2; done; k=2M; [ "$VAR" = oom1 ] && k=12M; systemctl set-property --runtime awg-router-update.service MemoryMax=$k MemorySwapMax=0; [ "$VAR" = oom ] || { cg="/sys/fs/cgroup$(systemctl show -p ControlGroup --value awg-router-update.service)"; for t in $(seq 1 3000); do [ "$(sed -n "s/^oom_kill //p" "$cg/memory.events" 2>/dev/null)" != 0 ] && break; sleep 0.02; done; systemctl set-property --runtime awg-router-update.service MemoryMax=infinity; }; echo "RESULT y9btn oom: the unit got $k at «$(tail -n 1 "$DIR/data/update.log")»") &
             y9_poll 200 run; journalctl -u awg-router-update --no-pager -o cat | tail -n 6 | sed 's/^/journal: /'; journalctl -k --no-pager -o cat | grep -iE 'oom|killed process' | tail -n 3 | cut -c1-200
             res "y9btn oom: unit $(systemctl is-active awg-router-update), update.log ends with: $(tail -n 1 "$DIR/data/update.log" | cut -c1-120)"; res "y9btn oom: press again: $(api POST update/run '{}' | cut -c1-250)"; y8_cs "y9btn oom"; res "y9btn oom: $(y9_s2 "the client" 100)"
             k=$(python3 -c 'import json; print(json.load(open("/opt/awg-router/data/update.json")).get("started", 0))'); res "y9btn oom: update.json says it began $(( $(date +%s) - ${k%.*} ))s ago; state: $(api GET state | jqp 'json.dumps(d["version"]["update"])')"
             c5_run "$LOGS/con.log" env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update; res "y9btn oom: the same from the console: rc=$?, the panel $(wait_panel 1.27.0 120 >/dev/null; ver); state: $(api GET state | jqp 'json.dumps(d["version"]["update"])')" ;;
        mute) docker exec awg-router sh -c 'echo "198.51.100.9 github.com api.github.com raw.githubusercontent.com" >>/etc/hosts'; iptables -I OUTPUT -d 198.51.100.9 -j DROP; n0=$(date +%s); res "y9btn mute: «check» answers: $(sleep 11; api POST update/check '{}' | cut -c1-260) after $(( $(date +%s) - n0 - 11 ))s"; res "y9btn mute: right after the refusal «update» : $(api POST update/run '{}' | cut -c1-200)" ;;
        fail) systemctl set-environment "AWGR_SRC_URL=file://$LOGS/nobuild.tgz"; y9_poll 1200 run; res "y9btn fail: $(api GET state | jqp 'json.dumps(d["version"])')"; res "y9btn fail: the page's log: $(api GET update/status | jqp 'json.dumps(d["log"][-8:], ensure_ascii=False)' | cut -c1-900)"
              c5_run "$LOGS/con.log" env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update; res "y9btn fail: then an update from the console rc=$?; $(sleep 20; api POST update/check '{}' >/dev/null; api GET state | jqp 'json.dumps(d["version"])')" ;;
        full) dd if=/dev/zero of="$DIR/fill" bs=4k 2>/dev/null; cat /dev/zero >>"$DIR/fill" 2>/dev/null; df -Pk "$DIR" | tail -1; y9_poll 120 run; ls -la "$DIR/data" | grep -E 'update|\.tmp' ; res "y9btn full: $(api GET state | jqp 'json.dumps(d["version"]["update"])'); unit $(systemctl is-active awg-router-update)"; truncate -s 0 "$DIR/fill"; sleep 3; y9_poll 900 run; res "y9btn full: room again: $(api GET state | jqp 'json.dumps(d["version"])')" ;;
      esac
      systemctl unset-environment AWGR_SRC_URL; res "y9btn $VAR: $(y9_s2 "the client" 120)"; win "y9btn $VAR"; wwin "y9btn $VAR"; y8_cs "y9btn $VAR" ;;
    y9flt) y9_flt ;;
    y9eng)
      export DEBIAN_FRONTEND=noninteractive; y8_up || return 1; y9_eng() { api GET state | jqp 'json.dumps({k: d["awg_engine"].get(k) for k in ("server","exits_now","notice","choice","disabled","fallback")}, ensure_ascii=False)'; }
      res "y9eng: $(y9_eng); fit: $(api GET state | jqp 'd["awg_engine"]["fit"]')"; n0=$(date +%s); base; wgbase; res "y9eng: the button «Install»: $(api POST engine/install '{}' | cut -c1-160)"; res "y9eng: again at once: $(api POST engine/install '{}' | cut -c1-160)"
      for t in $(seq 1 900); do k=$(api GET engine/install | jqp 'd["state"]'); [ "$k" = running ] || break; sleep 2; done; res "y9eng: the module: $k in $(( $(date +%s) - n0 ))s: $(api GET engine/install | jqp 'json.dumps(d["log"][-5:], ensure_ascii=False)' | cut -c1-600)"; win "y9eng: the module is built"
      res "y9eng: module $(cat /sys/module/amneziawg/version 2>/dev/null || echo none); $(y9_eng)"; base; wgbase; api POST server/restart '{}' >/dev/null; res "y9eng: the server restarted: $(y9_s2 "S2" 90)"; sleep 15; res "y9eng: $(y9_eng)"; win "y9eng: on the module"; wwin "y9eng: on the module"
      ip link add myawg type amneziawg && ip addr add 10.77.0.1/24 dev myawg && ip link set myawg up; res "y9eng: another's tunnel on the module: $(ip -br link show myawg 2>&1)"
      base; wgbase; res "y9eng: choose amneziawg-go: $(api POST engine/choose '{"engine": "go"}')"; res "y9eng: $(y9_s2 "S2" 90)"; sleep 15; res "y9eng: $(y9_eng); module $(cat /sys/module/amneziawg/version 2>/dev/null || echo none); another's tunnel: $(ip -br link show myawg 2>&1 | head -1)"; win "y9eng: go"; wwin "y9eng: go"
      api GET state | jqp 'json.dumps([e.get("msg") for e in d["events"][:6]], ensure_ascii=False)' | cut -c1-700
      upd bpx 1.27.0; sleep 10; res "y9eng: after an update the choice stays: $(y9_eng); module $(cat /sys/module/amneziawg/version 2>/dev/null || echo none), block file $([ -f /etc/modprobe.d/awg-router-amneziawg.conf ] && echo there || echo gone)"
      base; wgbase; res "y9eng: choose the module: $(api POST engine/choose '{"engine": "kernel"}')"; for t in $(seq 1 300); do k=$(api GET engine/install | jqp 'd["state"]'); [ "$k" = running ] || break; sleep 2; done; res "y9eng: $k; $(y9_eng)"; api POST server/restart '{}' >/dev/null; sleep 5; res "y9eng: $(y9_s2 "S2" 90)"; sleep 12; res "y9eng: $(y9_eng)"; win "y9eng: the module again"
      reboot_emu; res "y9eng: after a reboot: $(y9_eng)"; y8_un; res "y9eng: remove everything rc=$?; module $(cat /sys/module/amneziawg/version 2>/dev/null || echo none); files: $(ls /etc/modprobe.d/awg-router* /etc/modules-load.d/amneziawg.conf 2>/dev/null | tr '\n' ' ')" ;;
    y9app)
      MODE=app; y8_up || return 1; sleep 20; res "y9app: app-autostart.json=[$(cat "$DIR/data/app-autostart.json" 2>/dev/null)], Docker's policy $(cst amnezia-awg2)"
      [ "${VAR:-zero}" = zero ] && { : >"$DIR/data/app-autostart.json"; docker restart -t 5 awg-router >/dev/null; sleep 40; res "y9app: the file emptied (as after a power loss), the panel restarted: [$(cat "$DIR/data/app-autostart.json")] policy $(cst amnezia-awg2)"; }
      base; wgbase; systemctl restart docker; sleep 60; res "y9app ${VAR:-zero}: after a reboot (Docker restarted): the container $(cst amnezia-awg2); $(y9_s2 "the client" 120)"; win "y9app: after a reboot"; wwin "y9app: after a reboot"
      res "y9app: the panel says: $(api GET state | jqp 'json.dumps([d.get("servers"), d.get("server_problem"), d.get("target_error"), d["engine"].get("last_error")], ensure_ascii=False)' | cut -c1-400)"; api GET state | jqp 'json.dumps([e.get("msg") for e in d["events"][:5]], ensure_ascii=False)' | cut -c1-600
      docker start amnezia-awg2 >/dev/null; sleep 20; res "y9app: started by hand: $(y9_s2 "the client" 60)"; y9_un "$LOGS/un.log"; res "y9app: uninstall «keep» rc=$?: $(y8_nc "$LOGS/un.log" | grep -iE 'starts on its own|started|policy' | tr '\n' '|')"; res "y9app: Docker's policy after the uninstall: $(cst amnezia-awg2)"
      systemctl restart docker; sleep 25; res "y9app ${VAR:-zero}: no panel, one more reboot: the container $(cst amnezia-awg2); $(y9_s2 "the client" 60)" ;;
    y9port)
      y8_up || return 1; y9_socks; pp=$(envget PANEL_PORT); sleep 10; y8_cs "y9port: before"; docker stop -t 20 awg-router >/dev/null
      python3 -m http.server "$pp" --bind 127.0.0.1 >/dev/null 2>&1 & k=$!; sleep 2; base; wgbase; docker start awg-router >/dev/null; sleep 100
      res "y9port: the panel's port is taken: restarts $(docker inspect -f '{{.RestartCount}}' awg-router), $(cst awg-router); says: $(docker logs --tail 3 awg-router 2>&1 | tr '\n' '|' | cut -c1-300)"; res "y9port: $(y9_s2 "the client" 30)"; win "y9port: the port is taken, 100 s"; wwin "y9port: the port is taken, 100 s"; docker logs --since 100s awg-router 2>&1 | grep -vE 'GET|POST' | cut -c1-170 | sort | uniq -c | sort -rn | head -20 | sed 's/^/panel: /'
      kill $k; sleep 70; res "y9port: the port is free again: the panel $(ver || echo NONE)"; y8_cs "y9port: free"
      for w in "ACME_HTTP_PORT=" "RECONCILE_INTERVAL=" "SNI_PROXY_PORT=auto" "RECONCILE_INTERVAL=0" "EXIT_ENGINE=amneziawg"; do
        cp "$DIR/.env" /root/env.keep; echo "$w" >>"$DIR/.env"; (cd "$DIR" && docker compose up -d --no-build --force-recreate >/dev/null 2>&1); sleep 45
        res "y9port: «$w» in .env: the panel $(ver || echo NONE), restarts $(docker inspect -f '{{.RestartCount}}' awg-router), CPU $(docker stats --no-stream --format '{{.CPUPerc}}' awg-router 2>/dev/null), last words: $(docker logs --tail 1 awg-router 2>&1 | cut -c1-160)"; cp /root/env.keep "$DIR/.env"
      done; (cd "$DIR" && docker compose up -d --no-build --force-recreate >/dev/null 2>&1); wait_panel 1.27.0 90 >/dev/null; y9_s2 "the end" 60
      for k in 1 2 3 4 5 6 7 8 9 10; do t=$(docker exec awg-router awg genkey); w=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey); api POST upstreams "$(python3 -c 'import json,sys; print(json.dumps({"name": f"dead-{sys.argv[3]}", "config": f"[Interface]\nPrivateKey = {sys.argv[1]}\nAddress = 10.98.{sys.argv[3]}.2/32\n\n[Peer]\nPublicKey = {sys.argv[2]}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.{sys.argv[3]}:51820\n", "fallback": "block"}))' "$t" "$w" "$k")" >/dev/null; done; sleep 20
      for w in keep restore; do api PUT settings "{\"on_stop\": \"$w\"}" >/dev/null; sleep 15; n0=$(date +%s%N); docker stop awg-router >/dev/null; res "y9port: docker stop with three servers and eleven exits, on_stop=$w: $(( ($(date +%s%N) - n0) / 1000000 )) ms, exit code $(docker inspect -f '{{.State.ExitCode}}' awg-router) (137 — killed before it finished)"; docker start awg-router >/dev/null; wait_panel 1.27.0 90 >/dev/null; sleep 10; done
      docker pause awg-router >/dev/null; sleep 130; res "y9port: the panel is frozen for 130 s: Docker says $(docker inspect -f '{{.State.Health.Status}}' awg-router); $(y9_s2 "the client" 30)"; docker unpause awg-router >/dev/null ;;
    y9dns)
      export APPDNS=1; MODE=app; res "y9dns: Docker $(docker version -f '{{.Server.Version}}')"; y8_up || return 1; appkey >"$LOGS/appkey0"; dnsq "y9dns: container mode, the app's container"
      if [ "${VAR:-host}" = own ]; then c5_run "$LOGS/dns.log" env AWGR_APP=move AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update; res "y9dns: into our container rc=$?"; y9_s2 "own" 120; dnsq "y9dns: our own container"; fi
      base; c5_run "$LOGS/dns.log" env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; rc=$?; y8_nc "$LOGS/dns.log" | grep -vE '^ *$' | tail -n 22 | sed 's/^/says: /'; res "y9dns: moved to the host rc=$rc mode=$(envget AWG_MODE): $(y9_s2 "the client" 120)"
      sleep 70; dnsq "y9dns: host mode"; res "y9dns: words about DNS in the installer's output: $(y8_nc "$LOGS/dns.log" | grep -ciE 'dns')"; nft list ruleset 2>/dev/null | grep -nE "172\.29\.172" | head -12 | sed 's/^/nft: /'; iptables-save 2>/dev/null | grep "172.29.172" | head -8 | sed 's/^/ipt: /'
      api GET state | python3 -c 'import json,sys; d=json.load(sys.stdin); print("RESULT y9dns: the panel says:", json.dumps([d.get("server_problem"), d["engine"].get("last_error")], ensure_ascii=False)[:300])'
      [ "${VAR:-host}" = rm ] && for k in $(docker ps -a --format '{{.Names}}' | grep -- '-moved-'); do docker rm "$k" >/dev/null; res "y9dns: $k removed, as the installer says; dns-nets=[$(cat "$DIR/data/dns-nets" 2>/dev/null)]"; done
      base; c5_run "$LOGS/dns.log" env AWGR_MODE=container AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; res "y9dns: back into a container rc=$? mode=$(envget AWG_MODE): $(y9_s2 "the client" 120)"; sleep 30; dnsq "y9dns: back in our container" ;;
    y9utf)     # одна строка не в UTF-8 в awg0.conf при работающей панели: VAR=27|26 — версия
      if [ "$VAR" = 26 ]; then install_from_rel; prep 1.26.0 || return 1; else y8_up || return 1; fi
      k="$DIR/awg-server/data"; hmode && k=$(dirname "$HOSTCONF"); [ -f "$k/awg0.conf" ] || k=""
      base; res "y9utf $VAR: before: $(y9_s2 "the client" 20)"
      if [ -n "$k" ]; then cp "$k/awg0.conf" /root/utf.keep; printf '# \xcf\xf0\xe8\n' >>"$k/awg0.conf"; else docker cp amnezia-awg2:/opt/amnezia/awg/awg0.conf /root/utf.keep; cp /root/utf.keep /root/utf.bad; printf '# \xcf\xf0\xe8\n' >>/root/utf.bad; docker cp /root/utf.bad amnezia-awg2:/opt/amnezia/awg/awg0.conf; fi
      for i in 1 2 3 4 5 6; do sleep 10; res "y9utf $VAR: +$((i * 10))s: $(y9_s2 "the client" 5); the panel: $(api GET state | jqp 'json.dumps([d.get("server_problem"), d["engine"].get("last_error"), (d.get("target") or {}).get("error"), len(d["clients"])], ensure_ascii=False)' | cut -c1-300)"; done; win "y9utf $VAR: with the line"
      docker logs --tail 25 awg-router 2>&1 | cut -c1-200 | sed 's/^/panel.log: /'
      base; docker restart -t 5 awg-router >/dev/null; sleep 25; res "y9utf $VAR: the panel restarted: $(y9_s2 "the client" 40)"; win "y9utf $VAR: the panel restarted"
      base; reboot_emu; res "y9utf $VAR: after a reboot: $(y9_s2 "the client" 40); the panel: $(api GET state | jqp 'json.dumps([d.get("server_problem"), d["engine"].get("last_error")], ensure_ascii=False)' | cut -c1-300)"
      if [ -n "$k" ]; then cp /root/utf.keep "$k/awg0.conf"; else docker cp /root/utf.keep amnezia-awg2:/opt/amnezia/awg/awg0.conf; fi; res "y9utf $VAR: the line removed: $(y9_s2 "the client" 90)" ;;
    y9apol)    # Ф8.11: контейнер приложения с другим автозапуском (VAR=unless-stopped | on-failure:3 | two — рядом ещё один контейнер приложения)
      MODE=app; APPPOL=; APPTWO=0; if [ "$VAR" = two ]; then APPTWO=1; p0=always; else APPPOL=$VAR; p0=$VAR; fi; y8_up || return 1; sleep 20; res "y9apol $VAR: before the panel $p0; with it $(docker inspect -f '{{json .HostConfig.RestartPolicy}}' amnezia-awg2), saved [$(cat "$DIR/data/app-autostart.json" 2>/dev/null)]; the other one $(cst amnezia-awg)"
      for k in 1 2; do base; systemctl restart docker; sleep 45; res "y9apol $VAR: Docker restarted, time $k: the container $(cst amnezia-awg2), the other one $(cst amnezia-awg); $(y9_s2 "the client" 90)"; win "y9apol $VAR: reboot $k"; done
      docker stop -t 3 amnezia-awg2 >/dev/null; sleep 25; res "y9apol $VAR: a person stopped it: $(cst amnezia-awg2); the panel: $(api GET state | jqp 'json.dumps([d.get("servers"), (d.get("target") or {}).get("hand")])')"; systemctl restart docker; sleep 60; res "y9apol $VAR: stopped by a person, then a reboot: $(cst amnezia-awg2) (Docker itself: always — starts, unless-stopped and on-failure — no)"
      docker start amnezia-awg2 >/dev/null; sleep 15; docker kill amnezia-awg2 >/dev/null; sleep 60; res "y9apol $VAR: killed (as a crash): after 60 s $(cst amnezia-awg2)"; docker start amnezia-awg2 >/dev/null 2>&1; sleep 15; res "y9apol $VAR: $(y9_s2 "the client" 60)"
      upd bpx 1.27.0; res "y9apol $VAR: after an update: $(cst amnezia-awg2), saved [$(cat "$DIR/data/app-autostart.json" 2>/dev/null)]"; base; c5_run "$LOGS/rb.log" env AWGR_SRC_URL="$REL_URL" awg-router update; res "y9apol $VAR: rollback rc=$?, the panel $(ver), policy $(docker inspect -f '{{json .HostConfig.RestartPolicy}}' amnezia-awg2); $(y9_s2 "the client" 60)"
      upd bpx 1.27.0; y9_un "$LOGS/un.log"; res "y9apol $VAR: uninstall «keep» rc=$?: policy $(docker inspect -f '{{json .HostConfig.RestartPolicy}}' amnezia-awg2) (before the panel $p0), state $(cst amnezia-awg2), the other one $(cst amnezia-awg); $(y9_s2 "the client" 60)" ;;
    y9par)     # режим хоста: свои PostUp владельца, один — в скобках; выключатель и удаление: что осталось
      y8_up || return 1; sed -i '0,/^\[Peer\]/s//PostUp = iptables -I FORWARD -i awg0 -j ACCEPT -m comment --comment own-1\nPostUp = (iptables -t nat -A POSTROUTING -s 10.99.0.0\/24 -j MASQUERADE; iptables -I FORWARD -o awg0 -j ACCEPT -m comment --comment own-2)\nPostUp = iptables -I INPUT -i awg0 -p icmp -j ACCEPT -m comment --comment own-3\n\n[Peer]/' "$HOSTCONF"
      own() { { iptables-save; } | grep -E 'own-[123]|10\.99\.0\.0/24' | sed 's/.*own-/own-/; s/.*10\.99.*/nat-10.99/' | sort | uniq -c | tr -s ' ' | tr '\n' ' '; }
      res "y9par: restarted with own PostUp: $(api POST server/restart '{}' | cut -c1-80); $(y9_s2 "the client" 60); rules now: $(own)"
      for k in 1 2; do res "y9par: switched off: $(api PUT server '{"awg_on": false}' | cut -c1-60)"; sleep 12; res "y9par: off: rules left: $(own); unit $(systemctl is-active awg-quick@awg0)"; api PUT server '{"awg_on": true}' >/dev/null; sleep 15; res "y9par: on again, time $k: $(y9_s2 "the client" 60); rules: $(own)"; done
      docker logs --tail 40 awg-router 2>&1 | grep -iE 'syntax|PostUp|rule' | cut -c1-200 | sed 's/^/panel.log: /'
      systemctl stop awg-quick@awg0; res "y9par: the service stopped by hand: rules $(own)"; systemctl start awg-quick@awg0; y8_un; res "y9par: «remove everything» rc=$?: rules left: $(own)" ;;
    y9vmeng)   # виртуальная машина: модуль ядра кнопкой, питание пропало посреди сборки (dkms)
      export DEBIAN_FRONTEND=noninteractive; y8_up || return 1; api POST engine/install '{}' | cut -c1-120; sleep 3000 & python3 "$HERE/cut.py" "p:${CUT:-dkms}" power $! /dev/null 900; res "y9vmeng: NOT cut" ;;
    y9vmengsee)
      sysctl -qw net.netfilter.nf_log_all_netns=1 2>/dev/null; for t in $(seq 1 90); do [ -n "$(ver)" ] && break; sleep 1; done; e() { api GET state | jqp 'json.dumps({k: d["awg_engine"].get(k) for k in ("server","notice","install")}, ensure_ascii=False)' | cut -c1-260; }
      renet; pkill -f 'probe'; sleep 1; client_up; res "y9vmengsee: up $(cut -d. -f1 /proc/uptime)s: $(e); $(y9_s2 "the client" 150); dpkg: $(dpkg --audit 2>&1 | grep -c .) lines of trouble, dkms: $(dkms status 2>&1 | tr '\n' ' ' | cut -c1-120)"
      res "y9vmengsee: press «Install» again: $(api POST engine/install '{}' | cut -c1-200)"; sleep 100; res "y9vmengsee: later: $(e)"
      rm -f "$DIR/data/engine.json"; docker restart -t 5 awg-router >/dev/null; sleep 20; res "y9vmengsee: the record removed, «Install»: $(api POST engine/install '{}' | cut -c1-160)"; for t in $(seq 1 450); do k=$(api GET engine/install | jqp 'd["state"]'); [ "$k" = running ] || break; sleep 2; done; res "y9vmengsee: $k: $(api GET engine/install | jqp 'json.dumps(d["log"][-6:], ensure_ascii=False)' | cut -c1-600); module $(cat /sys/module/amneziawg/version 2>/dev/null || echo none)" ;;
    y9many)    # 200 чужих остановленных контейнеров и 25 сетей на сервере: сколько отвечает панель и сколько тратит процессора
      y8_up || return 1; cpu() { docker stats --no-stream --format '{{.CPUPerc}}' awg-router; }; ans() { python3 -c "import time,subprocess,sys;print(1)" >/dev/null; for i in 1 2 3; do s=$(date +%s%N); api GET state >/dev/null; echo "$(( ($(date +%s%N) - s) / 1000000 ))"; done | tr '\n' ' '; }
      use() { local a b; a=$(awk '/usage_usec/{print $2}' "/sys/fs/cgroup$(cut -d: -f3 /proc/$(docker inspect -f '{{.State.Pid}}' awg-router)/cgroup)/cpu.stat"); sleep 60; b=$(awk '/usage_usec/{print $2}' "/sys/fs/cgroup$(cut -d: -f3 /proc/$(docker inspect -f '{{.State.Pid}}' awg-router)/cgroup)/cpu.stat"); echo "$(( (b - a) / 600000 ))% of a core"; }
      res "y9many: before: /api/state $(ans)ms, the panel takes $(use)"; k=$(docker inspect -f '{{.Image}}' awg-router); for i in $(seq 1 200); do docker create --name "alien-$i" --entrypoint true "$k" >/dev/null; done; for i in $(seq 1 25); do docker network create "alien-$i" >/dev/null 2>&1; done
      res "y9many: now $(docker ps -aq | wc -l) containers, $(docker network ls -q | wc -l) networks"; base; sleep 30; res "y9many: after: /api/state $(ans)ms, the panel takes $(use); $(y9_s2 "the client" 20)"
      base; docker restart -t 5 amnezia-awg2 >/dev/null; res "y9many: the server restarted: $(y9_s2 "the client" 60)"; upd bpx 1.27.0; reboot_emu; res "y9many: after a reboot: $(y9_s2 "the client" 90)"; y8_un; res "y9many: «remove everything» rc=$?: aliens left $(docker ps -a --format '{{.Names}}' | grep -c alien), networks $(docker network ls --format '{{.Name}}' | grep -c alien)" ;;
    y9bad)
      y8_up || return 1; k="$DIR/awg-server/data"; hmode && k=$(dirname "$HOSTCONF")
      case "$VAR" in state) cp "$DIR/data/state.json" /root/st.keep; echo '{"settings": [], "routing": 5}' >"$DIR/data/state.json" ;; utf) printf '# \xcf\xf0\xe8\n' >>"$k/awg0.conf" ;; names) printf '[{"clientId": "x"' >"$k/clientsTable" ;; esac
      if [ "$VAR" = names ]; then res "y9bad names: clients before: $(api GET state | jqp 'json.dumps([c.get("name") for c in d["clients"]], ensure_ascii=False)')"; w=host; hmode && w=container; c5_run "$LOGS/bad.log" $(y9_cmd "$([ $w = host ] && echo mvh || echo mvc)" go); res "y9bad names: moved rc=$? mode=$(envget AWG_MODE): $(y8_nc "$LOGS/bad.log" | grep -E '!|✗|name' | tr '\n' '|' | cut -c1-300)"; wait_panel 1.27.0 90 >/dev/null; res "y9bad names: clients after: $(api GET state | jqp 'json.dumps([c.get("name") for c in d["clients"]], ensure_ascii=False)')"; return 0; fi
      if [ "$VAR" = utf ]; then sleep 15; res "y9bad utf: with the panel: $(y9_s2 "the client" 40); the panel says: $(api GET state | jqp 'json.dumps([d.get("server_problem"), d["engine"].get("last_error"), len(d["clients"])], ensure_ascii=False)' | cut -c1-300)"; w=host; hmode && w=container; base
        c5_run "$LOGS/bad.log" $(y9_cmd "$([ $w = host ] && echo mvh || echo mvc)" go); res "y9bad utf: the move rc=$? mode=$(envget AWG_MODE)"; y8_nc "$LOGS/bad.log" | tail -n 14 | sed 's/^/says: /'; res "y9bad utf: $(y9_s2 "the client" 100)"; win "y9bad utf: the move"
        base; c5_run "$LOGS/bad.log" env AWGR_SRC_URL="$REL_URL" awg-router update; res "y9bad utf: the rollback rc=$? panel $(ver || echo NONE)"; y8_nc "$LOGS/bad.log" | tail -n 14 | sed 's/^/says: /'; res "y9bad utf: $(y9_s2 "the client" 100); left: $(y9_left)"; win "y9bad utf: the rollback"; fi
      for t in 1 2; do base; y9_un "$LOGS/un.log"; rc=$?; y8_nc "$LOGS/un.log" | tail -n 9 | sed 's/^/uninstall says: /'; res "y9bad $VAR: uninstall «keep», try $t: rc=$rc; $(y9_s2 "the client" 60); left: $(y9_left)"; [ $rc = 0 ] && break; done
      sleep 5; reboot_emu; res "y9bad $VAR: after a reboot: $(y9_s2 "the client" 60); left: $(y9_left)" ;;
    y9link)    # чужая сеть awgr-link со своей подсетью; потом — все частные подсети заняты
      docker network create --subnet 10.200.0.0/16 awgr-link >/dev/null; docker run -d --name neighbour --network awgr-link --restart always "$PANEL_REF" sleep 100000 >/dev/null; res "y9link: a network of the owner's, named awgr-link: $(docker network inspect -f '{{.Driver}} {{range .IPAM.Config}}{{.Subnet}}{{end}}' awgr-link)"
      install_from "$LOGS/br.tgz"; y8_nc "$LOGS/install.log" | tail -n 16 | sed 's/^/says: /'; tail -n 5 "$DIR/data/router.log" | cut -c1-260 | sed 's/^/router.log: /'; y9_on; sleep 30
      res "y9link: the panel says: $(api GET state | jqp 'json.dumps([d.get("servers"), d.get("server_problem"), d.get("target_error"), d["engine"].get("last_error")], ensure_ascii=False)' | cut -c1-500)"; res "y9link: the network now: $(docker network inspect -f '{{.Driver}} {{range .IPAM.Config}}{{.Subnet}}{{end}} {{range $k, $v := .Containers}}{{$v.Name}} {{end}}' awgr-link 2>&1 | cut -c1-200), the neighbour $(docker inspect -f '{{.State.Status}}' neighbour)"
      y8_un; res "y9link: remove everything rc=$?; the owner's network: $(docker network inspect -f '{{.Driver}} {{range .IPAM.Config}}{{.Subnet}}{{end}} {{range $k, $v := .Containers}}{{$v.Name}} {{end}}' awgr-link 2>&1 | cut -c1-200); the neighbour: $(docker inspect -f '{{.State.Status}} nets={{range $k, $v := .NetworkSettings.Networks}}{{$k}},{{end}}' neighbour)" ;;
    y9vmbtn)   # виртуальная машина: установка под номером 1.25.9, нажатие, питание пропало на словах CUT
      y9_mkv bold "$PANELO_REF" 1.25.9; install_from "$LOGS/bold.tgz"; y9_on; prep 1.25.9 || return 1
      systemctl set-environment "AWGR_SRC_URL=file://$LOGS/bpx.tgz"; api POST update/check '{}' | cut -c1-160; rm -f "$DIR/data/update.log"; res "y9vmbtn: pressed: $(api POST update/run '{}' | cut -c1-160)"; sleep 3000 & python3 "$HERE/cut.py" "l:${CUT:-Updating+the+AmneziaWG}" power $! "$DIR/data/update.log" 600; res "y9vmbtn: NOT cut" ;;
    y9vmsee)   # после загрузки: что говорит панель и пускает ли «Обновить» снова
      sysctl -qw net.netfilter.nf_log_all_netns=1 2>/dev/null; for t in $(seq 1 90); do [ -n "$(ver)" ] && break; sleep 1; done; res "y9vmsee: up $(cut -d. -f1 /proc/uptime)s, the panel $(ver || echo NONE), update.json=[$(cat "$DIR/data/update.json" 2>/dev/null)], update.log $(stat -c %s "$DIR/data/update.log" 2>/dev/null) bytes, installing $([ -e "$DIR/data/installing" ] && echo left || echo gone)"
      res "y9vmsee: $(api GET state | jqp 'json.dumps(d["version"])')"; systemctl set-environment "AWGR_SRC_URL=file://$LOGS/bpx.tgz"; api POST update/check '{}' >/dev/null; res "y9vmsee: press «Update» again: $(api POST update/run '{}' | cut -c1-260)"; renet; pkill -f 'probe'; sleep 1; client_up; res "y9vmsee: $(y9_s2 "the client" 150)"; y8_cs "y9vmsee"
      sleep 120; res "y9vmsee: two minutes later: $(api GET state | jqp 'json.dumps(d["version"]["update"])')"; c5_run "$LOGS/con.log" env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update; res "y9vmsee: from the console rc=$?, the panel $(wait_panel 1.27.0 150 >/dev/null; ver); $(api GET state | jqp 'json.dumps(d["version"]["update"])')" ;;
    y9vmfiles) # после обрыва новой установки: файлы сервера и отметки; потом та же команда и включение
      for t in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done; y9_fs() { for k in "$DIR/awg-server/data" "$DIR/data" "$(dirname "$HOSTCONF")"; do find "$k" -maxdepth 1 -type f -printf '%f=%s ' 2>/dev/null; echo "| "; done | tr '\n' ' '; }
      res "y9vmfiles: after the power loss: $(y9_fs)"; cmd=$(cat "$LOGS/cut-cmd"); timeout 2400 bash -c "$cmd" </dev/null >"$LOGS/again.log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$LOGS/again.log" | tail -n 20 | sed 's/^/again says: /'; res "y9vmfiles: the same command again rc=$rc; $(y9_fs)"
      for t in $(seq 1 60); do [ -n "$(ver)" ] && break; sleep 1; done; res "y9vmfiles: switches of the new panel: $(api GET server | jqp 'json.dumps([d.get("awg_on"), (d.get("wg") or {}).get("on"), (d.get("socks") or {}).get("on")])')"; y9_on; prep 1.27.0; res "y9vmfiles: the panel says: $(api GET state | jqp 'json.dumps([d.get("servers"), d.get("server_problem"), d["engine"].get("last_error")], ensure_ascii=False)' | cut -c1-400)" ;;
    y9vmapp)   # виртуальная машина, контейнер приложения: питание пропало через CUT секунд после того, как панель записала его прежний автозапуск
      MODE=app; (while [ ! -s "$DIR/data/app-autostart.json" ]; do sleep 0.1; done; sleep "$CUT"; echo "CUT $CUT s after app-autostart.json" >/dev/ttyS0; echo b >/proc/sysrq-trigger) &
      install_from "$LOGS/br.tgz"; sleep 100; res "y9vmapp: NOT cut" ;;
    y9vmappsee)
      for t in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done; sleep 100; res "y9vmappsee: up $(cut -d. -f1 /proc/uptime)s: app-autostart.json $(stat -c %s "$DIR/data/app-autostart.json" 2>/dev/null || echo NONE) bytes [$(cat "$DIR/data/app-autostart.json" 2>/dev/null)], the app's container $(cst amnezia-awg2), the panel $(ver || echo NONE); zero-length: $(find "$DIR/data" "$DIR/awg-server" -maxdepth 2 -type f -size 0 2>/dev/null | sed "s,$DIR/,," | tr '\n' ' ')" ;;
    y9recr)    # смена порта контейнера приложения, у которого своё: сети, тома, метки, имя машины, переменные, пределы
      rel_tgz; docker network create --subnet 10.201.0.0/24 mynet >/dev/null; docker volume create myvol >/dev/null; app_container || return 1; k=$(docker inspect -f '{{.Image}}' amnezia-awg2); docker commit amnezia-awg2 myawg >/dev/null; docker rm -f amnezia-awg2 >/dev/null
      docker create --name amnezia-awg2 --hostname vpn-box --restart unless-stopped --log-opt max-size=1m --memory 700m --label owner=me -e FOO=bar --ulimit nofile=5000 --cap-add=NET_ADMIN --cap-add=SYS_MODULE --device /dev/net/tun -p 4711:4711/udp -p 127.0.0.1:8099:80/tcp -v /lib/modules:/lib/modules -v myvol:/data --sysctl net.ipv4.conf.all.src_valid_mark=1 --add-host x.test:192.0.2.1 --dns 192.0.2.53 myawg >/dev/null
      docker network connect --alias vpn --ip 10.201.0.77 mynet amnezia-awg2; docker start amnezia-awg2 >/dev/null; sleep 4; c5_unpack; env AWGR_MODE=container AWGR_APP=keep AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1; hide_secrets "$DIR"; prep 1.27.0 || return 1
      y9_insp() { docker inspect amnezia-awg2 | python3 -c 'import json,sys
d=json.load(sys.stdin)[0]; h=d["HostConfig"]; c=d["Config"]
print(json.dumps({"hostname": c["Hostname"], "labels": c["Labels"], "env": [e for e in c["Env"] if "FOO" in e], "ports": h["PortBindings"], "binds": h["Binds"], "mounts": sorted(m["Destination"] for m in d["Mounts"]), "mem": h["Memory"], "ulimits": h["Ulimits"], "log": h["LogConfig"], "hosts": h["ExtraHosts"], "dns": h["Dns"], "sysctls": h["Sysctls"], "caps": h["CapAdd"], "nets": {n: [v.get("IPAMConfig"), v.get("Aliases")] for n, v in d["NetworkSettings"]["Networks"].items()}, "policy": h["RestartPolicy"]["Name"], "cmd": c["Cmd"], "entry": c["Entrypoint"]}, indent=0, sort_keys=True))'; }
      y9_insp >"$LOGS/i0"; base; res "y9recr: port 5011: $(api PUT server '{"port": 5011}' | cut -c1-140)"; sleep 25; client_port 5011; res "y9recr: $(y9_s2 "the client" 60)"; win "y9recr"; y9_insp >"$LOGS/i1"; diff "$LOGS/i0" "$LOGS/i1" | sed 's/^/diff: /'; res "y9recr: lines changed: $(diff "$LOGS/i0" "$LOGS/i1" | grep -c '^[<>]')"
      res "y9recr: port 5012: $(api PUT server '{"port": 5012}' | cut -c1-100)"; sleep 25; docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | sed 's/^/image: /' ;;
    y9clock)   # часы назад на сутки, пока контейнер сервера отложен оборванным обновлением
      y8_up || return 1; docker update --restart no amnezia-awg2 >/dev/null; docker stop -t 3 amnezia-awg2 >/dev/null; docker rename amnezia-awg2 "amnezia-awg2-prev-$(date +%Y%m%d-%H%M%S)"; w=${VAR:-back}
      [ "$w" = back ] && : >"$DIR/data/installing"; [ "$w" = back ] && { timedatectl set-ntp false; systemctl stop systemd-timesyncd chrony 2>/dev/null; date -s '-1 day' >/dev/null; }; docker restart -t 5 awg-router >/dev/null; n0=$(cut -d. -f1 /proc/uptime); res "y9clock $w: the server's container is set aside by a cut update: $(y9_s2 "the client" 240) ($(( $(cut -d. -f1 /proc/uptime) - n0 ))s)"; res "y9clock $w: containers $(docker ps -a --format '{{.Names}}={{.State}}' | grep amnezia | tr '\n' ' ')"
      [ "$w" = back ] && { date -s '+1 day' >/dev/null; res "y9clock: the clock is right again: $(y9_s2 "the client" 150)"; }; y8_cs "y9clock $w" ;;
  esac
}
