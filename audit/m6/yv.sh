# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд исправлений Я, чат 6в (скачивание, «Обновить», команды). Подключается из st.sh; задания — jobs8.json.
#   yvroll — возврат на 1.26.0, когда github.com молчит, отвечает 504, отдаёт половину архива или один файл из двух (ghfake.py); api.github.com — настоящий
#   yvinfo — awg-router info, что бы ни случилось с панелью; update 1.26.0
#   yvmod  — модуль ядра кнопкой, а памяти задаче не хватило
# Кнопка «Обновить» — y9btn (y9.sh). Удалить с ветками audit-tmp-yafix-6c-*.
yv_info() { # $1 метка, остальное — команда (по умолчанию awg-router info): первая строка рамки, есть ли адрес и пароль
  local l=$1 rc n0 f="$LOGS/yvinfo.log"; shift; [ $# != 0 ] || set -- awg-router info
  n0=$(date +%s); timeout 120 "$@" </dev/null >"$f" 2>&1; rc=$?
  res "info [$l]: rc=$rc in $(( $(date +%s) - n0 ))s: «$(tr -d '\r' <"$f" | sed 's/\x1b\[[0-9;]*m//g' | grep -A1 '═' | grep -v '═\|^--\|^$' | head -n 1 | sed 's/^ *//' | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g')»; address $(grep -cE 'https?://[^ ]*/' "$f"), password $(grep -F "$(envget PANEL_PASSWORD)" "$f" | grep -c Password:), «?» $(grep -c ' ?' "$f")"
  hide_secrets "$DIR" 2>/dev/null; :
}
yv_fetch() { # $1 метка: только скачивание (fetch_code поставленного установщика) → скачано ли, за сколько и что сказано
  local n0 rc d; d=$(mktemp -d)
  { echo 'REPO=r-slashslash/AWG-Router; BRANCH=main'; grep '^curl() {' "$DIR/install.sh"; sed -n '/^fetch_code() {/,/^}/p' "$DIR/install.sh"; echo "fetch_code $d/new"; } >"$d/f.sh"
  n0=$(date +%s); AWGR_SRC_URL="${2:-}" timeout 1500 bash -uo pipefail "$d/f.sh" </dev/null >"$d/out" 2>&1; rc=$?
  res "fetch [$1]: rc=$rc in $(( $(date +%s) - n0 ))s, VERSION $(sed -n 's/^VERSION = //p' "$d/new/app/version.py" 2>/dev/null): $(tr '\n' '|' <"$d/out" | cut -c1-420)"; rm -rf "$d"
}
yv_gh() { # github.com — на этой машине, со своим сертификатом, которому она верит
  local d=/root/gh; mkdir -p $d; openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=github.com" -addext "subjectAltName=DNS:github.com" -keyout $d/key -out $d/crt 2>/dev/null
  cp $d/crt /usr/local/share/ca-certificates/yv-stand.crt; update-ca-certificates >/dev/null 2>&1; echo ok >$d/mode
  python3 "$HERE/ghfake.py" $d/crt $d/key "$LOGS/rel.tgz" $d/mode >$d/log 2>&1 & sleep 2
}
yv_hosts() { sed -i '/# yv$/d' /etc/hosts; local k; for k in "${@:2}"; do echo "$1 $k # yv" >>/etc/hosts; done; }
yv_chain() {
  local log k t rc p w
  case "$1" in
    yvroll)
      rel_tgz; y8_up || return 1; y8_cs "roll: before"; log="$LOGS/yvroll.log"
      iptables -I OUTPUT -d 198.51.100.7 -j DROP; yv_hosts 198.51.100.7 github.com
      yv_fetch "silent, the latest"; base; t=$(date +%s)
      c5_run "$log" env AWGR_SRC_URL="$REL_URL" awg-router update; rc=$?; y8_nc "$log" | head -n 6 | sed 's/^/says: /'
      res "roll silent: rc=$rc in $(( $(date +%s) - t ))s, the panel $(wait_panel 1.26.0 150 >/dev/null; ver); first words: $(y8_nc "$log" | head -n 2 | tail -n 1 | cut -c1-200)"; y8_cs "roll silent"; res "roll silent: $(t=$(wait_s2 150) && echo "the AmneziaWG client reaches S2 (${t}s)" || echo "the AmneziaWG client does NOT reach S2")"; win "roll silent"
      yv_hosts 198.51.100.7; upd br 1.27.0
      yv_hosts 198.51.100.7 github.com api.github.com; yv_fetch "both silent" "$REL_URL"
      yv_hosts 198.51.100.7; yv_gh; yv_hosts 127.0.0.1 github.com
      for k in ok 504 sum cut stall; do echo $k >/root/gh/mode; yv_fetch "$k, a rollback" "$REL_URL"; yv_fetch "$k, the latest"; done
      sed 's/^/gh: /' /root/gh/log
      echo sum >/root/gh/mode; base; c5_run "$log" env AWGR_SRC_URL="$REL_URL" awg-router update; rc=$?
      res "roll sum: rc=$rc, the panel $(wait_panel 1.26.0 150 >/dev/null; ver); first words: $(y8_nc "$log" | head -n 2 | tail -n 1 | cut -c1-200)"; res "roll sum: $(t=$(wait_s2 150) && echo "the AmneziaWG client reaches S2 (${t}s)" || echo "the AmneziaWG client does NOT reach S2")"; win "roll sum"
      yv_hosts 127.0.0.1; upd br 1.27.0
      yv_fetch "a release that is not there" "${REL_URL/v1.26.0/v1.26.99}"
      cp --remove-destination "$(readlink -f /etc/resolv.conf)" /etc/resolv.conf; cp /etc/resolv.conf /root/resolv; echo "nameserver 198.51.100.7" >/etc/resolv.conf
      c5_run "$log" awg-router update; rc=$?; res "no DNS: rc=$rc: $(y8_nc "$log" | tail -n 2 | tr '\n' '|' | cut -c1-400)"; cp /root/resolv /etc/resolv.conf; res "no DNS: the panel $(ver)" ;;
    yvinfo)
      y8_up || return 1; p=$(envget PANEL_PORT); yv_info works; yv_info "restart" awg-router restart
      docker stop -t 20 awg-router >/dev/null; yv_info stopped; docker start awg-router >/dev/null; yv_info "the advice done at once"
      docker restart -t 20 awg-router >/dev/null; yv_info "Docker restarted it a moment ago"
      docker stop -t 20 awg-router >/dev/null; python3 -m http.server "$p" --bind 127.0.0.1 >/dev/null 2>&1 & k=$!; sleep 2; docker start awg-router >/dev/null
      for t in 1 5 20 40; do sleep "$t"; yv_info "the port taken, +${t}s: $(cst awg-router)"; done; docker logs --tail 3 awg-router 2>&1 | cut -c1-200 | sed 's/^/panel.log: /'
      yv_info "the port taken, restart" awg-router restart
      kill $k; for t in $(seq 1 90); do [ -n "$(ver)" ] && break; sleep 1; done; yv_info "the port free again"
      w=$(pgrep -x dockerd); kill -STOP $w; yv_info "Docker hangs"; kill -CONT $w; sleep 2
      systemctl stop docker docker.socket; yv_info "Docker stopped"; systemctl start docker.socket docker; sleep 5; docker start awg-router >/dev/null 2>&1; for t in $(seq 1 90); do [ -n "$(ver)" ] && break; sleep 1; done; yv_info "Docker started"
      mv "$DIR/.env" "$DIR/.env.away"; yv_info "no .env"; mv "$DIR/.env.away" "$DIR/.env"
      log="$LOGS/yvhold.log"; setsid -w env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update </dev/null >"$log" 2>&1 & w=$!
      for t in $(seq 1 3000); do grep -q "Waiting for start-up" "$log" && break; sleep 0.05; done; k=$(pgrep -f "install.sh" | tr '\n' ' '); kill -STOP $k; docker stop -t 5 awg-router >/dev/null
      yv_info "during an update, the panel away"; docker start awg-router >/dev/null; yv_info "during an update, the panel up"; kill -CONT $k; wait $w; res "info: that update rc=$?"
      docker rm -f awg-router >/dev/null; yv_info "the container removed"; AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update </dev/null >"$log" 2>&1; res "info: the advice (awg-router update) rc=$?, the panel $(wait_panel 1.27.0 150 >/dev/null; ver)"; yv_info "after it"
      res "info: $(t=$(wait_s2 100) && echo "the AmneziaWG client reaches S2 (${t}s)" || echo "the AmneziaWG client does NOT reach S2")"
      for w in "update 1.26.0" "update v1.26.0" "update --help" "uninstall --help" "reconfigure now"; do
        # shellcheck disable=SC2086
        timeout 60 awg-router $w </dev/null >"$log" 2>&1; res "command «$w»: rc=$?: $(tr '\n' '|' <"$log" | cut -c1-300)"; done
      awg-router update 1.26.0 2>&1 | tail -n 1 | sed 's/^ *//' >/root/advice; base; c5_run "$log" bash -c "$(cat /root/advice)"; rc=$?; res "the command it printed: rc=$rc, the panel $(wait_panel 1.26.0 150 >/dev/null; ver)"; res "after it $(t=$(wait_s2 150) && echo "the AmneziaWG client reaches S2 (${t}s)" || echo "the AmneziaWG client does NOT reach S2")"; win "update 1.26.0" ;;
    yvmod)
      export DEBIAN_FRONTEND=noninteractive; y8_up || return 1; base; wgbase; t=$(date +%s); res "mod: pressed: $(api POST engine/install '{}' | cut -c1-120)"
      res "mod: the job's OOMPolicy: $(systemctl show -p OOMPolicy awg-router-kernel.service)"
      for k in $(seq 1 2400); do grep -q "Building the module" "$DIR/data/kernel.log" && pgrep -f "dkms" >/dev/null && break; systemctl is-active -q awg-router-kernel || break; sleep 0.25; done; sleep 3
      k=2M; [ "$VAR" = one ] && k=40M; systemctl set-property --runtime awg-router-kernel.service MemoryMax=$k MemorySwapMax=0
      if [ "$VAR" = one ]; then p="/sys/fs/cgroup$(systemctl show -p ControlGroup --value awg-router-kernel.service)"; for w in $(seq 1 3000); do [ "$(sed -n 's/^oom_kill //p' "$p/memory.events" 2>/dev/null)" != 0 ] && break; sleep 0.02; done; systemctl set-property --runtime awg-router-kernel.service MemoryMax=infinity; fi
      res "mod: $k at «$(tail -n 1 "$DIR/data/kernel.log")»"
      for k in $(seq 1 600); do w=$(api GET engine/install | jqp 'd["state"]'); [ "$w" = running ] || break; sleep 1; done
      res "mod: $w in $(( $(date +%s) - t ))s; the unit $(systemctl is-active awg-router-kernel); kernel.log ends with: $(tail -n 2 "$DIR/data/kernel.log" | tr '\n' '|' | cut -c1-300)"; journalctl -k --no-pager -o cat | grep -iE 'killed process' | tail -n 3 | cut -c1-160 | sed 's/^/kernel: /'
      res "mod: $(t=$(wait_s2 60) && echo "the AmneziaWG client reaches S2 (${t}s)" || echo "the AmneziaWG client does NOT reach S2"); press again: $(api POST engine/install '{}' | cut -c1-120)" ;;
  esac
}
