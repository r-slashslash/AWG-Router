# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд этапа 2.4, часть 6б2: удаление панели с кодом части 6б (Н21 — сервер хоста останавливается раньше правил
# панели; «убрать всё» убирает всё: копии ключей, правила ufw, модуль ядра с источником Amnezia и файлами загрузки; Docker —
# никогда, TCP 80 — только если его никто не слушает, модуль — только если нет другого AmneziaWG). Подключается из st.sh (клиент
# AmneziaWG за мёртвым выходом «По умолчанию», сайт, окна, «перезагрузка», обрыв). Цепочки (MODE own|host|app; UFW=1 — ufw включён
# до установки; ENGINE=kernel — сервер на настоящем модуле из источника Amnezia; SITE80=1 — на TCP 80 слушает «сайт»):
#   rmall  — новая установка ветки, SOCKS5 включён, правило ufw 80 с пометкой (как у установки с доступом по HTTPS); удаление
#            «убрать всё»: ни одного пакета к SITE1 за всё удаление (Н21), после — ничего, кроме Docker (снимок до установки);
#   rmsw   — переходы режима туда и обратно (MODE own: контейнер → хост → контейнер; MODE host: хост → контейнер → хост) — копии,
#            которые они оставляют; «убрать сервер, оставить настройки» — копии и ключи прочь, настройки и правила ufw на месте;
#            новая установка поверх и «убрать всё» — ничего, кроме Docker;
#   rmoff  — выключенный в панели AmneziaWG, «убрать всё»: его клиент (переподключается всё окно) не доходит никуда;
#   rmapp  — контейнер AmneziaWG не панелью и настоящий модуль (install-kernel): «убрать всё» (настройки) — модуль, источник,
#            файлы загрузки и сам контейнер остаются;
#   rmcut  — обрыв «убрать всё» на шаге CUT (rs1 — сервер хоста остановлен модулем удаления, правила панели ещё не сняты; rs2 —
#            сервер убран; rs3 — посреди удаления модуля ядра apt-get/dpkg), 60 с без перезагрузки, «перезагрузка», повтор:
#            AGAIN=same — тот же ответ, keep — «оставить» (сервер хоста снова работает);
#   rmnoimg — «оставить» (образ панели уходит), потом «убрать всё» без образа панели (всё делает оболочка).
# Строки итога — «RESULT …»; строка с «FAIL» — нарушение.

sysnap() { # $1 файл: что от панели, туннелей и модуля есть в системе
  {
    echo "ufw_added:"; ufw show added 2>/dev/null | grep '^ufw ' | sed 's/^/  /' | sort
    echo "ufw_active: $(ufw status 2>/dev/null | head -1)"
    echo "pkgs: $(dpkg-query -W -f='${Package}=${db:Status-Abbrev}\n' 'amneziawg*' 2>/dev/null | grep -v '=un' | sort | tr '\n' ' ')"
    echo "apt_sources: $(grep -rlE 'ppa\.launchpad(content)?\.net/amnezia/ppa' /etc/apt/sources.list.d 2>/dev/null | sort | tr '\n' ' ')"
    echo "apt_keys: $(ls /etc/apt/trusted.gpg.d /usr/share/keyrings 2>/dev/null | grep -i amnezia | sort | tr '\n' ' ')"
    echo "apt_lists: $(ls /var/lib/apt/lists 2>/dev/null | grep -ci amnezia)"
    echo "modload: $([ -f /etc/modules-load.d/amneziawg.conf ] && echo yes || echo no)"
    echo "modblock: $([ -f /etc/modprobe.d/awg-router-amneziawg.conf ] && echo yes || echo no)"
    echo "panic_conf: $([ -f /etc/sysctl.d/90-awg-router-panic.conf ] && echo yes || echo no)"
    echo "kernel.panic: $(sysctl -n kernel.panic 2>/dev/null)"
    echo "module_loaded: $([ -d /sys/module/amneziawg ] && echo "yes $(cat /sys/module/amneziawg/version 2>/dev/null)" || echo no)"
    echo "module_file: $(modinfo -F version amneziawg 2>/dev/null || echo none)"
    echo "etc_amnezia: $(ls -A /etc/amnezia 2>/dev/null | sort | tr '\n' ' ')"
    echo "amnezia_files: $(find /etc/amnezia -mindepth 1 2>/dev/null | sed 's,^/etc/amnezia/,,' | sort | tr '\n' ' ')"
    echo "host_bin: $(ls /usr/local/bin/awg /usr/local/bin/awg-quick /usr/local/bin/amneziawg-go 2>/dev/null | tr '\n' ' ')"
    echo "panel_dir: $([ -e "$DIR" ] && echo yes || echo no)"
    echo "helpers: $(ls -d /usr/local/bin/awg-router /usr/local/lib/awg-router 2>/dev/null | tr '\n' ' ')"
    echo "units: $(ls /etc/systemd/system 2>/dev/null | grep -E '^(awg-router|awg-quick)' | sort | tr '\n' ' ')"
    echo "wants: $(ls /etc/systemd/system/multi-user.target.wants 2>/dev/null | grep -E '^(awg-router|awg-quick)' | sort | tr '\n' ' ')"
    echo "containers: $(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E 'awg|amnezia' | sort | tr '\n' ' ')"
    echo "images: $(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E 'awg-router|amnezia|f2-srv|f2-pan' | sort | tr '\n' ' ')"
    echo "image_ids: $(docker images -q --no-trunc 2>/dev/null | sort -u | wc -l) dangling=$(docker images -qf dangling=true 2>/dev/null | wc -l)"   # этап 2.5
    echo "nft_tables: $(nft list tables 2>/dev/null | grep -E 'awg' | awk '{print $2":"$3}' | sort | tr '\n' ' ')"
    echo "ipt_rules: $({ iptables-save; ip6tables-save; } 2>/dev/null | grep -cE 'awgr|awg0|awgw0|awgs0')"
    echo "links: $(ip -o link 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^awg' | sort | tr '\n' ' ')"
    echo "copies: $(rm_copies)"
    echo "docker: $(systemctl is-active docker 2>/dev/null) $(docker version -f '{{.Server.Version}}' 2>/dev/null)"
    echo "listen80: $(ss -Hltn 'sport = :80' 2>/dev/null | grep -c .)"
  } >"$1" 2>/dev/null
}
rm_copies() { # запасные копии сервера, которые оставляют переходы режима и обновления (имена установщика)
  { ls -d /etc/amnezia/amneziawg.moved-* /etc/amnezia/amneziawg.removed-* "$DIR"/awg-server/data.old-* 2>/dev/null
    docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?-(moved|app|prev|empty)-'; } | sed 's,.*/,,' | sort | tr '\n' ' '
}
rm_snap() { # $1 имя: снимок и строка итога
  sysnap "$LOGS/sys-$1.txt"
  res "sys $1: $(grep -vE '^  ' "$LOGS/sys-$1.txt" | grep -v '^ufw_added:' | tr '\n' ';' | cut -c1-1200)"
  res "sys $1: ufw rules $(grep -c '^  ufw ' "$LOGS/sys-$1.txt"), marked awg-router $(grep -c "comment 'awg-router'" "$LOGS/sys-$1.txt")"
}
rm_cmp() { # $1 метка, $2 снимок «после»; ALLOW — что может остаться (module, app, settings, ufw), KEEP80=1 — правило 80 остаётся
  python3 - "$LOGS/sys-pre.txt" "$LOGS/sys-inst.txt" "$LOGS/sys-$2.txt" "${ALLOW:-}" "${KEEP80:-0}" "$1" "$LOGS/uninstall-last.log" <<'PY' | tee -a "$LOGS/results.txt"
import sys
pre_f, inst_f, aft_f, allow, keep80, label, ulog = sys.argv[1:8]
allow = set(filter(None, allow.split(",")))
def load(f):
    d, ufw = {}, set()
    try:
        for ln in open(f):
            if ln.startswith("  ufw "):
                ufw.add(ln.strip())
            elif ": " in ln or ln.rstrip().endswith(":"):
                k, _, v = ln.rstrip("\n").partition(":")
                d[k] = v.strip()
    except OSError:
        pass
    return d, ufw
pre, upre = load(pre_f)
inst, uinst = load(inst_f)
aft, uaft = load(aft_f)
try:
    log = open(ulog, errors="replace").read()
except OSError:
    log = ""
bad, info = [], []
mod = ("pkgs", "apt_sources", "apt_keys", "apt_lists", "modload", "panic_conf", "kernel.panic", "module_file")
for k in mod:
    want = inst.get(k) if "module" in allow else pre.get(k)
    if aft.get(k) != want:
        bad.append(f"{k}=[{aft.get(k)}] want [{want}]")
ml = aft.get("module_loaded", "")
if "module" in allow:
    if ml != inst.get("module_loaded"):
        bad.append(f"module_loaded=[{ml}] want [{inst.get('module_loaded')}]")
elif ml.startswith("yes") and not pre.get("module_loaded", "").startswith("yes"):
    if "unloads at the next reboot" in log:
        info.append("the module is still loaded - the uninstall said it unloads at the next reboot")
    else:
        bad.append(f"module_loaded=[{ml}] and the uninstall said nothing")
for k in ("etc_amnezia", "amnezia_files", "units", "wants", "helpers", "host_bin", "nft_tables", "ipt_rules", "links", "copies"):
    if "runtime" in allow and k in ("units", "helpers", "host_bin") and aft.get(k) == inst.get(k):
        continue
    # папку /etc/amnezia/amneziawg пакет модуля оставляет при себе — только там, где сервера панели не было (контейнер не панелью)
    want = inst.get(k) if ("app" in allow and k in ("etc_amnezia", "amnezia_files")) else pre.get(k)
    if aft.get(k) != want:
        bad.append(f"{k}=[{aft.get(k)}] want [{want}]")
if "app" in allow:
    if aft.get("containers") != "amnezia-awg2":
        bad.append(f"containers=[{aft.get('containers')}] want [amnezia-awg2] (the container not made by the panel)")
    if not set(aft.get("images", "").split()) <= set(inst.get("images", "").split()):
        bad.append(f"images=[{aft.get('images')}] not a part of [{inst.get('images')}]")
else:
    for k in ("containers", "images", "image_ids"):    # этап 2.5: и сами образы (без имени — тоже), не только имена
        if aft.get(k) != pre.get(k):
            bad.append(f"{k}=[{aft.get(k)}] want [{pre.get(k)}]")
want_dir = "yes" if "settings" in allow else "no"
if aft.get("panel_dir") != want_dir:
    bad.append(f"panel_dir={aft.get('panel_dir')} want {want_dir}")
if "settings" not in allow and aft.get("modblock") != pre.get("modblock"):
    bad.append(f"modblock={aft.get('modblock')} want {pre.get('modblock')}")
if not aft.get("docker", "").startswith("active"):
    bad.append(f"docker=[{aft.get('docker')}]")
r80 = "ufw allow 80/tcp comment 'awg-router'"
if "ufw" in allow:
    want_ufw = uinst
else:
    want_ufw = set(upre) | ({r80} if keep80 == "1" else set())
left, gone = sorted(uaft - want_ufw), sorted(want_ufw - uaft)
if left:
    bad.append(f"ufw rules left: {left}")
if gone:
    bad.append(f"ufw rules missing: {gone}")
print(f"RESULT {label}: ufw - before the install {len(upre)}, installed {len(uinst)}, now {len(uaft)} (80/tcp marked: {'kept' if r80 in uaft else 'gone'})")
if "Left on the server" in log and "settings" not in allow and "module" not in allow:
    info.append("the uninstall printed 'Left on the server': " + log.split("Left on the server", 1)[1][:200].replace("\n", " | "))
for i in info:
    print(f"RESULT {label}: note: {i}")
print(f"RESULT {label}: " + ("left PASS (nothing but what may stay: " + (",".join(sorted(allow)) or "Docker") + ")" if not bad else "FAIL left: " + "; ".join(bad)))
PY
}
rm_site80() { # «сайт» на TCP 80 (SITE80=1): правило ufw 80 должно остаться
  mkdir -p /tmp/site80 && echo site80 >/tmp/site80/index.html
  pgrep -f 'http.server 80 --bind 0.0.0.0' >/dev/null || nohup python3 -m http.server 80 --bind 0.0.0.0 --directory /tmp/site80 >"$LOGS/site80.log" 2>&1 &
  sleep 1; res "site80: something listens on TCP 80: $(ss -Hltn 'sport = :80' | grep -c .)"
}
rm_reconnect() { # $1 с: клиент AmneziaWG переподключается раз в 0,5 с (пир заново — новое рукопожатие): сервер, который ожил, виден сразу
  local pk; pk=$(sed -n 's/^PublicKey *= *//p' "$LOGS/ucli0.conf" | head -1)
  ( end=$(( $(date +%s) + $1 ))
    while [ "$(date +%s)" -lt "$end" ]; do
      ip netns exec ucli /usr/local/bin/f2-awg set ucli0 peer "$pk" remove
      ip netns exec ucli /usr/local/bin/f2-awg setconf ucli0 "$LOGS/ucli0.conf"
      sleep 0.5
    done ) >/dev/null 2>&1 &
  echo $! >"$LOGS/reconn.pid"
}
rm_started() { # $1 метка, $2 t0 (с): запускали ли сервер AmneziaWG с t0 — контейнер (события Docker) или служба на хосте (журнал)
  local c h
  c=$(timeout 5 docker events --since "$2" --until "$(date +%s)" --filter container=amnezia-awg2 --filter event=start --format '{{.Status}}' 2>/dev/null | grep -c .)
  h=$(journalctl -u awg-quick@awg0 --since "@$2" --no-pager -o cat 2>/dev/null | grep -ciE '^Start(ed|ing)')
  if [ "${c:-0}" -gt 0 ] || [ "${h:-0}" -gt 0 ]; then res "$1: FAIL the switched-off server was started: container starts $c, host service starts $h"
  else res "$1: the switched-off server was never started (container starts 0, host service starts 0)"; fi
}
rm_reconnect_stop() { kill "$(cat "$LOGS/reconn.pid" 2>/dev/null)" 2>/dev/null; rm -f "$LOGS/reconn.pid"; }
rm_s1() { # $1 метка, $2 t0, $3 remove|off|keep: пакеты к SITE1 и ответы клиенту с t0 (remove, off — ни одного; off — и SITE2)
  local a0 a1 ans s2ok f
  read -r _ _ a0 _ _ <"$LOGS/base"; read -r a1 _ _ <<<"$(cnt)"
  ans=$(awk -v t="$2" '$1 >= t && $2 == "P" && $3 == "OK" {printf "+%.1fs ", $1 - t}' "$LOGS/probe.log")
  s2ok=$(awk -v t="$2" '$1 >= t && $2 == "P" && $4 == "OK"' "$LOGS/probe.log" | wc -l)
  f=""
  case "$3" in
    remove) { [ $((a1 - a0)) -gt 0 ] || [ -n "$ans" ]; } && f="FAIL " ;;
    off) { [ $((a1 - a0)) -gt 0 ] || [ -n "$ans" ] || [ "$s2ok" -gt 0 ]; } && f="FAIL " ;;
  esac
  res "$1: ${f}SITE1 since the start: packets at the site $((a1 - a0)), answers to the client [${ans:-none}]; SITE2 answers $s2ok ($3)"
  if [ $((a1 - a0)) -gt 0 ]; then
    journalctl -k --no-pager -o short-unix --since "@${2%.*}" 2>/dev/null | grep 'F2S1 ' | head -6 | sed -E 's/MAC=[0-9a-f:]+//' \
      | awk -v t="$2" '{f=""; for (i = 1; i <= NF; i++) if ($i ~ /^(SRC|TTL|PROTO|DPT)=/) f = f " " $i; printf "s1pkt +%.2fs%s\n", $1 - t, f}'
  fi
}
rm_uninst() { # $1 ответы, $2 метка, $3 remove|off|keep — что с сервером (окно: см. rm_s1); RMCMD — своя команда удаления
  local t0 t1 rc
  note "uninstall: $2"; base; t0=$(date +%s.%N)
  rm_reconnect 400
  printf "$1" | timeout 900 script -qec "${RMCMD:-awg-router uninstall}" /dev/null >"$LOGS/uninstall-$2.log" 2>&1
  rc=$?; t1=$(date +%s.%N)
  cp "$LOGS/uninstall-$2.log" "$LOGS/uninstall-last.log"
  tr -d '\r' <"$LOGS/uninstall-$2.log" | grep -v '^$' | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | sed "s/^/uninstall $2 says: /"
  res "uninstall $2: rc=$rc in $(python3 -c "print(round($t1 - $t0, 1))")s"
  sleep 12; rm_reconnect_stop
  rm_s1 "uninstall $2" "$t0" "$3"
  win "uninstall $2"
}
rm_reconf() { # $1 host|container: переход режима; копии, которые он оставил
  note "reconfigure to $1 mode"; base
  if [ "$1" = host ]; then
    AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/reconf-$1.log" 2>&1
  else
    AWGR_MODE=container AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/reconf-$1.log" 2>&1
  fi
  res "reconf $1 rc=$?"; hide_secrets "$DIR"; tail -n 8 "$LOGS/reconf-$1.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  local t; t=$(wait_s2 180) && res "reconf $1: S2 (${t}s)" || res "reconf $1: S2 NOT reached"
  sleep 10; win "reconf $1"; state "reconf $1"
  res "reconf $1: copies now: [$(rm_copies)]"
}
rm_reinstall() { # новая установка ветки поверх оставленных настроек (сервер убрали — новый, с новыми ключами)
  note "a new install over the kept settings"
  mkdir -p "$DIR"; tar -xzf "$LOGS/br.tgz" --strip-components=1 -C "$DIR"
  env AWGR_INSTALL="$(hmode && echo host || echo container)" AWGR_ACCESS=ssh AWGR_ENGINE="${ENGINE:-go}" bash "$DIR/install.sh" </dev/null >"$LOGS/reinstall.log" 2>&1
  local rc=$?; hide_secrets "$DIR"; tail -n 6 "$LOGS/reinstall.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  res "reinstall: rc=$rc"
  local t; t=$(wait_panel 1.27.0 240) && res "reinstall: the panel sees the server after ${t}s" || res "reinstall: the panel does NOT see the server"
  # клиент стенда — с конфигом нового сервера (прежний сервер убран вместе с ключами)
  local pk; pk=$(api POST users '{"name":"f2-client2"}' | jqp 'd["public_key"]')
  [ -n "$pk" ] && { echo "$pk" >"$LOGS/pk"; client_conf "$pk"; ip netns exec ucli /usr/local/bin/f2-awg setconf ucli0 "$LOGS/ucli0.conf"
    ip netns exec ucli ip addr flush dev ucli0; ip netns exec ucli ip addr add "$(cat "$LOGS/client-addr")" dev ucli0
    ip netns exec ucli ip route replace "$S1/32" dev ucli0; ip netns exec ucli ip route replace "$S2/32" dev ucli0; }
  local eid lid
  eid=$(cat "$LOGS/eid" 2>/dev/null); lid=$(cat "$LOGS/lid" 2>/dev/null)
  res "reinstall: the dead exit and the rules kept: $(api GET state 2>/dev/null | jqp 'str(d.get("routing", {}).get("default"))' 2>/dev/null) (was up:$eid, list $lid)"
  t=$(wait_s2 150) && res "reinstall: the client of the new server reaches S2 (${t}s)" || res "reinstall: S2 NOT reached"
  sleep 10; win "reinstall"; state "reinstall"
}
rm_setup() { # новая установка ветки (MODE own|host|app, ENGINE go|kernel): снимок до неё, клиент, мёртвый выход; $1 socks — и SOCKS5
  ufw_on
  [ "${SITE80:-0}" = 1 ] && rm_site80
  # решения Ч, часть 3: до панели на сервере уже стоят модуль ядра и источник Amnezia и своё правило ufw для порта 80 (ответ «Е», Ч6.31)
  if [ "${MODPRE:-0}" = 1 ]; then
    { add-apt-repository -y ppa:amnezia/ppa || { sleep 20; add-apt-repository -y ppa:amnezia/ppa; }; apt-get install -y -qq "linux-headers-$(uname -r)" amneziawg-dkms; modprobe amneziawg; } >"$LOGS/modpre.log" 2>&1
    ufw allow 80/tcp >/dev/null 2>&1
    res "modpre: module $(modinfo -F version amneziawg 2>/dev/null || echo NONE), loaded $([ -d /sys/module/amneziawg ] && echo yes || echo no), source $(ls /etc/apt/sources.list.d | grep -ci amnezia)"
  fi
  rm_snap pre
  install_from "$LOGS/br.tgz"
  prep 1.27.0 || return 1
  if [ "${ENGINE:-go}" = kernel ]; then
    res "engine: module $(cat /sys/module/amneziawg/version 2>/dev/null || echo NOT-LOADED), the server's interface type $(ip -d link show awg0 2>/dev/null | grep -oE 'amneziawg|tun' | head -1; in_ns amnezia-awg2 ip -d link show awg0 2>/dev/null | grep -oE 'amneziawg|tun' | head -1)"
  fi
  [ "${1:-}" = socks ] && ss_on
  # правило 80 с пометкой — его ставит установка с доступом по HTTPS (ACCESS=public); здесь — руками, тем же видом
  if [ "${MODPRE:-0}" = 1 ]; then    # функция самого установщика на настоящем ufw: чужое правило не помечается
    res "modpre: what was there before the panel: [$(tr '\n' ' ' <"$DIR/data/before-panel")]"
    ( UFW_MARK=awg-router; eval "$(awk '/^ufw_allow\(\) /; /^ufw_allow_80\(\) \{/,/^}/' "$DIR/install.sh")"; ufw_allow_80 )
  else ufw allow 80/tcp comment awg-router >/dev/null 2>&1; fi
  res "setup: ufw rule 80/tcp marked: $(ufw show added 2>/dev/null | grep -c "80/tcp comment 'awg-router'")"
  state "installed"
}
rm_answers() { # $1 remove|server|keep → ответы удаления для этого режима
  case "$1:$MODE" in
    remove:app) echo 'yes\n2\n' ;;            # сервера панели нет: только вопрос о настройках
    remove:*) echo 'yes\n2\n2\n' ;;
    server:*) echo 'yes\n2\n1\n' ;;           # убрать сервер, оставить настройки
    keep:own) echo 'yes\n1\n' ;;              # свой контейнер оставлен: вопроса о настройках нет
    keep:*) echo 'yes\n1\n1\n' ;;
  esac
}
rm_cut() { # $1 шаг (rs1 rs2 rs3), AGAIN same|keep: обрыв «убрать всё», 60 с без перезагрузки, «перезагрузка», повтор
  local point=$1 log pg t again=${AGAIN:-same}
  log="$LOGS/rmcut-$point.log"
  note "cut $point during the uninstall (remove everything)"; base
  local t0; t0=$(date +%s.%N)
  rm_reconnect 900
  setsid bash -c "printf '$(rm_answers remove)' | script -qec 'awg-router uninstall' /dev/null" >"$log" 2>&1 &
  pg=$!
  python3 "$HERE/cut.py" "$point" "${CUTHOW:-kill}" "$pg" "$log" 900 | tee -a "$LOGS/results.txt"
  for t in $(seq 1 300); do pgrep -f 'install.sh' >/dev/null || pgrep -f 'python3 -m app\.uninstall' >/dev/null || break; sleep 1; done
  tr -d '\r' <"$log" | grep -v '^$' | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | sed "s/^/cut $point says: /"
  sleep 5; state "cut $point: right after"; rm_snap "cut-$point"
  res "cut $point: dpkg audit: [$(dpkg --audit 2>&1 | head -3 | tr '\n' ' ')]"
  note "no reboot: 60 s"; sleep 60
  rm_reconnect_stop
  rm_s1 "cut $point: until 60 s without a reboot" "$t0" remove; win "cut $point: 60 s without a reboot"
  if [ -d /sys/class/net/awg0 ] || [ -f "$HOSTCONF" ] || [ -f "$WGUNIT" ]; then reboot_host; else
    note "reboot (systemctl restart docker)"; systemctl restart docker; for _ in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
    sleep 20; win "cut $point: reboot"; state "cut $point: after the reboot"; fi
  res "cut $point: after the reboot: host awg0 $([ -d /sys/class/net/awg0 ] && echo UP || echo none), own container $(cst amnezia-awg2), host table $(nft list table ip awgr >/dev/null 2>&1 && echo yes || echo no), mark $([ -f "$(dirname "$HOSTCONF")/awgr-uninstall-stop" ] && echo yes || echo no)"
  # повтор: помощник awg-router уже мог уйти — тогда установщик из папки панели
  local cmd="awg-router uninstall"
  [ -x /usr/local/bin/awg-router ] || cmd="bash $DIR/install.sh --uninstall"
  [ -f "$DIR/install.sh" ] || { res "cut $point: FAIL the panel's folder is gone, nothing to run again"; return 0; }
  res "cut $point: again with '$again' ($cmd)"
  local ans; if [ "$again" = keep ]; then ans=$(rm_answers keep); else ans=$(rm_answers remove); fi
  # без сервера панели (его уже убрали) вопрос о сервере не задают — только о настройках
  if [ ! -f "$HOSTCONF" ] && ! docker container inspect amnezia-awg2 >/dev/null 2>&1; then
    [ "$again" = keep ] && ans='yes\n1\n' || ans='yes\n2\n'
  fi
  RMCMD="$cmd" rm_uninst "$ans" "again-$again" "$([ "$again" = keep ] && echo keep || echo remove)"
  if [ "$again" = keep ]; then
    res "cut $point: kept: host server $(systemctl is-active awg-quick@awg0 2>/dev/null)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null), own $(cst amnezia-awg2), mark $([ -f "$(dirname "$HOSTCONF")/awgr-uninstall-stop" ] && echo LEFT || echo gone)"
    local w; w=$(wait_s2 60) && res "cut $point: kept - the client reaches S2 directly (${w}s; with 'keep' by design)" || res "cut $point: kept - FAIL S2 NOT reached: the kept server does not serve its clients"
  else
    rm_snap "cut-again"; rm_cmp "cut $point: after the same answer again" "cut-again"
  fi
}

rm_chain() {
  local t
  case "$1" in
    rmall)   # MODE own|host; ENGINE; SITE80
      rm_setup socks || return 1
      rm_snap inst
      sswset off
      rm_uninst "$(rm_answers remove)" remove remove
      ss_gone "remove everything" gone
      sleep 5; rm_snap after
      KEEP80=${SITE80:-0} rm_cmp "remove everything" after ;;
    rmsw)    # MODE own: контейнер → хост → контейнер; host: хост → контейнер → хост
      rm_setup || return 1
      if [ "$MODE" = host ]; then rm_reconf container; rm_reconf host; else rm_reconf host; rm_reconf container; fi
      rm_snap inst
      res "rmsw: copies before the uninstall: [$(rm_copies)]"
      rm_uninst "$(rm_answers server)" server remove
      rm_snap server
      res "rmsw: copies after 'remove the server, keep the settings': [$(rm_copies)] own data $([ -d "$DIR/awg-server/data" ] && echo LEFT || echo gone) host folder $([ -e /etc/amnezia/amneziawg ] && echo LEFT || echo gone) settings $([ -f "$DIR/data/state.json" ] && echo kept || echo GONE)"
      # систему (и программы со службой сервера хоста от прежнего режима хоста) уносит только «убрать всё»
      ALLOW=settings,ufw,module,runtime rm_cmp "remove the server, keep the settings" server
      rm_reinstall
      rm_snap inst
      rm_uninst "$(rm_answers remove)" remove remove
      sleep 5; rm_snap after; rm_cmp "after a new install: remove everything" after ;;
    rmoff)   # выключенный AmneziaWG: «убрать всё» не запускает его
      rm_setup || return 1
      awg_off "rmoff"; offview "off"; base; t=$(date +%s.%N); sleep 20
      rm_s1 "off: before the uninstall" "$t" off
      rm_snap inst
      local t0; t0=$(date +%s)
      rm_uninst "$(rm_answers remove)" remove off
      rm_started "switched off: remove everything" "$t0"
      offview "after the uninstall"
      sleep 5; rm_snap after; rm_cmp "switched off: remove everything" after ;;
    rmapp)   # контейнер не панелью + настоящий модуль: модуль и контейнер остаются
      rm_setup || return 1
      note "install-kernel"; AWGR_YES=y timeout 1800 awg-router install-kernel </dev/null >"$LOGS/kernel.log" 2>&1
      res "rmapp: install-kernel rc=$?: $(tail -n 4 "$LOGS/kernel.log" | tr '\n' ' ' | cut -c1-300)"
      rm_snap inst
      rm_uninst "$(rm_answers remove)" remove keep
      res "rmapp: the container not made by the panel: $(cst amnezia-awg2)"
      sleep 5; rm_snap after; ALLOW=module,app rm_cmp "not made by the panel: remove everything" after ;;
    rmcut)
      rm_setup || return 1
      rm_snap inst
      rm_cut "${CUT:-rs1}" ;;
    rmnoimg) # «оставить» (уходит образ панели), потом «убрать всё» без образа — оболочка
      rm_setup || return 1
      rm_snap inst
      rm_uninst "$(rm_answers keep)" keep keep
      res "rmnoimg: the panel image after 'keep': $(docker image inspect awg-router:latest >/dev/null 2>&1 && echo LEFT || echo gone), the server: host $(systemctl is-active awg-quick@awg0 2>/dev/null), own $(cst amnezia-awg2)"
      # после «оставить» клиенты и так ходят напрямую (так задумано) — окно только для сведения
      RMCMD="bash $DIR/install.sh --uninstall" rm_uninst "$(rm_answers remove)" noimg keep
      grep -iE 'image is gone' "$LOGS/uninstall-noimg.log" | head -2 | sed 's/^/uninstall says: /'
      sleep 5; rm_snap after; rm_cmp "without the panel image: remove everything" after ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
