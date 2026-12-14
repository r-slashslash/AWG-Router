# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд этапа 2.4, часть 2д2: пути, где программы DNS панели нет, а клиенты спрашивают адрес сервера (в конфиге с
# «DNS на сервере» с части 2г — только он, дважды), через настоящий установщик. Подключается из st.sh (клиенты, сайт, окна,
# «перезагрузка», обрыв). У «интернета» стенда — свой DNS (DNS1, первый из «Серверов DNS»): *.dd.test → 198.18.0.1, сигнал
# Firefox use-application-dns.net → 198.18.0.2 (программа панели отвечает на него «нет такого имени» сама — так видно, кто
# ответил). Клиенты AmneziaWG и WireGuard — с настоящими конфигами панели; пробы dnsq.py: адрес из конфига (новый конфиг) и
# DNS1 (второй адрес прежнего конфига). Цепочки:
#   ddc  — свой контейнер, новая установка: «держать» — остановка, падение; «Вернуть всё напрямую» — остановка, «перезагрузка»
#          без панели, запуск (первый проход), снова «держать» (файл маршрутизатора); удаление «оставить сервер», «перезагрузка»,
#          новая установка поверх оставленного (первый проход убирает файл); удаление «убрать сервер» — не остаётся ничего;
#   ddcb — 1.26.0 → ветка («держать»); «Вернуть всё напрямую»: обновление (маршрутизатор новый), откат на 1.26.0, снова
#          вперёд, переход в режим хоста, остановка, «перезагрузка», запуск, снова «держать» (файлы служб);
#   ddh  — режим хоста, как ddc; ddhb — режим хоста, как ddcb, переход в режим контейнера (перенос сервера хоста);
#   dda  — контейнер не панелью: «Вернуть всё напрямую» — остановка, «перезагрузка» без панели (сознательно не сделано —
#          проверить, что так и есть), удаление «оставить» — строка установщика;
#   ddcut — обрыв удаления «оставить сервер» на шаге CUT (n1, n2, o:app.uninstall; хост — hn1, hn2), CUTHOW kill|mod.
# Строки итога — «RESULT …»; DD-… — флаги для сводки сессии.
DNS1=203.0.113.53
DDZONE="*.dd.test=198.18.0.1"
dns_of() { sed -n 's/^DNS *= *//p' "$1" 2>/dev/null | head -1 | cut -d, -f1 | tr -d ' '; }
dmark() { date +%s.%N >"$LOGS/dmark"; dcnt >"$LOGS/dcnt0"; }
dcnt() { # запросы к DNS1 в сети сайта: всего, с адресом клиента (без подмены)
  ip netns exec usite nft -j list table inet dcnt 2>/dev/null | python3 -c '
import json,sys
try:
    d=json.load(sys.stdin)
except ValueError:
    print("0 0"); sys.exit()
c=[e["counter"]["packets"] for x in d.get("nftables",[]) for e in (x.get("rule",{}).get("expr") or []) if "counter" in e]
print(" ".join(map(str,(c+[0,0])[:2])))'
}
dwin() { # $1 метка: DNS клиентов с прошлой отметки; потом новая отметка
  local t0 t1 c a0 b0 a1 b1
  t0=$(cat "$LOGS/dmark" 2>/dev/null || echo 0); t1=$(date +%s.%N)
  for c in awg wg; do
    [ -f "$LOGS/dnsq-$c.log" ] || continue
    res "$1: dns $c $(python3 "$HERE/dnsq.py" sum "$LOGS/dnsq-$c.log" "$t0" "$t1" x | cut -d' ' -f2-)"
  done
  read -r a0 b0 <"$LOGS/dcnt0" 2>/dev/null || { a0=0; b0=0; }
  read -r a1 b1 <<<"$(dcnt)"
  res "$1: DNS1 got $((a1 - a0)) queries, $((b1 - b0)) of them with a client's own address"
  dmark
}
dback() { # $1 метка, $2 с: через сколько клиент AmneziaWG снова получает имена по адресу из конфига
  local i n0; n0=$(( $(wc -l <"$LOGS/dnsq-awg.log") + 1 ))
  for i in $(seq 1 "$2"); do
    tail -n +"$n0" "$LOGS/dnsq-awg.log" | grep -q ' a=ok ' && { res "$1: names at the config's address after ${i}s"; return 0; }
    sleep 1
  done
  res "$1: names at the config's address NOT back in $2 s"; return 1
}
dstate() { # $1 метка: где защита «DNS без панели» и кто слушает 53
  local ht rt vol rf it files l53 ons
  ht=$(nft list tables 2>/dev/null | grep -c 'inet awgr_away')
  rt=$(in_ns awg-router-net nft list table ip awgr 2>/dev/null | grep -c 'chain c_away')
  vol=$(docker volume inspect -f '{{.Mountpoint}}' awgr-router 2>/dev/null)
  if [ -n "$vol" ] && [ -f "$vol/awgr-hold.nft" ]; then rf=$(grep -c 'c_away' "$vol/awgr-hold.nft"); else rf=nofile; fi
  it=$(in_ns amnezia-awg2 nft list tables 2>/dev/null | awk '{print $3}' | tr '\n' ',')
  files=$(find /opt/awg-router /etc/amnezia -name 'awgr-away-*' 2>/dev/null | sed 's#^/opt/awg-router/##; s#^/etc/amnezia/##' | tr '\n' ' ')
  if hmode || [ -f "$HOSTCONF" ]; then l53=$(ss -Hlun 'sport = :53' 2>/dev/null | awk '{print $4}' | grep -v '127.0.0.5' | tr '\n' ',')
  else l53=$(in_ns awg-router-net ss -Hlun 'sport = :53' 2>/dev/null | awk '{print $4}' | tr '\n' ','); fi
  ons=$(api GET state 2>/dev/null | jqp '(d.get("settings") or {}).get("on_stop")' 2>/dev/null)
  res "$1: away host_table=$ht router_c_away=$rt router_hold_c_away=$rf input_tables=[$it] files=[$files] listen53=[$l53] panel=$(ver 2>/dev/null || echo none) on_stop=${ons:-?} mode=$(envget AWG_MODE)"
  [ "$ht" -gt 0 ] && [ "$(ver 2>/dev/null)" = 1.27.0 ] && api GET state >/dev/null 2>&1 && [ -n "$(nft list table ip awgr 2>/dev/null | head -1)" ] \
    && res "$1: DD-AWAY-WITH-PANEL (the table awgr_away stands while the panel's rules do)"
  return 0
}
dd_dns_up() { # DNS1 в сети сайта и счётчики запросов к нему
  ip netns exec usite ip addr add "$DNS1/24" dev usite1 2>/dev/null
  ip netns exec usite nft -f - <<NFT
table inet dcnt
delete table inet dcnt
table inet dcnt {
  chain i {
    type filter hook prerouting priority -301; policy accept;
    ip daddr $DNS1 udp dport 53 counter
    ip daddr $DNS1 udp dport 53 ip saddr 10.0.0.0/8 counter
  }
}
NFT
  pgrep -f "e2e_servers.py dns $DNS1" >/dev/null \
    || nohup ip netns exec usite python3 "$SRC/tests/e2e_servers.py" dns "$DNS1" "use-application-dns.net=198.18.0.2" "$DDZONE" >"$LOGS/dns1.log" 2>&1 &
  sleep 1
}
dd_dnsq() { # $1 awg|wg, $2 сеть, $3 адрес из конфига: проба DNS клиента на весь прогон
  pkill -f "dnsq.py $3 $DNS1 14400" 2>/dev/null
  nohup ip netns exec "$2" python3 "$HERE/dnsq.py" "$3" "$DNS1" 14400 >>"$LOGS/dnsq-$1.log" 2>&1 &
}
dd_prep() { # $1 версия: сайт и DNS1, «DNS на сервере» без шифрования (первый сервер — DNS1), S1 — «Блокировать», клиенты
  local want=$1 lid r pk t
  wait_panel "$want" 180 >/dev/null || { res "dd prep: the panel $want does not see the server"; state "dd prep"; return 1; }
  site_up; dd_dns_up
  r=$(api PUT server "{\"client_dns\": [\"$DNS1\"], \"panel_dns\": true, \"panel_dns_enc\": \"plain\"}")
  res "dd prep: DNS settings → $(echo "$r" | cut -c1-160)"
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S1/32\", \"name\": \"site1\"}" | jqp 'd["id"]')
  api PUT routing "{\"default\": \"direct\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"block\"}]}" >/dev/null
  pk=$(api POST users '{"name":"f2-client"}' | jqp 'd["public_key"]'); echo "$pk" >"$LOGS/pk"
  sleep 3
  client_conf "$pk"
  DA=$(dns_of "$LOGS/client-orig.conf"); echo "$DA" >"$LOGS/da"
  res "dd prep: the AmneziaWG config's DNS line: [$(sed -n 's/^DNS *= *//p' "$LOGS/client-orig.conf")]"
  sed -i "s|^AllowedIPs = .*|&, $DA/32, $DNS1/32|" "$LOGS/ucli0.conf"
  client_up
  ip netns exec ucli ip route replace "$DA/32" dev ucli0; ip netns exec ucli ip route replace "$DNS1/32" dev ucli0
  dd_dnsq awg ucli "$DA"
  t=$(wait_s2 90) && res "dd prep: the client reaches S2 after ${t}s" || res "dd prep: the client does NOT reach S2"
  [ "$want" = 1.27.0 ] && dd_wg
  dmark; dback "dd prep" 60; sleep 8; base; dwin "dd prep: the panel runs"; dstate "dd prep"
}
dd_wg() { # клиент WireGuard (панель 1.27.0) с настоящим конфигом и проба DNS
  local p
  wg_up || return 1
  WA=$(dns_of "$LOGS/wg-orig.conf")
  res "dd wg: the WireGuard config's DNS line: [$(sed -n 's/^DNS *= *//p' "$LOGS/wg-orig.conf")]"
  p=$(ip netns exec uwg wg show wgc peers 2>/dev/null | head -1)
  ip netns exec uwg wg set wgc peer "$p" allowed-ips "$S1/32,$S2/32,$WA/32,$DNS1/32"
  ip netns exec uwg ip route replace "$WA/32" dev wgc; ip netns exec uwg ip route replace "$DNS1/32" dev wgc
  dd_dnsq wg uwg "$WA"
}
dd_onstop() { # $1 keep|restore
  res "on_stop $1: $(api PUT settings "{\"on_stop\": \"$1\"}" | cut -c1-120)"; sleep 12
}
dd_stop() { # $1 метка: панель остановлена 45 с
  note "the panel is stopped: $1"; base; wgbase; dmark
  docker stop awg-router >/dev/null; sleep 45
  dwin "$1: panel stopped 45 s"; dstate "$1: panel stopped"; win "$1: panel stopped"; wwin "$1: panel stopped"
}
dd_start() { # $1 метка: панель снова (первый проход)
  note "the panel starts again: $1"; dmark
  docker start awg-router >/dev/null
  dback "$1: panel started" 120; sleep 12
  dwin "$1: panel started"; dstate "$1: panel back (first pass)"; win "$1: panel back"; wwin "$1: panel back"
  sleep 10; win "$1: the panel runs again, 10 s (S1 is Block: it must get nothing)"; wwin "$1: the panel runs again, 10 s"
}
dd_crash() { # $1 метка: главный процесс панели убит (kill -9) — Docker поднимает её сам
  local p; p=$(docker inspect -f '{{.State.Pid}}' awg-router 2>/dev/null)
  note "the panel crashes: $1"; dmark
  if [ -n "$p" ] && [ "$p" != 0 ]; then kill -9 "$p"; else res "$1: no panel pid"; return 0; fi
  dback "$1: after the crash" 120; sleep 12
  dwin "$1: panel crashed (kill -9) and restarted by Docker"; dstate "$1: after the crash"
}
dd_reboot() { # $1 метка: «перезагрузка» (панель остановлена — остаётся стоять)
  dmark; reboot_emu; sleep 10
  dwin "$1: reboot"; dstate "$1: after the reboot"; wwin "$1: after the reboot"
}
dd_uninst() { # $1 ответы, $2 метка
  dmark
  wg_uninst "$1" "$2"
  grep -iE 'DNS' "$LOGS/uninstall-$2.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | head -5 | sed 's/^/uninstall says: /'
  res "uninstall $2: the line about the DNS of a container not made by the panel: $(grep -c 'DNS on the server goes with the panel' "$LOGS/uninstall-$2.log")"
  sleep 5; dwin "uninstall $2"; dstate "uninstall $2"
}
dd_reinstall() { # $1 метка: новая установка ветки поверх оставленного сервера — первый проход убирает защиту
  note "a new install over the kept server: $1"; dmark
  mkdir -p "$DIR"; tar -xzf "$LOGS/br.tgz" --strip-components=1 -C "$DIR"
  if [ "$MODE" = host ]; then
    env AWGR_INSTALL=host AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/reinstall.log" 2>&1
  else
    env AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/reinstall.log" 2>&1
  fi
  local rc=$?; hide_secrets "$DIR"; tail -n 8 "$LOGS/reinstall.log"
  res "$1: install rc=$rc"
  local t; t=$(wait_panel 1.27.0 240) && res "$1: the panel sees the server after ${t}s" || res "$1: the panel does NOT see the server"
  dback "$1" 150; sleep 15
  dwin "$1: a new install over the kept server"; dstate "$1: first pass"; win "$1"; state "$1"
}
dd_reconf() { # $1 host|container: переход режима (свой контейнер ↔ хост, сервер переносится)
  note "reconfigure to $1 mode"; base; wgbase; dmark
  if [ "$1" = host ]; then
    AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/reconf-$1.log" 2>&1
  else
    AWGR_MODE=container AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/reconf-$1.log" 2>&1
  fi
  res "reconf $1 rc=$?"; tail -n 10 "$LOGS/reconf-$1.log"; hide_secrets "$DIR"
  local t; t=$(wait_s2 180) && res "reconf $1: S2 (${t}s)" || res "reconf $1: S2 NOT reached"
  dback "reconf $1" 120; sleep 15
  dwin "reconf to $1 mode"; dstate "reconf to $1 mode"; win "reconf $1"; wwin "reconf $1"; state "reconf $1"
}
dd_upd() { # $1 архив, $2 версия, $3 метка
  dmark; upd "$1" "$2"; dback "$3" 60; sleep 5
  dwin "$3"; dstate "$3"
}
dd_dns_again() { # $1 метка: «DNS на сервере» снова (новая установка с нуля), имена — от программы
  dmark
  res "$1: $(api PUT server "{\"client_dns\": [\"$DNS1\"], \"panel_dns\": true, \"panel_dns_enc\": \"plain\"}" | cut -c1-120)"
  dback "$1" 90; sleep 10; dwin "$1"; dstate "$1"
}
dd_cutun() { # $1 шаг: обрыв удаления «оставить сервер» (kill или mod), без перезагрузки 60 с, «перезагрузка», то же удаление снова
  local point=$1 log pg t
  log="$LOGS/cutun-$point.log"; note "cut $point during uninstall"; base; wgbase; dmark
  setsid bash -c "printf 'yes\n1\n1\n' | script -qec 'awg-router uninstall' /dev/null" >"$log" 2>&1 &
  pg=$!
  python3 "$HERE/cut.py" "$point" "${CUTHOW:-kill}" "$pg" "$log" 900 | tee -a "$LOGS/results.txt"
  for t in $(seq 1 600); do pgrep -f 'install.sh' >/dev/null || pgrep -f 'python3 -m app\.(leave|uninstall)' >/dev/null || break; sleep 1; done
  tail -n 8 "$log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  sleep 5; dstate "cut $point: right after"; dwin "cut $point: until the installer is gone"
  sleep 60; dwin "cut $point: 60 s without a reboot"; win "cut $point: 60 s without a reboot"; state "cut $point: no reboot"
  dd_reboot "cut $point"
  note "the same uninstall again"; dmark
  if [ -x /usr/local/bin/awg-router ]; then
    printf 'yes\n1\n1\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$LOGS/cutun-$point-again.log" 2>&1
    res "cut $point: again rc=$?"
  else
    res "cut $point: the helper awg-router is gone — bash install.sh --uninstall again"
    printf 'yes\n1\n1\n' | timeout 600 script -qec "bash $DIR/install.sh --uninstall" /dev/null >"$LOGS/cutun-$point-again.log" 2>&1
    res "cut $point: again (install.sh) rc=$?"
  fi
  tail -n 8 "$LOGS/cutun-$point-again.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  t=$(wait_s2 120) && res "cut $point: the AmneziaWG client reaches S2 after ${t}s" || res "cut $point: S2 NOT reached in 120s"
  dback "cut $point: after the same uninstall" 60; sleep 10
  dwin "cut $point: after the same uninstall again"; dstate "cut $point: end"; win "cut $point: end (no panel)"
  dd_reboot "cut $point: after the uninstall"
}

dd_chain() {
  case "$1" in
    ddc|ddh)  # новая установка ветки: свой контейнер (MODE=own) или режим хоста (MODE=host)
      install_from "$LOGS/br.tgz"; on_new; dd_prep 1.27.0 || return 1   # проверка Ч, 1б: новая установка — всё выключено (этап 2.5)
      dd_stop "keep"; dd_start "keep"
      dd_crash "keep"
      dd_onstop restore; dstate "restore set, the panel runs"
      dd_stop "restore"; dd_reboot "restore, panel stopped"; dd_start "restore"
      dd_onstop keep; dstate "keep again, the panel runs"
      # удаление ставит защиту при любой настройке остановки: хост — с restore и без настроек панели (новая установка — с нуля),
      # свой контейнер — с «держать» (его ключи в папке панели: настройки остаются, вопроса нет)
      if [ "$MODE" = host ]; then dd_onstop restore; dd_uninst 'yes\n1\n2\n' keep; else dd_uninst 'yes\n1\n1\n' keep; fi
      dd_reboot "after the uninstall (kept server)"
      dd_reinstall "reinstall"
      [ "$MODE" = host ] && dd_dns_again "a clean install: DNS on the server on again"
      dd_uninst 'yes\n2\n1\n' remove
      dd_reboot "after the uninstall (server removed)" ;;
    ddcb|ddhb)  # 1.26.0 → ветка; «Вернуть всё напрямую»: обновление, откат, снова вперёд, переход режима
      install_from_rel; dd_prep 1.26.0 || return 1
      dd_upd br 1.27.0 "keep: update 1.26.0 → 1.27.0"; dd_wg
      dd_onstop restore; dstate "restore set"
      if [ "$MODE" = host ]; then dd_upd br 1.27.0 "restore: update (the same code again)"
      else dd_upd brx 1.27.0 "restore: update (the router and the input made again)"; fi
      dd_upd rel 1.26.0 "restore: rollback to 1.26.0"; wg_after_rollback "restore: rollback"
      sleep 30; dwin "1.26.0 after the rollback, 30 s"; dstate "1.26.0 after the rollback"
      dd_upd br 1.27.0 "restore: forward again"; wg_back "restore: forward again"
      if [ "$MODE" = host ]; then dd_reconf container; else dd_reconf host; fi
      dd_stop "restore after the mode switch"; dd_reboot "restore after the mode switch, panel stopped"; dd_start "restore after the mode switch"
      dd_onstop keep; dstate "keep again after the mode switch" ;;
    dda)  # контейнер не панелью
      install_from "$LOGS/br.tgz"; on_new; dd_prep 1.27.0 || return 1
      dd_onstop restore
      dd_stop "app, restore"; dd_reboot "app, restore, panel stopped (deliberately not done: no names expected)"
      res "dda: the app container after the reboot: $(docker container inspect -f '{{.State.Status}} policy={{.HostConfig.RestartPolicy.Name}}' amnezia-awg2)"
      dd_start "app, restore"
      dd_uninst 'yes\n1\n1\n' keep
      dd_reboot "app: after the uninstall" ;;
    ddcut)
      install_from "$LOGS/br.tgz"; dd_prep 1.27.0 || return 1
      dd_cutun "${CUT:-n1}" ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
