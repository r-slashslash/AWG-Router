# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд этапа 2.3, часть 6в: «хост → контейнер» переносит нынешний сервер AmneziaWG хоста в свой контейнер (move_host,
# Н5 «В» части 6б; Н6, Н7). Подключается из st.sh (все его функции — клиент, сайт, окна, «перезагрузка»). Цепочки:
#   hmchain — свой контейнер → режим хоста (перенос) → правки на хосте (порт, маскировка, новый, удалённый, отключённый
#             клиент) → контейнер (AWGR_MODE=container; TTY=1 — ответ «2» в терминале) → сравнение файлов, удалённый и
#             отключённый не подключаются, «перезагрузка» → снова на хост («Move this server to the host»);
#   hmbad   — свой не поднялся (образ сервера без awg0) — всё обратно; hmbusy — порт занят другой программой (VAR udp|tcp);
#   hmoff   — выключенный в панели с ожидающей правкой порта; hmnew — Н6 (новый сервер вместо прежнего); hmapp — Н7;
#   hmcut   — обрыв на шаге CUT (hm1…hm8, o:app.movehost+check|own, o:app.leave+--host; CUTHOW kill|mod), потом AFTER:
#             same (без перезагрузки 150 с → та же команда), reboot («перезагрузка» → та же команда), update (без
#             перезагрузки → awg-router update), uninst (без перезагрузки → удаление «оставить сервер»).
# Строки итога — «RESULT …»; флаги находок — HM-… (их собирает сводка сессии).
HMTO=4790                 # порт сервера хоста после правки
urlq() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
srvport() { sed -n 's/^ListenPort *= *//p' "$1" 2>/dev/null | head -1; }
hmw_start() { pkill -f "$HERE/hmwatch.py" 2>/dev/null; python3 "$HERE/hmwatch.py" "${1:-5000}" >>"$LOGS/hmwatch.txt" 2>&1 & }
hmw_show() { # $1 метка: перемены наблюдателя с прошлой отметки (строки hm)
  local n0; n0=$(cat "$LOGS/hmw.mark" 2>/dev/null || echo 0)
  tail -n +"$((n0 + 1))" "$LOGS/hmwatch.txt" 2>/dev/null | head -60 | sed "s/^/hmw [$1] /"
  wc -l <"$LOGS/hmwatch.txt" >"$LOGS/hmw.mark" 2>/dev/null
}

hm_view() { # $1 метка: где сервер AmneziaWG и что вокруг
  local own key hk="-" ok="-" pol
  own=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' amnezia-awg2 2>/dev/null || echo none)
  [ -f "$HOSTCONF" ] && hk=$(sed -n 's/^PrivateKey *= *//p' "$HOSTCONF" | head -1 | /usr/local/bin/f2-awg pubkey 2>/dev/null | cut -c1-8)
  [ -f "$DIR/awg-server/data/awg0.conf" ] && ok=$(sed -n 's/^PrivateKey *= *//p' "$DIR/awg-server/data/awg0.conf" | head -1 | /usr/local/bin/f2-awg pubkey 2>/dev/null | cut -c1-8)
  key=$(cat "$LOGS/hostkey" 2>/dev/null | cut -c1-8)
  pol=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router 2>/dev/null)
  res "$1: hm mode=$(envget AWG_MODE) mark=$([ -f "$DIR/data/host-move" ] && echo yes || echo no) host_service=$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) host_awg0=$([ -d /sys/class/net/awg0 ] && echo up || echo none) hostdir=$([ -d "$(dirname "$HOSTCONF")" ] && echo yes || echo no) moved=$(ls -d "$(dirname "$HOSTCONF")".moved-* 2>/dev/null | wc -l) own=$own own_port=$(srvport "$DIR/awg-server/data/awg0.conf") host_port=$(srvport "$HOSTCONF") old_data=$(ls -d "$DIR"/awg-server/data.old-* 2>/dev/null | wc -l) router=$(docker container inspect -f '{{.State.Status}}' awg-router-net 2>/dev/null || echo none) link=$(docker network inspect -f '{{.Driver}}' awgr-link 2>/dev/null || echo none) panel=$pol/$(ver 2>/dev/null) wg=$(hsvc) wgc=$(docker container inspect -f '{{.State.Status}}' awg-router-wg 2>/dev/null || echo none) key_host=$hk key_own=$ok key_before=$key"
  res "$1: hm awg-off.json=[$(tr -d '\n' <"$DIR/data/awg-off.json" 2>/dev/null | sed 's/\(PrivateKey\|PresharedKey\|HeaderProtectionKey\) *= *[^\\]*/\1=-/g' | cut -c1-160)] ufw=[$(ufw status 2>/dev/null | grep -E '^(47|4[0-9]{3})[0-9]*/udp' | tr -s ' ' | tr '\n' ';' | cut -c1-160)]"
}

hm_tohost() { # свой контейнер → режим хоста переносом («Move to host»), без перезагрузки
  note "reconfigure to host mode (our container's server moves to the host)"; base; wgbase
  AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/tohost.log" 2>&1
  res "tohost rc=$?"; hide_secrets "$DIR"; tail -n 6 "$LOGS/tohost.log"
  local t; t=$(wait_s2 150) && res "tohost: S2 (${t}s)" || res "tohost: S2 NOT reached"
  t=$(wait_wg 90) && res "tohost: WireGuard S2 (${t}s)" || res "tohost: WireGuard S2 NOT reached"
  sleep 15; win "tohost"; wwin "tohost"; hm_view "host mode"; hostleft "host mode"
}
hm_prep() { # свой контейнер (новая установка ветки), клиенты обоих протоколов → режим хоста переносом
  MODE=own install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1
  hm_tohost
}

hmcli() { # $1 имя (= сеть), $2 /30 (10.251.N) → клиент amneziawg-go с конфигом из панели, в туннель — только S2
  local name=$1 b=$2 pk
  pk=$(api POST users "{\"name\":\"$name\"}" | jqp 'd["public_key"]'); echo "$pk" >"$LOGS/$name.pk"
  api GET "users/$(urlq "$pk")/config" | jqp 'd["conf"]' >"$LOGS/$name.orig"
  hmconf "$name"
  ip netns add "$name" 2>/dev/null; ip link add "${name}0" type veth peer name "${name}1" 2>/dev/null
  ip link set "${name}1" netns "$name" 2>/dev/null; ip addr add "$b.1/30" dev "${name}0" 2>/dev/null; ip link set "${name}0" up
  ip netns exec "$name" sh -c "ip addr add $b.2/30 dev ${name}1; ip link set ${name}1 up; ip link set lo up; ip route add $(hostip)/32 via $b.1" 2>/dev/null
  iptables -t nat -C POSTROUTING -s "$b.0/30" -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s "$b.0/30" -j MASQUERADE
  for c in DOCKER-USER FORWARD; do
    iptables -C "$c" -i "${name}0" -j ACCEPT 2>/dev/null || iptables -I "$c" -i "${name}0" -j ACCEPT 2>/dev/null
    iptables -C "$c" -o "${name}0" -j ACCEPT 2>/dev/null || iptables -I "$c" -o "${name}0" -j ACCEPT 2>/dev/null
  done
  ip netns exec "$name" /usr/local/bin/f2-awg-go "${name}w" >/dev/null 2>&1; sleep 1
  ip netns exec "$name" /usr/local/bin/f2-awg setconf "${name}w" "$LOGS/$name.conf"
  ip netns exec "$name" ip addr add "$(cat "$LOGS/$name.addr")" dev "${name}w"; ip netns exec "$name" ip link set "${name}w" up
  ip netns exec "$name" ip route add "$S2/32" dev "${name}w" 2>/dev/null
}
hmconf() { # $1 имя [$2 порт]: конфиг клиента из $1.orig → $1.conf (адрес сервера — адрес хоста, порт — из конфига или $2)
  local name=$1 p
  p=${2:-$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/$name.orig")}
  python3 - "$LOGS/$name.orig" "$(hostip):$p" "$LOGS/$name" "$S2" <<'PY'
import sys
src, ep, out, s2 = sys.argv[1:5]
iface, peer, sec, addr = [], [], None, None
for ln in open(src).read().splitlines():
    s = ln.strip()
    if s.startswith("["):
        sec = s; continue
    if not s or "=" not in s:
        continue
    k, v = [x.strip() for x in s.split("=", 1)]
    if sec == "[Interface]":
        if k == "Address":
            addr = v.split(",")[0].strip()
        if k in ("DNS", "Address", "MTU"):
            continue
        iface.append(f"{k} = {v}")
    elif sec == "[Peer]" and k not in ("AllowedIPs", "Endpoint", "PersistentKeepalive"):
        peer.append(f"{k} = {v}")
open(out + ".conf", "w").write("[Interface]\n" + "\n".join(iface) + "\n\n[Peer]\n" + "\n".join(peer)
                               + f"\nEndpoint = {ep}\nAllowedIPs = {s2}/32\nPersistentKeepalive = 3\n")
open(out + ".addr", "w").write(addr)
PY
  chmod 600 "$LOGS/$name.conf"
}
hmhs() { # $1 имя, $2 с → «ok Ns» (новое рукопожатие с сервером) или «none»: конфиг заново — рукопожатие с начала
  local name=$1 t0 i h
  t0=$(date +%s)
  ip netns exec "$name" /usr/local/bin/f2-awg setconf "${name}w" "$LOGS/$name.conf"
  for i in $(seq 1 "$2"); do
    h=$(ip netns exec "$name" /usr/local/bin/f2-awg show "${name}w" latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
    [ "${h:-0}" -ge "$t0" ] 2>/dev/null && { echo "ok ${i}s"; return 0; }
    sleep 1
  done
  echo none; return 1
}
hm_clients() { # $1 метка: удалённый и отключённый не подключаются, контрольный — подключается
  local d s o
  d=$(hmhs hmdel 20); s=$(hmhs hmdis 20); o=$(hmhs hmok 25)
  res "$1: clients: deleted=$d disabled=$s control=$o"
  case "$d" in ok*) res "$1: HM-DELETED-CONNECTS" ;; esac
  case "$s" in ok*) res "$1: HM-DISABLED-CONNECTS" ;; esac
  case "$o" in ok*) ;; *) res "$1: HM-CONTROL-CLIENT-NOWHERE (the check itself can't see a connection)" ;; esac
}
hm_edits() { # правки на хосте: порт, маскировка, новый клиент, удалённый (был подключён), отключённый (был подключён)
  local r np t
  note "edits on the host"
  r=$(api PUT server "{\"port\": $HMTO, \"confirm\": true}"); res "edit port $HMTO: $(echo "$r" | cut -c1-160)"; sleep 10
  np=$(api GET server | python3 -c 'import json,sys; p={k: v for k, v in (json.load(sys.stdin).get("params") or {}).items() if v not in (None, "")}
p["Jc"] = (int(p.get("Jc") or 4) % 10) + 1; p["S1"] = (int(p.get("S1") or 30) + 7) % 100 + 15
print(json.dumps({"params": p, "confirm": True}))')
  r=$(api PUT server "$np"); res "edit masking: $(echo "$r" | cut -c1-200)"; sleep 10
  client_conf "$(cat "$LOGS/pk")"; ip netns exec ucli /usr/local/bin/f2-awg setconf ucli0 "$LOGS/ucli0.conf"
  t=$(wait_s2 60) && res "edits: the client with a new config reaches S2 (${t}s)" || res "edits: the client with a new config does NOT reach S2"
  api POST users '{"name":"hmnew"}' | jqp 'd["public_key"]' >"$LOGS/hmnew.pk"
  hmcli hmdel 10.251.4; hmcli hmdis 10.251.5; hmcli hmok 10.251.6
  res "edits: before: deleted=$(hmhs hmdel 20) disabled=$(hmhs hmdis 20) control=$(hmhs hmok 20)"
  r=$(api DELETE "users/$(urlq "$(cat "$LOGS/hmdel.pk")")"); res "edit: delete a client: $(echo "$r" | cut -c1-80)"
  r=$(api PUT "users/$(urlq "$(cat "$LOGS/hmdis.pk")")" '{"enabled": false}'); res "edit: disable a client: $(echo "$r" | cut -c1-80)"
  sleep 8; hm_clients "edits on the host"
  sleep 5; win "edits on the host"; wwin "edits on the host"
}
hm_snap() { # снимок конфига сервера хоста перед переносом
  cp "$HOSTCONF" "$LOGS/host-before.conf" 2>/dev/null; cp "$(dirname "$HOSTCONF")/clientsTable" "$LOGS/host-before.table" 2>/dev/null
  sed -n 's/^PrivateKey *= *//p' "$HOSTCONF" | head -1 | /usr/local/bin/f2-awg pubkey >"$LOGS/hostkey" 2>/dev/null
  res "snapshot: host port $(srvport "$HOSTCONF"), key $(cut -c1-8 "$LOGS/hostkey"), own data before: [$(ls "$DIR/awg-server/data" 2>/dev/null | tr '\n' ' ')] own key before: $(sed -n 's/^PrivateKey *= *//p' "$DIR/awg-server/data/awg0.conf" 2>/dev/null | head -1 | /usr/local/bin/f2-awg pubkey 2>/dev/null | cut -c1-8)"
}
hm_cmp() { # $1 метка, $2 файл A (было), $3 файл B (стало): ключ, порт, адрес, маскировка, клиенты (и отключённые)
  python3 - "$2" "$3" <<'PY' | sed "s/^/RESULT $CHAIN $MODE $1: /" | tee -a "$LOGS/results.txt"
import hashlib, re, sys
MASK = ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5")
def info(p):
    try:
        t = open(p).read()
    except OSError:
        return None
    iface, act, dis, sec, nextdis = {}, set(), set(), None, False
    for ln in t.splitlines():
        s = ln.strip()
        if s == "#awgr:disabled":
            nextdis = True; continue
        if s in ("[Interface]", "[Peer]"):
            sec = s; nextdis = False; continue
        if s == "# [Peer]" and nextdis:
            sec = "#peer"; continue
        m = re.match(r"^(#\s*)?(\w+)\s*=\s*(.*)$", s)
        if not m:
            continue
        k, v = m[2], m[3].strip()
        if sec == "[Interface]" and not m[1]:
            iface[k] = v
        elif sec == "[Peer]" and k == "PublicKey" and not m[1]:
            act.add(v)
        elif sec == "#peer" and k == "PublicKey":
            dis.add(v)
    return {"key": hashlib.sha256(iface.get("PrivateKey", "").encode()).hexdigest()[:10], "port": iface.get("ListenPort"),
            "addr": iface.get("Address"), "mask": {k: iface.get(k) for k in MASK if iface.get(k) is not None},
            "act": act, "dis": dis}
a, b = info(sys.argv[1]), info(sys.argv[2])
if not a or not b:
    print(f"HM-CMP-NOFILE before={bool(a)} after={bool(b)}"); sys.exit()
print(f"before: key {a['key']} port {a['port']} addr {a['addr']} clients {len(a['act'])} disabled {len(a['dis'])}")
print(f"after:  key {b['key']} port {b['port']} addr {b['addr']} clients {len(b['act'])} disabled {len(b['dis'])}")
bad = [n for n, x in (("key", a["key"] == b["key"]), ("port", a["port"] == b["port"]), ("addr", a["addr"] == b["addr"]),
                      ("masking", a["mask"] == b["mask"]), ("clients", a["act"] == b["act"]), ("disabled", a["dis"] == b["dis"])) if not x]
if [k for k in a["mask"] if a["mask"][k] != b["mask"].get(k)]:
    print("masking differs: " + ", ".join(f"{k} {a['mask'][k]!r}->{b['mask'].get(k)!r}" for k in a["mask"] if a["mask"][k] != b["mask"].get(k))[:300])
print("SAME" if not bad else "HM-DIFFERS " + ",".join(bad))
PY
}
hm_tocont() { # $1 метка: режим хоста → контейнер (без терминала AWGR_MODE=container, TTY=1 — ответ «2» в терминале)
  local log="$LOGS/tocont-$1.log" rc
  note "host → container ($1)"; base; wgbase
  if [ "${TTY:-0}" = 1 ]; then
    printf "${HM_ANS:-2\\n}" | AWGR_ACCESS=ssh timeout 1800 script -qec "bash $DIR/install.sh --reconfigure" /dev/null >"$log" 2>&1; rc=$?
  else
    AWGR_MODE=container AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$log" 2>&1; rc=$?
  fi
  hide_secrets "$DIR"; res "tocont $1 rc=$rc"
  tr -d '\r' <"$log" | grep -E 'Found an AmneziaWG|Move this server|Moving the AmneziaWG|runs in the panel|switched off as in|files on the host are kept|stays on the host|taken by another|did not come up|cut off|Stopping the|Taking the panel|rules may be left|set aside|config is kept|Removing the WireGuard|^\s*[0-9]\) ' | head -24 | sed "s/^/tocont $1: /"
}
hm_after() { # $1 метка: после переноса — клиенты, окно, что стоит
  local t
  t=$(wait_s2 150) && res "$1: the client (same config) reaches S2 (${t}s)" || res "$1: the client does NOT reach S2"
  t=$(wait_wg 120) && res "$1: the WireGuard client reaches S2 (${t}s)" || res "$1: the WireGuard client does NOT reach S2"
  sleep 15; win "$1"; wwin "$1"; hm_view "$1"; hostleft "$1"; state "$1"
}

hm_cutrun() { # $1 шаг, $2 после: same | reboot | update | uninst
  local point=$1 after=$2 log pg rc t
  log="$LOGS/hmcut-$point.log"; note "cut $point (${CUTHOW:-kill}) during host → container, then $after"; base; wgbase
  wc -l <"$LOGS/hmwatch.txt" >"$LOGS/hmw.mark" 2>/dev/null
  setsid env AWGR_MODE=container AWGR_ACCESS=ssh bash -c "exec bash $DIR/install.sh --reconfigure </dev/null" >"$log" 2>&1 &
  pg=$!
  python3 "$HERE/cut.py" "$point" "${CUTHOW:-kill}" "$pg" "$log" 900 | tee -a "$LOGS/results.txt"
  if [ "${CUTHOW:-kill}" = mod ]; then
    for _ in $(seq 1 900); do kill -0 "$pg" 2>/dev/null || break; sleep 1; done
    res "cut $point: the installer went on to the end: $(kill -0 "$pg" 2>/dev/null && echo still-running || echo ended)"
  fi
  sleep 2; hide_secrets "$DIR"; tr -d '\r' <"$log" | tail -n 8 | sed "s/^/hmcut $point: /"
  sleep 8; win "cut $point: right after"; wwin "cut $point: right after"; hm_view "cut $point: right after"; hmw_show "cut $point"
  if [ "$after" != reboot ]; then
    note "no reboot: 150 s"
    t=$(wait_s2 150) && res "cut $point: without a reboot the client reaches S2 (${t}s)" || res "cut $point: without a reboot S2 NOT reached in 150s"
    win "cut $point: no reboot, 150 s"; wwin "cut $point: no reboot, 150 s"; hm_view "cut $point: no reboot"; hostleft "cut $point: no reboot"
  else
    reboot_emu
    t=$(wait_s2 60) && res "cut $point: after the reboot the client reaches S2 (${t}s more)" || res "cut $point: after the reboot S2 NOT reached"
    win "cut $point: after the reboot"; wwin "cut $point: after the reboot"; hm_view "cut $point: after the reboot"; hostleft "cut $point: after the reboot"
    hmw_show "cut $point: reboot"
  fi
  case "$after" in
    same|reboot)
      note "the same command again"; TTY=0 hm_tocont "again-$point"; hm_after "cut $point: the same command again" ;;
    update)
      note "another command: awg-router update"
      AWGR_SRC_URL="file://$LOGS/br.tgz" timeout 2400 awg-router update </dev/null >"$LOGS/hmcut-$point-upd.log" 2>&1; rc=$?
      hide_secrets "$DIR"; res "cut $point: update rc=$rc"
      grep -E 'cut off|server on the host is back|is finished now|Taking the panel|Stopping the' "$LOGS/hmcut-$point-upd.log" | head -6 | sed "s/^/hmcut $point upd: /"
      hm_after "cut $point: after an update" ;;
    uninst)
      note "another command: uninstall (keep the server)"
      printf 'yes\n1\n1\n' | timeout 900 script -qec "awg-router uninstall" /dev/null >"$LOGS/hmcut-$point-un.log" 2>&1; rc=$?
      res "cut $point: uninstall rc=$rc"; tr -d '\r' <"$LOGS/hmcut-$point-un.log" | tail -n 14 | sed "s/^/hmcut $point un: /"
      t=$(wait_s2 150) && res "cut $point: after uninstall the client reaches S2 (${t}s)" || res "cut $point: after uninstall S2 NOT reached"
      sleep 10; win "cut $point: after uninstall (S1 allowed: no panel)"; hm_view "cut $point: after uninstall"
      reboot_emu; hm_view "cut $point: uninstall, reboot"
      t=$(wait_s2 60) && res "cut $point: uninstall, reboot: S2 (${t}s more)" || res "cut $point: uninstall, reboot: S2 NOT reached" ;;
  esac
  hmw_show "cut $point: end"
}

hm_chain() {
  local c=$1 t r srv
  hmw_start 7000
  case "$c" in
    hmchain)  # контейнер → хост → правки → контейнер → сравнение → «перезагрузка» → снова на хост
      ufw_on
      hm_prep || return 1; hm_edits; hm_snap; hm_view "before the move"
      wc -l <"$LOGS/hmwatch.txt" >"$LOGS/hmw.mark"
      hm_tocont "move"; hmw_show "move"
      hm_cmp "files: the host's (before) vs our container's" "$LOGS/host-before.conf" "$DIR/awg-server/data/awg0.conf"
      hm_after "moved"; hm_clients "moved"
      res "moved: disabled client back on: $(api PUT "users/$(urlq "$(cat "$LOGS/hmdis.pk")")" '{"enabled": true}' | cut -c1-60)"
      sleep 8; res "moved: the disabled client switched on again: $(hmhs hmdis 25)"
      api PUT "users/$(urlq "$(cat "$LOGS/hmdis.pk")")" '{"enabled": false}' >/dev/null
      [ "${UFW:-0}" = 1 ] && res "moved: ufw allows $HMTO/udp: $(ufw status | grep -cE "^$HMTO/udp")"
      reboot_emu; hm_after "moved, after the reboot"; hm_clients "moved, after the reboot"
      cp "$DIR/awg-server/data/awg0.conf" "$LOGS/own-before-back.conf"
      note "back to the host (Move this server to the host)"; base; wgbase
      AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/back.log" 2>&1
      res "back to host rc=$?"; hide_secrets "$DIR"
      grep -E 'already exists|Moving AmneziaWG|moved|kept|host' "$LOGS/back.log" | head -8 | sed 's/^/back: /'
      hm_cmp "files: our container's vs the host's again" "$LOGS/own-before-back.conf" "$HOSTCONF"
      hm_after "back on the host"; hm_clients "back on the host"
      reboot_emu; hm_after "back on the host, after the reboot" ;;
    hmbad)    # свой не поднялся — всё обратно (сервер хоста работает, маршрутизатор этого переноса убран, служба WireGuard на месте)
      hm_prep || return 1; hm_snap
      cp "$DIR/IMAGES" "$LOGS/IMAGES.good"; sed -i "s#^PANEL_IMAGE=.*#PANEL_IMAGE=$SERVERBAD_REF#" "$DIR/IMAGES"   # этап 2.5: один образ — свой контейнер на нём не поднимается
      wc -l <"$LOGS/hmwatch.txt" >"$LOGS/hmw.mark"
      hm_tocont "bad"; hmw_show "bad"; cp "$LOGS/IMAGES.good" "$DIR/IMAGES"
      hm_after "bad: back on the host"
      [ "$(envget AWG_MODE)" = host ] || res "bad: HM-NOT-BACK (mode $(envget AWG_MODE))"
      docker container inspect awg-router-net >/dev/null 2>&1 && res "bad: HM-ROUTER-LEFT"
      [ -f "$WGUNIT" ] && systemctl is-active -q awg-router-wg || res "bad: HM-WG-SERVICE-GONE"
      reboot_emu; hm_after "bad: back, after the reboot"
      note "then a good move"; hm_tocont "good after bad"; hm_cmp "files after the good move" "$LOGS/host-before.conf" "$DIR/awg-server/data/awg0.conf"
      hm_after "good move after the bad one" ;;
    hmbusy)   # порт занят другой программой: udp — свой сокет на порту сразу после остановки службы хоста (держит, пока идёт
              # установщик); tcp — слушатель TCP на том же номере с самого начала (UDP-порт свободен)
      hm_prep || return 1; hm_snap
      local p; p=$(srvport "$HOSTCONF")
      if [ "${VAR:-udp}" = tcp ]; then
        nohup python3 -c "import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',$p));s.listen(4);time.sleep(4000)" >/dev/null 2>&1 &
        echo $! >"$LOGS/busy.pid"; sleep 1; res "busy: TCP $p listened: $(ss -Hltn | grep -c ":$p ")"
      else
        nohup python3 - "$p" "$LOGS/busy.txt" >/dev/null 2>&1 <<'PY' &
import os, socket, subprocess, sys, time
p, out = int(sys.argv[1]), sys.argv[2]
end = time.time() + 1800
while os.path.isdir("/sys/class/net/awg0") and time.time() < end:
    time.sleep(0.01)
while time.time() < end:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", p)); break
    except OSError:
        s.close(); time.sleep(0.005)
open(out, "a").write(f"bound {time.time():.3f}\n")
while subprocess.run(["pgrep", "-f", "install.sh --reconfigure"], capture_output=True).returncode == 0 and time.time() < end:
    time.sleep(0.2)
s.close()
open(out, "a").write(f"released {time.time():.3f}\n")
PY
        echo $! >"$LOGS/busy.pid"
      fi
      wc -l <"$LOGS/hmwatch.txt" >"$LOGS/hmw.mark"
      hm_tocont "busy"; hmw_show "busy"; cat "$LOGS/busy.txt" 2>/dev/null | sed 's/^/busy: /'
      hm_view "busy: right after"
      [ "${VAR:-udp}" = tcp ] && kill "$(cat "$LOGS/busy.pid")" 2>/dev/null
      hm_after "busy: after the refusal"
      sleep 60; hm_view "busy: 60 s later"; t=$(wait_s2 30) && res "busy: 60 s later the client reaches S2" || res "busy: 60 s later S2 NOT reached"
      [ "$(envget AWG_MODE)" = host ] || res "busy: moved (mode $(envget AWG_MODE))"
      hm_tocont "after busy"; hm_after "a move after busy" ;;
    hmoff)    # выключенный в панели с ожидающей правкой порта: переезжает выключенным, правка прочь; включение — always, автозапуск
      ufw_on
      hm_prep || return 1
      awg_off "hmoff"; awg_pend 4799; offview "off on the host, a pending port"; hm_snap
      wc -l <"$LOGS/hmwatch.txt" >"$LOGS/hmw.mark"
      hm_tocont "off"; hmw_show "off"; offview "moved off"; hm_view "moved off"
      hm_cmp "files: off" "$LOGS/host-before.conf" "$DIR/awg-server/data/awg0.conf"
      res "off: guard file [$(head -1 "$DIR/awg-server/data/awgr-guard-awg0.nft" 2>/dev/null)]"
      base; sleep 20; win "moved off (the AmneziaWG client must get nowhere)"; wwin "moved off (WireGuard works)"
      reboot_emu; offview "moved off, after the reboot"; win "moved off, after the reboot (nowhere)"
      awg_on "hmoff"; offview "switched on"
      # решения Ч, часть 7 (Ч2а6.04): правка переезжает и применяется включением — клиенту новый порт
      client_port 4799
      t=$(wait_s2 90) && res "off: switched on — the config with the pending port 4799 reaches S2 (${t}s)" || res "off: FAIL switched on — S2 NOT reached on 4799"
      hm_view "switched on"; sleep 10; win "off: switched on"
      reboot_emu; offview "switched on, after the reboot"; hm_after "switched on, after the reboot" ;;
    hmnew)    # Н6: «новый сервер вместо прежнего» после режима хоста — новые ключи; правил и туннелей режима хоста на хосте нет
      hm_prep || return 1; hm_snap
      local ok0; ok0=$(sed -n 's/^PrivateKey *= *//p' "$DIR/awg-server/data/awg0.conf" 2>/dev/null | head -1 | /usr/local/bin/f2-awg pubkey 2>/dev/null)
      res "new: exit tunnels on the host before: [$(ls /sys/class/net | grep -E '^awg' | grep -vxE 'awg0|awgw0' | tr '\n' ' ')]"
      if [ "${TTY:-0}" = 1 ]; then HM_ANS='3\n1\n' hm_tocont "new"
      else AWGR_REPLACE=yes hm_tocont "new"; fi
      local nk; nk=$(sed -n 's/^PrivateKey *= *//p' "$DIR/awg-server/data/awg0.conf" 2>/dev/null | head -1 | /usr/local/bin/f2-awg pubkey 2>/dev/null)
      res "new: key now ${nk:0:8}, host's ${ok0:+} $(cut -c1-8 "$LOGS/hostkey"), old own ${ok0:0:8}"
      [ "$nk" = "$(cat "$LOGS/hostkey")" ] && res "new: HM-NEW-IS-HOST-SERVER"
      [ -n "$ok0" ] && [ "$nk" = "$ok0" ] && res "new: HM-NEW-IS-OLD-SERVER"
      nft list table ip awgr >/dev/null 2>&1 && res "new: HM-HOST-RULES-LEFT"
      ls /sys/class/net | grep -qE '^awgr' && res "new: HM-HOST-TUNNELS-LEFT [$(ls /sys/class/net | grep -E '^awgr' | tr '\n' ' ')]"
      sleep 20; hm_view "new"; hostleft "new"; state "new"; win "new (old configs: nowhere)"; wwin "new" ;;
    hmapp)    # Н7: режим хоста + контейнер «как у приложения» → перенос его сервера в свой контейнер (рядом с сервером хоста)
      MODE=host install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1
      app_container; appkey >"$LOGS/appkey0"; hm_view "an app-like container next to the host server"
      if [ "${TTY:-0}" = 1 ]; then HM_ANS='1\n' hm_tocont "app"
      else AWGR_APP=move hm_tocont "app"; fi
      grep -c 'already exists on the host' "$LOGS/tocont-app.log" | sed 's/^/RESULT hmapp: "already exists" lines: /' | tee -a "$LOGS/results.txt"
      mvview "app: after"; hm_view "app: after"; hostleft "app: after"
      sleep 20; state "app: after"; win "app: after" ;;
    hmnoimg)  # Н8: «хост → контейнер» остановился на «нет образа сервера» (.env уже «container»): обновление после этого
              # (кнопка в панели) возвращает режим хоста, нового контейнера рядом с сервером хоста нет; та же команда — переносит
      hm_prep || return 1; hm_snap
      cp "$DIR/IMAGES" "$LOGS/IMAGES.good"; cp "$DIR/Dockerfile" "$LOGS/Dockerfile.good"
      docker image rm awg-router-net >/dev/null 2>&1
      sed -i "s#^PANEL_IMAGE=.*#PANEL_IMAGE=ghcr.io/r-slashslash/awg-router@sha256:$(printf '0%.0s' $(seq 1 64))#" "$DIR/IMAGES"
      echo "RUN false" >>"$DIR/Dockerfile"
      hm_tocont "noimg"; hm_view "noimg: stopped"
      grep -E 'Failed to get|nothing was changed' "$LOGS/tocont-noimg.log" | head -2 | sed 's/^/noimg: /'
      res "noimg: .env mode after the stop: $(envget AWG_MODE), mode-from: [$(cat "$DIR/data/mode-from" 2>/dev/null)]"
      cp "$LOGS/IMAGES.good" "$DIR/IMAGES"; cp "$LOGS/Dockerfile.good" "$DIR/Dockerfile"
      note "an update after the stop (as the panel's button)"; base; wgbase
      AWGR_SRC_URL="file://$LOGS/br.tgz" timeout 2400 awg-router update </dev/null >"$LOGS/noimg-upd.log" 2>&1; res "noimg: update rc=$?"
      hide_secrets "$DIR"; grep -E 'stopped before|stays in the|cut off|not found|Installing AmneziaWG|already' "$LOGS/noimg-upd.log" | head -5 | sed 's/^/noimg upd: /'
      hm_after "noimg: after an update"
      [ "$(envget AWG_MODE)" = host ] || res "noimg: HM-NOT-BACK (mode $(envget AWG_MODE))"
      docker container inspect amnezia-awg2 >/dev/null 2>&1 && res "noimg: HM-NEW-CONTAINER-NEXT-TO-THE-HOST ($(docker container inspect -f '{{.State.Status}}' amnezia-awg2))"
      hm_tocont "after noimg"; hm_cmp "files after the move" "$LOGS/host-before.conf" "$DIR/awg-server/data/awg0.conf"
      hm_after "a move after noimg" ;;
    hmoffcut)  # решения Ч, часть 7: перенос выключенного с ждущей правкой, оборванный после точки невозврата, — правка цела
      ufw_on
      hm_prep || return 1; hm_snap
      awg_off "hmoffcut"; awg_pend 4799; offview "off on the host, a pending port"
      hm_cutrun "${CUT:-hm7}" "${AFTER:-reboot}"
      offview "after the cut and the same command"; hm_view "after the cut and the same command"
      awg_on "hmoffcut"; offview "switched on"; client_port 4799
      t=$(wait_s2 120) && res "hmoffcut: switched on — the pending port 4799 reaches S2 (${t}s)" || res "hmoffcut: FAIL switched on — S2 NOT reached on 4799"
      sleep 10; win "hmoffcut: switched on" ;;
    hmcut)
      ufw_on
      hm_prep || return 1; hm_snap
      hm_cutrun "${CUT:-hm2}" "${AFTER:-same}"
      hm_cmp "files after the cut and what followed" "$LOGS/host-before.conf" "$DIR/awg-server/data/awg0.conf" ;;
    *) echo "no chain $c"; return 2 ;;
  esac
}
