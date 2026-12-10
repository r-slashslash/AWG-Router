# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд этапа 2.3, часть 6в2: перенос «хост → контейнер» (move_host, Н5 «В» части 6б; Н8 части 6в) на тестовом VPS —
# модуль ядра AmneziaWG, настоящая перезагрузка. Подключается из vps.sh (его функции: api, клиенты, окна, счётчики сайта,
# перезагрузка). Шаги (vps.sh own h:<шаг>):
#   edits         — на хосте: новый порт, новая маскировка, новый клиент, удалённый и отключённый (оба были подключены);
#   tocont <м>    — режим хоста → контейнер (AWGR_MODE=container, без терминала): файлы своего — те же, что у сервера хоста
#                   (ключ, порт, адрес, маскировка, клиенты и отключённые), клиент со своим конфигом ходит, удалённый и
#                   отключённый не подключаются; ss на порту сервера хоста, пока awg0 на модуле поднят и сразу после остановки;
#   check <м>     — то же после перезагрузки (и в конце);
#   back <м>      — свой контейнер → хост переносом («Move this server to the host», AWGR_MOVE=yes): файлы те же;
#   cut <точка>   — «хост → контейнер» с обрывом на hm5 или hm8 (cut.py, как пропало питание); дальше — шаг reboot;
#   view <м>      — что стоит; postcut — после перезагрузки посреди переноса после точки невозврата (hm8): VPN до команды
#                   установщика нет — так записано (ответ владельца «А»), мимо выходов — 0;
#   same <точка>  — та же команда снова: доводит или возвращает оборванный перенос, затем переносит.
# Флаги находок — HM-… (их собирает summary).
HOSTCONF=/etc/amnezia/amneziawg/awg0.conf
OWNCONF="$DIR/awg-server/data/awg0.conf"
HMGREP='Found an AmneziaWG|Move this server|Moving the AmneziaWG|runs in the panel|switched off as in|files on the host are kept|stays on the host|taken by another|did not come up|cut off|was stopped before|is finished now|server on the host is back|Stopping the|Taking the panel|rules may be left|set aside|config is kept|Removing the WireGuard|already exists|WireGuard'
srvport() { sed -n 's/^ListenPort *= *//p' "$1" 2>/dev/null | head -1; }
pubkey_of() { local k; k=$(sed -n 's/^PrivateKey *= *//p' "$1" 2>/dev/null | head -1); [ -n "$k" ] && echo "$k" | "$P/bin/awg" pubkey 2>/dev/null | cut -c1-8; }
engine_of() { ip -d link show "$1" 2>/dev/null | grep -oE '^\s+(amneziawg|wireguard|tun)\b' | head -1 | tr -d ' '; }

pstart() { # $1 container|host, $2 метка: свой взгляд (poll-<метка>.log) на время сценария
  pstop "$2"
  nohup python3 "$P/poll.py" 3600 "$1" >>"$L/poll-$2.log" 2>&1 &
  echo $! >"$L/poll-$2.pid"
}
pstop() { [ -f "$L/poll-$1.pid" ] && kill "$(cat "$L/poll-$1.pid")" 2>/dev/null; rm -f "$L/poll-$1.pid"; }
bootpoll_stop() { pkill -f "python3 $P/poll.py 7200" 2>/dev/null; true; }   # взгляд загрузки — только окну перезагрузки
hmw_start() { pkill -f "$HERE/hmwatch.py" 2>/dev/null; nohup python3 "$HERE/hmwatch.py" 3000 >>"$L/hmwatch.txt" 2>&1 & sleep 0.3; wc -l <"$L/hmwatch.txt" >"$L/hmw.mark" 2>/dev/null; }
hmw_show() { # $1 метка: перемены наблюдателя с прошлой отметки
  local n0; n0=$(cat "$L/hmw.mark" 2>/dev/null || echo 0)
  tail -n +"$((n0 + 1))" "$L/hmwatch.txt" 2>/dev/null | head -70 | noip | sed "s/^/hmw [$1] /"
  wc -l <"$L/hmwatch.txt" >"$L/hmw.mark" 2>/dev/null
}
wnd() { # $1 начало, $2 метка, $3 вид new|move, $4 container|host, $5 журнал взгляда
  [ -s "$L/$5" ] || { res "$2 ($4 side): no poll log $5"; return 0; }
  local kl=1; [ "$4" = host ] && kl=0
  # служба WireGuard режима хоста работает (после обрыва на hm8) — журнал ядра хоста пишет её пересылку до правил панели
  # режима хоста (TTL 63, порт 19): «US1» там — не утечка; решают счётчики сайта (часть 6в2, круг 2)
  [ "${WGHOST:-0}" = 1 ] && kl=0
  WMODE=$4 POLL_LOG=$5 KLOG=$kl window "$1" "$2 ($4 side)" "$3"
}
probe_log_on() { nft delete table inet u_probe 2>/dev/null; nft -f "$P/probe.nft" 2>/dev/null; }

wgboth() { echo "wg_service=$(systemctl is-active awg-router-wg 2>/dev/null | head -1)/$(systemctl is-enabled awg-router-wg 2>/dev/null | head -1) awgw0_host=$([ -d /sys/class/net/awgw0 ] && echo up || echo none) wg_container=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router-wg 2>/dev/null || echo none) wg_port=$(wgport)"; }
cpol() { docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' "$1" 2>/dev/null || echo none; }
hmview() { # $1 метка: где сервер AmneziaWG и что вокруг
  res "$1: hm mode=$(envget AWG_MODE) mode_from=$(cat "$DIR/data/mode-from" 2>/dev/null || echo -) mark=$([ -f "$DIR/data/host-move" ] && echo yes || echo no) host_service=$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) host_awg0=$([ -d /sys/class/net/awg0 ] && echo "up:$(engine_of awg0)" || echo none) hostdir=$([ -d /etc/amnezia/amneziawg ] && echo yes || echo no) moved=$(ls -d /etc/amnezia/amneziawg.moved-* 2>/dev/null | wc -l) own=$(cpol amnezia-awg2) own_awg0=$(in_ns amnezia-awg2 ip -d link show awg0 2>/dev/null | grep -oE '^\s+(amneziawg|wireguard|tun)\b' | head -1 | tr -d ' ') own_port=$(srvport "$OWNCONF") host_port=$(srvport "$HOSTCONF") old_data=$(ls -d "$DIR"/awg-server/data.old-* 2>/dev/null | wc -l) router=$(cpol awg-router-net) panel=$(cpol awg-router)/$(ver) $(wgboth) key_host=$(pubkey_of "$HOSTCONF") key_own=$(pubkey_of "$OWNCONF") key_snap=$(cut -c1-8 "$P/hostkey" 2>/dev/null)"
}
hostleft() { # $1 метка [$2 final — флаги]: что на хосте от сервера и правил режима хоста
  local ex; ex=$(ls /sys/class/net | grep -E '^awg' | grep -vxE 'awg0|awgw0' | tr '\n' ' ')
  res "$1: host awg0=$([ -d /sys/class/net/awg0 ] && echo up || echo none) service=$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) conf=$([ -f "$HOSTCONF" ] && echo in-place || echo aside) tables=[$(nft list tables 2>/dev/null | awk '{print $2":"$3}' | grep awgr | tr '\n' ' ')] exit_ifaces=[$ex] holds=[$(ls /etc/amnezia/amneziawg 2>/dev/null | grep awgr-hold | tr '\n' ' ')]"
  [ "${2:-}" = final ] || return 0
  if [ "$(envget AWG_MODE)" = container ]; then
    [ -d /sys/class/net/awg0 ] && res "$1: HM-HOST-SERVER-LEFT (awg0 is up on the host in container mode)"
    nft list table ip awgr >/dev/null 2>&1 && res "$1: HM-HOST-RULES-LEFT (the panel's table of host mode on the host)"
    [ -n "$ex" ] && res "$1: HM-HOST-TUNNELS-LEFT [$ex]"
    systemctl is-enabled -q awg-quick@awg0 2>/dev/null && res "$1: HM-HOST-SERVICE-ENABLED"
  else
    [ -d /sys/class/net/awg0 ] || res "$1: HM-HOST-SERVER-DOWN (host mode, no awg0)"
    docker container inspect amnezia-awg2 >/dev/null 2>&1 && res "$1: HM-OWN-CONTAINER-LEFT ($(cst amnezia-awg2))"
  fi
  return 0
}

hmconf() { # $1 имя: конфиг клиента из $L/$1.orig → $P/$1.conf и $P/$1.addr (адрес сервера — адрес хоста, в туннель — только SITE2)
  python3 - "$L/$1.orig" "$HIP" "$P/$1" "$S2" <<'PY'
import sys
src, host, out, s2 = sys.argv[1:5]
iface, peer, sec, addr, port = [], [], None, None, None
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
    elif sec == "[Peer]":
        if k == "Endpoint":
            port = v.rsplit(":", 1)[-1]
        if k not in ("AllowedIPs", "Endpoint", "PersistentKeepalive"):
            peer.append(f"{k} = {v}")
open(out + ".conf", "w").write("[Interface]\n" + "\n".join(iface) + "\n\n[Peer]\n" + "\n".join(peer)
                               + f"\nEndpoint = {host}:{port}\nAllowedIPs = {s2}/32\nPersistentKeepalive = 3\n")
open(out + ".addr", "w").write(addr)
PY
  chmod 600 "$P/$1.conf"
}
hmns() { # $1 имя, $2 база /30 (10.251.N): своя сеть, amneziawg-go с конфигом $P/$1.conf
  local n=$1 b=$2
  pkill -f "amneziawg-go ${n}w" 2>/dev/null
  ip netns del "$n" 2>/dev/null; ip link del "${n}0" 2>/dev/null
  ip netns add "$n"; ip link add "${n}0" type veth peer name "${n}1"; ip link set "${n}1" netns "$n"
  ip addr add "$b.1/30" dev "${n}0"; ip link set "${n}0" up
  ip netns exec "$n" sh -c "ip addr add $b.2/30 dev ${n}1; ip link set ${n}1 up; ip link set lo up; ip route add default via $b.1"
  ip netns exec "$n" "$P/bin/amneziawg-go" "${n}w" >/dev/null 2>&1; sleep 0.5
  ip netns exec "$n" "$P/bin/awg" setconf "${n}w" "$P/$n.conf"
  ip netns exec "$n" ip addr add "$(cat "$P/$n.addr")" dev "${n}w"; ip netns exec "$n" ip link set "${n}w" up
  ip netns exec "$n" ip route add "$S2/32" dev "${n}w" 2>/dev/null
}
hmns_up() { # клиенты hmdel, hmdis, hmok — заново, если их нет (после перезагрузки)
  local n
  for n in hmdel hmdis hmok; do
    [ -s "$P/$n.conf" ] || continue
    ip netns exec "$n" "$P/bin/awg" show "${n}w" >/dev/null 2>&1 || hmns "$n" "$(cat "$P/$n.base")"
  done
}
hmcli() { # $1 имя, $2 база: клиент AmneziaWG в панели и его сеть на хосте
  local n=$1 pk
  pk=$(api POST users "{\"name\":\"$n\"}" | jq_py 'd["public_key"]') || { res "hmcli $n: no client"; return 1; }
  echo "$pk" >"$P/$n.pk"; echo "$2" >"$P/$n.base"
  api GET "users/$(qk "$pk")/config" | jq_py 'd["conf"]' >"$L/$n.orig"
  hmconf "$n"; rm -f "$L/$n.orig"
  hmns "$n" "$2"
}
hmhs() { # $1 имя, $2 с → «ok Ns» (новое рукопожатие с сервером) или «none»: конфиг заново — рукопожатие с начала
  local n=$1 t0 i h
  t0=$(date +%s)
  ip netns exec "$n" "$P/bin/awg" setconf "${n}w" "$P/$n.conf" 2>/dev/null
  for i in $(seq 1 "$2"); do
    h=$(ip netns exec "$n" "$P/bin/awg" show "${n}w" latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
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
hm_cmp() { # $1 метка, $2 файл A (было), $3 файл B (стало): ключ, порт, адрес, маскировка, клиенты (и отключённые)
  python3 - "$2" "$3" <<'PY' | sed "s/^/RESULT $MODE $1: /" | tee -a "$L/results.txt"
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
print(f"before: key {a['key']} port {a['port']} clients {len(a['act'])} disabled {len(a['dis'])} masking keys {len(a['mask'])}")
print(f"after:  key {b['key']} port {b['port']} clients {len(b['act'])} disabled {len(b['dis'])} masking keys {len(b['mask'])}")
bad = [n for n, x in (("key", a["key"] == b["key"]), ("port", a["port"] == b["port"]), ("addr", a["addr"] == b["addr"]),
                      ("masking", a["mask"] == b["mask"]), ("clients", a["act"] == b["act"]), ("disabled", a["dis"] == b["dis"])) if not x]
if [k for k in a["mask"] if a["mask"][k] != b["mask"].get(k)]:
    print("masking differs: " + ", ".join(f"{k} {a['mask'][k]!r}->{b['mask'].get(k)!r}" for k in a["mask"] if a["mask"][k] != b["mask"].get(k))[:300])
print("SAME" if not bad else "HM-DIFFERS " + ",".join(bad))
PY
}
hm_snap() { # $1 имя: снимок конфига сервера хоста перед переносом; что ss видит на его порту (сокет ядра модуля)
  local p
  cp "$HOSTCONF" "$P/host-$1.conf"; chmod 600 "$P/host-$1.conf"
  sed -n 's/^PrivateKey *= *//p' "$HOSTCONF" | head -1 | "$P/bin/awg" pubkey >"$P/hostkey" 2>/dev/null
  p=$(srvport "$HOSTCONF")
  res "snapshot $1: host port $p key $(cut -c1-8 "$P/hostkey") engine $(engine_of awg0); ss -Hltnu on the port (udp_busy reads it): [$(ss -Hltnu 2>/dev/null | awk -v p=":$p\$" '$1 == "udp" && $5 ~ p {print $1, $5}' | noip | tr '\n' ';')]; own data now: [$(ls "$DIR/awg-server/data" 2>/dev/null | tr '\n' ' ')]"
}
sswres() { # $1 метка: ss на порту сервера хоста, пока awg0 поднят и сразу после остановки службы
  [ -s "$L/ssw-$1.txt" ] || { res "tocont $1: no ss watch"; return 0; }
  noip <"$L/ssw-$1.txt" | sed "s/^/tocont $1: /"
  res "tocont $1: ss on the host server's port - while awg0 (module) is up [$(grep -m1 '^ssw start' "$L/ssw-$1.txt" | sed 's/.*udp=//' | noip)], right after awg0 is gone [$(grep -m1 '^ssw +0' "$L/ssw-$1.txt" | sed 's/.*udp=//' | noip)]"
  grep -m1 '^ssw +0' "$L/ssw-$1.txt" | grep -q 'n=0' || res "tocont $1: HM-KERNEL-SOCKET-LINGERS (udp_busy would call the port taken)"
}

# --- клиент AmneziaWG по IPv6-адресу сервера (владелец 2026-12-10: у VPS есть IPv6; адрес — секрет, в журнал — «да/нет»)
v6sock() { # $1 порт: кто держит его на [::] (docker-proxy — режим контейнера, kernel — сервер на модуле на хосте);
  # -t и -u вместе: только так у ss есть столбец Netid ($1 == "udp")
  ss -Hltnup 2>/dev/null | awk -v p="]:$1" '$1 == "udp" && substr($5, length($5) - length(p) + 1) == p {print ($7 ~ /docker-proxy/ ? "docker-proxy" : ($7 == "" ? "kernel" : "other"))}' \
    | sort | uniq -c | awk '{printf "%s x%s ", $2, $1}'
}
re6() { # $1 метка: конфиг клиента по IPv6 заново из панели (порт, маскировка) → $P/u6.conf, клиенту на ходу
  [ -s "$P/pk-awg6" ] && [ -n "$HIP6" ] || return 0
  api GET "users/$(qk "$(cat "$P/pk-awg6")")/config" | jq_py 'd["conf"]' >"$L/u6.orig" 2>/dev/null || { res "$1: no IPv6 client config"; return 0; }
  python3 - "$L/u6.orig" "$HIP6" "$P" "$S1/32, $S2/32" <<'PY6'
import sys
src, ip6, out, allowed = sys.argv[1:5]
iface, peer, sec, addr, port = [], [], None, None, None
for ln in open(src).read().splitlines():
    s = ln.strip()
    if s.startswith("["):
        sec = s
        continue
    if not s or "=" not in s:
        continue
    k, v = [x.strip() for x in s.split("=", 1)]
    if sec == "[Interface]":
        if k == "Address":
            addr = v.split(",")[0].strip()
        if k in ("DNS", "Address", "MTU"):
            continue
        iface.append(f"{k} = {v}")
    elif sec == "[Peer]":
        if k == "Endpoint":
            port = v.rsplit(":", 1)[-1]
        if k not in ("AllowedIPs", "Endpoint", "PersistentKeepalive"):
            peer.append(f"{k} = {v}")
open(f"{out}/u6.conf", "w").write("[Interface]\n" + "\n".join(iface) + "\n\n[Peer]\n" + "\n".join(peer)
                                  + f"\nEndpoint = [{ip6}]:{port}\nAllowedIPs = {allowed}\nPersistentKeepalive = 5\n")
open(f"{out}/u6-addr", "w").write(addr)
PY6
  rm -f "$L/u6.orig"; chmod 600 "$P/u6.conf"
  ip netns exec u6c "$P/bin/awg" setconf u6w "$P/u6.conf" 2>/dev/null
  res "$1: the AmneziaWG client over the server's IPv6 address takes its config again (port $(sed -n 's/^Endpoint *= *.*\]:\([0-9]*\)$/\1/p' "$P/u6.conf"))"
}
v6prep() { # клиент AmneziaWG по IPv6-адресу сервера: свой клиент в панели, конфиг с Endpoint [IPv6]:порт, своя сеть (boot.sh v6)
  [ -n "$HIP6" ] || { res "prep: no IPv6 on the machine - no IPv6 client"; return 0; }
  local pk
  pk=$(api POST users '{"name":"vps-awg6"}' | jq_py 'd["public_key"]') || { res "prep: no IPv6 client"; return 0; }
  echo "$pk" >"$P/pk-awg6"
  re6 prep
  "$P/boot.sh" v6 7200
  v6res prep 60
  res "prep: IPv6 - the AmneziaWG port on [::]: $(v6sock "$(awgport)")"
}
v6res() { # $1 метка, $2 с [$3 no — ждём, что не ходит]: клиент по IPv6-адресу сервера ходит до SITE2?
  [ -s "$P/u6.conf" ] || { res "$1: no IPv6 client"; return 0; }
  local i st
  for i in $(seq 1 "${2:-120}"); do
    st=$(awk '$2 == "ALIVE" || $2 == "DEAD" {s = $2} END {print s}' "$L/fast-v6.log" 2>/dev/null)
    if [ "$st" = ALIVE ]; then
      if [ "${3:-}" = no ]; then res "$1: the AmneziaWG client over the server's IPv6 address reaches SITE2 by itself (${i}s)"
      else res "$1: the AmneziaWG client over the server's IPv6 address reaches SITE2 (${i}s)"; fi
      return 0
    fi
    sleep 1
  done
  if [ "${3:-}" = no ]; then res "$1: the AmneziaWG client over the server's IPv6 address gets nowhere for ${2:-120}s - as recorded"
  else res "$1: the AmneziaWG client over the server's IPv6 address: SITE2 NOT reached in ${2:-120}s"; fi
}

hm_edits() { # на хосте: порт, маскировка, новый клиент, удалённый и отключённый (оба были подключены)
  local r np t t0 to
  bootpoll_stop
  t0=$(date +%s.%N); mark "scenario edits on the host"; sitecnt "$L/cnt-a.json"
  pstart host h
  to=$(freeport "$(confport)" "$(wgport)"); echo "$to" >"$P/hmto"
  r=$(api PUT server "{\"port\": $to, \"confirm\": true}"); res "edits: port $(awgport) -> $to: $(echo "$r" | head -c 160 | noip)"; sleep 12
  res "edits: awg0 listen-port $("$P/bin/awg" show awg0 listen-port 2>/dev/null) on $(engine_of awg0); ufw for $to: $(ufw status | grep -cE "^$to/udp"); host conf port $(confport)"
  np=$(api GET server | python3 -c 'import json, sys
p = {k: v for k, v in (json.load(sys.stdin).get("params") or {}).items() if v not in (None, "")}
p["Jc"] = (int(p.get("Jc") or 4) % 10) + 1
s1 = (int(p.get("S1") or 30) + 7) % 100 + 15
if s1 + 56 == int(p.get("S2") or 0):
    s1 += 1
p["S1"] = s1
print(json.dumps({"params": p, "confirm": True}))')
  r=$(api PUT server "$np"); res "edits: masking (Jc, S1): $(echo "$r" | head -c 200 | noip)"; sleep 12
  reclient "edits"
  t=$(wait_site2 120) && res "edits: the AmneziaWG client with its new config reaches SITE2 (${t}s)" || res "edits: the AmneziaWG client with its new config: SITE2 NOT reached"
  hmcli hmdel 10.251.4; hmcli hmdis 10.251.5; hmcli hmok 10.251.6
  api POST users '{"name":"hmnew"}' | jq_py 'd["public_key"]' >"$P/hmnew.pk"
  res "edits: before the delete and the disable: deleted=$(hmhs hmdel 20) disabled=$(hmhs hmdis 20) control=$(hmhs hmok 20)"
  r=$(api DELETE "users/$(qk "$(cat "$P/hmdel.pk")")"); res "edits: delete a client: $(echo "$r" | head -c 80)"
  r=$(api PUT "users/$(qk "$(cat "$P/hmdis.pk")")" '{"enabled": false}'); res "edits: disable a client: $(echo "$r" | head -c 80)"
  sleep 8; hm_clients "edits on the host"
  t=$(wait_wg 60) && res "edits: the WireGuard client unaffected (${t}s)" || res "edits: the WireGuard client: SITE2 NOT reached"
  v6res "edits" 120; res "edits: IPv6 - the AmneziaWG port on [::]: $(v6sock "$(confport)")"
  sleep 5; sitecnt "$L/cnt-b.json"; state "edits on the host"
  wnd "$t0" "edits on the host" new host poll-h.log
}

hm_tocont() { # $1 метка [$2 снимок обрыва]: режим хоста → контейнер (AWGR_MODE=container, без терминала)
  local lab=$1 snap=${2:-} t0 rc t log="$L/tocont-$1.log"
  bootpoll_stop
  if [ -f "$HOSTCONF" ]; then hm_snap "$lab"; snap=$lab; fi   # после обрыва на hm8 папки хоста уже нет — снимок обрыва
  echo "$snap" >"$P/last-snap"
  hmview "tocont $lab: before"
  t0=$(date +%s.%N); mark "scenario tocont $lab"; sitecnt "$L/cnt-a.json"
  pstart host h; pstart container c; hmw_start
  [ -f "$HOSTCONF" ] && { nohup python3 "$HERE/ssw.py" "$(srvport "$HOSTCONF")" 900 >"$L/ssw-$lab.txt" 2>&1 & }
  AWGR_MODE=container AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$log" 2>&1; rc=$?
  hide_secrets "$DIR"; res "tocont $lab: reconfigure rc=$rc"
  tr -d '\r' <"$log" | grep -aE "$HMGREP" | head -24 | noip | sed "s/^/tocont $lab: /"
  echo container >"$P/mode"; rm -f "$P/poll-host-too"; echo yes >"$P/awg-expect"; probe_log_on
  t=$(wait_panel 1.27.0 300) && res "tocont $lab: the panel sees the server after ${t}s" || res "tocont $lab: the panel does NOT see the server"
  pkill -f "$HERE/ssw.py" 2>/dev/null; sswres "$lab"
  hm_cmp "tocont $lab: files (the host's before the move vs our container's)" "$P/host-$snap.conf" "$OWNCONF"
  t=$(wait_site2 180) && res "tocont $lab: the AmneziaWG client (its config unchanged) reaches SITE2 (${t}s)" || res "tocont $lab: the AmneziaWG client (its config unchanged): SITE2 NOT reached in 180s"
  t=$(wait_wg 180) && res "tocont $lab: the WireGuard client reaches SITE2 (${t}s)" || res "tocont $lab: the WireGuard client: SITE2 NOT reached in 180s"
  v6res "tocont $lab" 180; res "tocont $lab: IPv6 - the AmneziaWG port on [::]: $(v6sock "$(srvport "$OWNCONF")")"
  hmns_up; hm_clients "tocont $lab"
  if [ "$lab" = first ]; then   # отключённый, включённый в панели, подключается — и снова выключен
    res "tocont $lab: the disabled client switched on in the panel: $(api PUT "users/$(qk "$(cat "$P/hmdis.pk")")" '{"enabled": true}' | head -c 60)"
    sleep 8; t=$(hmhs hmdis 25); res "tocont $lab: the disabled client, switched on: $t"
    case "$t" in ok*) ;; *) res "tocont $lab: HM-ENABLED-NOWHERE" ;; esac
    api PUT "users/$(qk "$(cat "$P/hmdis.pk")")" '{"enabled": false}' >/dev/null; sleep 8
    res "tocont $lab: disabled again: $(hmhs hmdis 15)"
  fi
  engine_line "tocont $lab"
  hmview "tocont $lab"; hostleft "tocont $lab" final; state "tocont $lab"
  res "tocont $lab: ufw rules for $(srvport "$OWNCONF")/udp: $(ufw status | grep -cE "^$(srvport "$OWNCONF")/udp") (Docker publishes the port anyway)"
  sleep 8; sitecnt "$L/cnt-b.json"
  wnd "$t0" "tocont $lab" new host poll-h.log
  if [ "$lab" = same-hm8 ]; then WGHOST=1 wnd "$t0" "tocont $lab" new container poll-c.log
  else wnd "$t0" "tocont $lab" new container poll-c.log; fi
  pstop h; pstop c; hmw_show "tocont $lab"
}
engine_line() { # $1 метка: движок сервера AmneziaWG там, где он сейчас (модуль ядра — amneziawg); где — по факту, не по .env
  local a                             # (после обрыва .env уже «container», а сервер работает на хосте — часть 6в2, круг 2)
  if [ -d /sys/class/net/awg0 ]; then a=$(engine_of awg0); else a=$(in_ns amnezia-awg2 ip -d link show awg0 2>/dev/null | grep -oE '^\s+(amneziawg|wireguard|tun)\b' | head -1 | tr -d ' '); fi
  res "$1: the AmneziaWG server's engine [${a:-none}], the panel says [$(eng)]"
  [ "$a" = amneziawg ] || res "$1: HM-NOT-ON-THE-MODULE"
}

hm_check() { # $1 метка: после перезагрузки (и в конце) — файлы своего те же, клиенты, что на хосте
  local snap; snap=$(cat "$P/last-snap" 2>/dev/null)
  bootpoll_stop
  hmns_up
  hm_cmp "check $1: files (the host's at the move vs our container's now)" "$P/host-$snap.conf" "$OWNCONF"
  hm_clients "check $1"
  v6res "check $1" 60
  engine_line "check $1"; hmview "check $1"; hostleft "check $1" final; state "check $1"
}

hm_back() { # $1 метка: свой контейнер → хост переносом («Move this server to the host», AWGR_MOVE=yes)
  local lab=$1 t0 rc t log="$L/back-$1.log"
  bootpoll_stop
  cp "$OWNCONF" "$P/own-$lab.conf"; chmod 600 "$P/own-$lab.conf"
  hmview "back $lab: before"
  t0=$(date +%s.%N); mark "scenario back $lab"; sitecnt "$L/cnt-a.json"
  pstart host h; pstart container c; hmw_start
  nft delete table inet u_probe 2>/dev/null   # режим хоста: журнал ядра пишет пакеты до правил панели — решают счётчики сайта
  AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$log" 2>&1; rc=$?
  hide_secrets "$DIR"; res "back $lab: reconfigure rc=$rc"
  tr -d '\r' <"$log" | grep -aE "$HMGREP|Moving AmneziaWG|moved|host" | head -16 | noip | sed "s/^/back $lab: /"
  # что человек видит в шаге переноса — целиком (не только строки по словам)
  tr -d '\r' <"$log" | awk '/Moving AmneziaWG from container/{f=1; print; next} f && /▸/{exit} f' | head -14 | noip | sed "s/^/back $lab step: /"
  echo host >"$P/mode"; rm -f "$P/poll-host-too"; echo yes >"$P/awg-expect"
  t=$(wait_panel 1.27.0 300) && res "back $lab: the panel sees the server after ${t}s" || res "back $lab: the panel does NOT see the server"
  hm_cmp "back $lab: files (our container's before vs the host's now)" "$P/own-$lab.conf" "$HOSTCONF"
  t=$(wait_site2 180) && res "back $lab: the AmneziaWG client (its config unchanged) reaches SITE2 (${t}s)" || res "back $lab: the AmneziaWG client (its config unchanged): SITE2 NOT reached in 180s"
  t=$(wait_wg 180) && res "back $lab: the WireGuard client reaches SITE2 (${t}s)" || res "back $lab: the WireGuard client: SITE2 NOT reached in 180s"
  v6res "back $lab" 180; res "back $lab: IPv6 - the AmneziaWG port on [::]: $(v6sock "$(srvport "$HOSTCONF")")"
  hmns_up; hm_clients "back $lab"
  engine_line "back $lab"; hmview "back $lab"; hostleft "back $lab" final; state "back $lab"
  res "back $lab: ufw rules for $(srvport "$HOSTCONF")/udp: $(ufw status | grep -cE "^$(srvport "$HOSTCONF")/udp")"
  sleep 8; sitecnt "$L/cnt-b.json"
  wnd "$t0" "back $lab" move container poll-c.log
  wnd "$t0" "back $lab" new host poll-h.log
  pstop h; pstop c; hmw_show "back $lab"
}

hm_cut() { # $1 точка (hm5 | hm8): «хост → контейнер» оборван, как пропало питание; дальше — шаг reboot (настоящая перезагрузка)
  local pt=$1 pg t0 t log="$L/hmcut-$1.log"
  bootpoll_stop
  hm_snap "$pt"; echo "$pt" >"$P/last-snap"; echo "$pt" >"$P/cut"
  hmview "cut $pt: before"
  t0=$(date +%s.%N); mark "scenario cut $pt"; sitecnt "$L/cnt-a.json"
  pstart host h; pstart container c; hmw_start
  setsid env AWGR_MODE=container AWGR_ACCESS=ssh bash -c "exec bash $DIR/install.sh --reconfigure </dev/null" >"$log" 2>&1 &
  pg=$!
  python3 "$HERE/cut.py" "$pt" kill "$pg" "$log" 900 | noip | tee -a "$L/results.txt"
  sleep 2; hide_secrets "$DIR"; tr -d '\r' <"$log" | tail -n 8 | noip | sed "s/^/hmcut $pt: /"
  sleep 6; hmview "cut $pt: right after"; hostleft "cut $pt: right after"; hmw_show "cut $pt"
  t=$(wait_site2 15) && res "cut $pt: right after the cut (no reboot yet) the AmneziaWG client reaches SITE2 (${t}s)" \
    || res "cut $pt: right after the cut (no reboot yet) the AmneziaWG client gets nowhere - as recorded (until a reboot or the installer)"
  sitecnt "$L/cnt-b.json"
  wnd "$t0" "cut $pt" move container poll-c.log
  wnd "$t0" "cut $pt" new host poll-h.log
  pstop h; pstop c
  case "$pt" in
    hm5) echo host >"$P/mode"; rm -f "$P/poll-host-too"; echo yes >"$P/awg-expect" ;;   # до точки невозврата: сервер хоста встанет сам
    *)   echo container >"$P/mode"; touch "$P/poll-host-too"; echo no >"$P/awg-expect"; probe_log_on ;;   # после: свой — always
  esac
}

hm_postcut() { # после настоящей перезагрузки посреди переноса после точки невозврата (hm8)
  local pt t0 b0 t c
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 150 ]; do sleep 5; done
  pt=$(cat "$P/cut" 2>/dev/null)
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  b0=$(python3 -c "import time; print(time.time() - float(open('/proc/uptime').read().split()[0]))")
  res "cut $pt, after the reboot: boot.sh started $(python3 -c "print(round($t0 - $b0, 1))")s after the kernel"
  for c in amnezia-awg2 awg-router-wg awg-router-net awg-router; do
    res "cut $pt, after the reboot: $c $(cst "$c" | sed 's/ started=.*//') policy=$(pol "$c") started $(python3 -c 'import datetime, sys
s = sys.argv[1].replace("Z", "")
try:
    a, _, b = s.partition(".")
    d = datetime.datetime.fromisoformat(a + "." + (b[:6] or "0")).replace(tzinfo=datetime.timezone.utc)
    print(f"+{d.timestamp() - float(sys.argv[2]):.1f}s after boot.sh")
except Exception:
    print("?")' "$(docker inspect -f '{{.State.StartedAt}}' "$c" 2>/dev/null)" "$t0")"
  done
  res "cut $pt, after the reboot: the panel container's AWG_MODE=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' awg-router 2>/dev/null | sed -n 's/^AWG_MODE=//p') network=$(docker inspect -f '{{.HostConfig.NetworkMode}}' awg-router 2>/dev/null) version $(ver) target $(api GET state | jq_py '(d.get("target") or {}).get("kind")' 2>/dev/null)"
  hmview "cut $pt: after the reboot"; hostleft "cut $pt: after the reboot"; res "cut $pt, after the reboot: $(linkstate)"
  t=$(wait_site2 120) && res "cut $pt, after the reboot: the AmneziaWG client reaches SITE2 by itself (${t}s more) - VPN came back without the installer" \
    || res "cut $pt, after the reboot: the AmneziaWG client gets nowhere for 120 s more - as recorded (no VPN until the installer runs again; the owner's answer A)"
  t=$(wait_wg 60) && res "cut $pt, after the reboot: the WireGuard client reaches SITE2 (${t}s)" || res "cut $pt, after the reboot: the WireGuard client gets nowhere for 60 s"
  v6res "cut $pt, after the reboot" 30 no
  for f in fast.log fast-wg.log fast-v6.log; do
    c=$(awk -v t="$t0" '$1 >= t && $2 == "ALIVE" {print $1; exit}' "$L/$f")
    res "cut $pt, after the reboot: $f - the client first reached SITE2 $( [ -n "$c" ] && python3 -c "print(f'+{$c - $t0:.1f}s after boot.sh')" || echo never)"
  done
  cp "$L/cnt-boot.json" "$L/cnt-a.json"; sitecnt "$L/cnt-b.json"
  WGHOST=1 wnd "$t0" "cut $pt: reboot" new container poll.log
  wnd "$t0" "cut $pt: reboot" new host poll-boothost.log
}

hm_gate() { # $1 метка: ворота порта панели (system.gate_close — таблица inet, prerouting, fib daddr local) держат и клиента
  # по IPv6-адресу сервера (Docker публикует порт на [::] через docker-proxy — пакет должен упасть до него); WireGuard (другой
  # порт) — не задет. Настоящий код панели в её контейнере, ворота — на 10 с, потом сняты тем же кодом.
  local port t0 t1 x
  port=$(srvport "$OWNCONF")
  [ -n "$port" ] || { res "gate $1: no port of our container"; return 0; }
  res "gate $1: IPv6 - the AmneziaWG port on [::]: $(v6sock "$port")"
  t0=$(date +%s.%N)
  x=$(docker exec awg-router python3 -c "from app import system; system.gate_close([$port]); print('closed')" 2>&1 | tail -1)
  res "gate $1: gate_close of the panel: $x; table inet awgr_gate on the host: $(nft list table inet awgr_gate >/dev/null 2>&1 && echo yes || echo no)"
  sleep 10
  t1=$(date +%s.%N)
  x=$(docker exec awg-router python3 -c "from app import system; system.gate_open(ports=[$port], always=True); print('opened')" 2>&1 | tail -1)
  res "gate $1: gate_open of the panel: $x; table left: $(nft list table inet awgr_gate >/dev/null 2>&1 && echo yes || echo no)"
  python3 - "$t0" "$t1" "$L/fast.log" "$L/fast-v6.log" "$L/fast-wg.log" <<'PYG' | sed "s/^/RESULT $MODE gate $1: /" | tee -a "$L/results.txt"
import sys
t0, t1 = float(sys.argv[1]), float(sys.argv[2])
for name, f in (("AmneziaWG client", sys.argv[3]), ("AmneziaWG client over IPv6", sys.argv[4]), ("WireGuard client", sys.argv[5])):
    ev = []
    try:
        for ln in open(f):
            p = ln.split()
            if len(p) >= 2 and p[1] in ("ALIVE", "DEAD", "LEAK"):
                try:
                    ev.append((float(p[0]), p[1]))
                except ValueError:
                    pass
    except OSError:
        print(f"{name}: no log"); continue
    st = None
    for t, e in ev:
        if t <= t0 + 2 and e in ("ALIVE", "DEAD"):
            st = e
    alive_in = [round(t - t0, 2) for t, e in ev if t0 + 2 < t <= t1 and e == "ALIVE"]
    leaks = [round(t - t0, 2) for t, e in ev if t0 < t <= t1 + 30 and e == "LEAK"]
    dead_at = [round(t - t0, 2) for t, e in ev if t0 < t <= t0 + 2 and e == "DEAD"]
    back = [round(t - t1, 2) for t, e in ev if t > t1 and e == "ALIVE"][:1]
    print(f"{name}: dead after the gate closed at +{dead_at[0] if dead_at else '-'} s; state 2 s after: {st}; "
          f"reached SITE2 while closed: {len(alive_in)} {alive_in}; back after the gate opened: "
          f"{('+' + str(back[0]) + ' s') if back else 'no'}; LEAK: {len(leaks)}")
PYG
  v6res "gate $1 (after)" 60
}

hm62() {
  local step=$1; shift
  case "$step" in
    edits) hm_edits ;;
    tocont) hm_tocont "$1" ;;
    same) hm_tocont "same-$1" "$1" ;;
    check) hm_check "$1" ;;
    back) hm_back "$1" ;;
    cut) hm_cut "$1" ;;
    view) bootpoll_stop; hmview "$1"; hostleft "$1"; state "$1"; engine_line "$1" ;;
    postcut) hm_postcut ;;
    gate) hm_gate "$1" ;;
    wgdns)   # «DNS на сервере» и у WireGuard (у каждого протокола свой; prep включает его только AmneziaWG)
      res "wgdns: $(api PUT server '{"wg": {"panel_dns": true}, "confirm": true}' | head -c 200 | noip)"
      sleep 15; dnswin dns-wg.log "$(( $(date +%s) - 6 ))" "$(date +%s)" | sed "s/^/RESULT $MODE wgdns: /" | tee -a "$L/results.txt" ;;
    *) echo "no step h:$step"; return 2 ;;
  esac
}
