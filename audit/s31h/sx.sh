# shellcheck shell=bash
# ЧАСТЬ 4 (ветка audit-tmp-31i-st): те же цепочки, но выход — обычный WireGuard (SXK=wg, по умолчанию): вместо прокси в сети upx — сервер WireGuard,
# который выпускает к сайту своим адресом $PX. SXK=socks — как в части 3г. VAR=nokern — модуль wireguard спрятан (OpenVZ, LXC).
SXK="${SXK:-wg}"
wgx_up() { # выходной сервер: WireGuard ядра, без него — amneziawg-go без маскировки
  local i k="$LOGS/wgx"; ip netns exec upx ip link show wgx >/dev/null 2>&1 && return 0
  [ -s "$k.c3.pub" ] || for i in s c1 c2 c3; do docker exec awg-router awg genkey >"$k.$i"; docker exec -i awg-router awg pubkey <"$k.$i" >"$k.$i.pub"; done
  { printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\n' "$(cat "$k.s")"
    printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.97.0.2/32\n' "$(cat "$k.c1.pub")"
    printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.97.0.3/32\n' "$(cat "$k.c2.pub")"
    printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.97.0.4/32\n' "$(cat "$k.c3.pub")"; } >"$k.conf"; chmod 600 "$k".*
  if ip netns exec upx ip link add wgx type wireguard 2>/dev/null && command -v wg >/dev/null; then ip netns exec upx wg setconf wgx "$k.conf"
  elif ip netns exec upx ip link del wgx 2>/dev/null; ip netns exec upx ip link add wgx type amneziawg 2>/dev/null; then ip netns exec upx "${SXBIN:-/usr/local/bin/f2-}awg" setconf wgx "$k.conf"      # без маскировки — обычный WireGuard
  else ip netns exec upx "${SXBIN:-/usr/local/bin/f2-}awg-go" wgx >/dev/null 2>&1; sleep 1; ip netns exec upx "${SXBIN:-/usr/local/bin/f2-}awg" setconf wgx "$k.conf"; fi
  ip netns exec upx sh -c "ip addr add 10.97.0.1/24 dev wgx; ip link set wgx up; sysctl -qw net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -s 10.97.0.0/24 -o px1 -j MASQUERADE"
  res "sx: the exit server runs on $(ip netns exec upx ip -d link show wgx | grep -oE '^ +(wireguard|amneziawg|tun)' | tr -d ' ')"
}
wgx_conf() { # $1 c1|c2, $2 адрес → конфиг обычного WireGuard строкой JSON
  python3 -c 'import json, sys; k, a, s, ep = sys.argv[1:]; print(json.dumps(f"[Interface]\nPrivateKey = {k}\nAddress = {a}/32\nDNS = 1.1.1.1\nMTU = 1380\n\n[Peer]\nPublicKey = {s}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {ep}:51820\nPersistentKeepalive = 5\n"))' \
    "$(cat "$LOGS/wgx.$1")" "$2" "$(cat "$LOGS/wgx.s.pub")" "$PX"
}
wg_hide() { # ядро без WireGuard: убрать сам файл модуля (запрет в modprobe.d вход WireGuard обходит)
  local f; ip -o link show type wireguard | awk -F': ' '{print $2}' | while read -r f; do ip link del "$f"; done; modprobe -r wireguard 2>/dev/null
  f=$(modinfo -F filename wireguard 2>/dev/null); [ -f "$f" ] && mv "$f" /root/wg.hidden && depmod
  ip link add wgt type wireguard 2>/dev/null && { ip link del wgt; res "sx: FAIL WireGuard is still in the kernel"; } || res "sx: no WireGuard in the kernel"
}
sx_kinds() { # $1 где → «имя выхода=вид туннеля» у двух выходов стенда
  local n i; for n in sox sox-nologin; do i=$(api GET state 2>/dev/null | jqp "next((u['iface'] for u in d['upstreams'] if u['name'] == '$n'), '')" 2>/dev/null); [ -n "$i" ] || continue
    printf '%s=%s ' "$i" "$(sx_ns "$1" ip -d link show "$i" 2>/dev/null | grep -oE '^ +(wireguard|amneziawg|tun)' | head -1 | tr -d ' ')"; done
}
# ВРЕМЕННЫЙ стенд этапа 3.1, часть 3г: выход SOCKS5 у людей на путях обновления, отката, удаления и смены режима — на настоящем установщике.
# Подключается из audit/m6/st.sh. Прокси — своя сеть upx (198.51.100.2: :1080 с логином, :1081 без), сайт — S3, S4, S5 в сети usite.
# Клиенты (amneziawg-go, каждый в своей сети):
#   usa — выход SOCKS5 с логином, резерв «Блокировать»: сайт S3; новые соединения, долгое, поток UDP, закачка 20 Мбит/с всё время;
#   usb — «Блокировать», и только сайт sx.test (S4) — правилом по сайтам в тот же выход;
#   usd — выход SOCKS5, а сайт sd.test (S6) — правилом по сайтам «Напрямую»: и новые, и долгое соединение;
#   usc — «Блокировать» совсем: сайт S5, ни одного ответа и ни одного пакета.
# Итог смотрит САЙТ: кто пришёл не с адреса прокси — строка «чужие» и счётчик nft (FAIL SX-LEAK). Хвосты — sx_left (FAIL SX-LEFT).
# Цепочки: sxup (1.26.0 → ветка → перезапуски → откат → вперёд → удаление «оставить» → перезагрузка), sxmode (режим туда и обратно),
#   sxrm (удаление «убрать всё»), sxbad (новая панель не поднялась — назад на 1.26.0), sxcut (обрыв отката CUT и та же команда снова).
# Удалить с веткой audit-tmp-31h.
SXH="$SRC/audit/s31h"; PX=198.51.100.2; S3=203.0.113.82; S4=203.0.113.83; S5=203.0.113.84; S6=203.0.113.85
sx_ok() { # $1 интерфейс: проход через файрвол Docker, как в настоящий интернет
  local c; for c in DOCKER-USER FORWARD; do
    iptables -C "$c" -i "$1" -j ACCEPT 2>/dev/null || iptables -I "$c" -i "$1" -j ACCEPT 2>/dev/null
    iptables -C "$c" -o "$1" -j ACCEPT 2>/dev/null || iptables -I "$c" -o "$1" -j ACCEPT 2>/dev/null
  done
}
sx_nat() { iptables -t nat -C POSTROUTING -s "$1" "${@:2}" -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s "$1" "${@:2}" -j MASQUERADE; }
sx_net() { # сеть прокси и сайта (и снова — после «перезагрузки»)
  ip netns add upx 2>/dev/null; ip link add px0 type veth peer name px1 2>/dev/null; ip link set px1 netns upx 2>/dev/null
  ip addr add 198.51.100.1/30 dev px0 2>/dev/null; ip link set px0 up
  ip netns exec upx sh -c "ip addr add $PX/30 dev px1; ip link set px1 up; ip link set lo up; ip route add default via 198.51.100.1" 2>/dev/null
  sx_ok px0; sx_nat 198.51.100.0/30 ! -d 203.0.113.0/24      # к сайту — своим адресом, в интернет (проверка прокси) — адресом машины
  local i; for i in $S3 $S4 $S5 $S6; do ip netns exec usite ip addr add "$i/24" dev usite1 2>/dev/null; done
  ip netns exec usite nft list table inet sxcnt >/dev/null 2>&1 || ip netns exec usite nft -f - <<NFT
table inet sxcnt {
  chain i {
    type filter hook prerouting priority -299; policy accept;
    ip daddr $S3 ip saddr != $PX counter limit rate 10/second log prefix "SXLEAK3 " level debug
    ip daddr $S4 ip saddr != $PX counter limit rate 10/second log prefix "SXLEAK4 " level debug
    ip daddr $S5 counter limit rate 10/second log prefix "SXLEAK5 " level debug
  }
}
NFT
  # режим хоста: сайт за своим интерфейсом, а MASQUERADE сервера — только на интерфейс интернета; здесь — так же, как там
  if hmode || [ -f "$HOSTCONF" ]; then for i in $S3 $S4 $S5 $S6; do sx_nat 10.8.0.0/16 -d "$i"; done; fi
  if [ "$SXK" = wg ]; then wgx_up; else pgrep -f "e2e_servers.py socks $PX 1080" >/dev/null || for i in "1080 sxuser sxpass sx.test=$S4" "1081"; do
    # shellcheck disable=SC2086
    nohup ip netns exec upx python3 "$SRC/tests/e2e_servers.py" socks "$PX" $i >>"$LOGS/px.log" 2>&1 &
  done; fi
  pgrep -f "sxsite.py $PX" >/dev/null || nohup ip netns exec usite python3 "$SXH/sxsite.py" "$PX" "$LOGS/sx-foreign.log" "$S3" "$S4" "$S5" "$S6" >"$LOGS/sxsite.log" 2>&1 &
  touch "$LOGS/sx-foreign.log"; sleep 1
}
sx_cli() { # $1 сеть, $2 адрес veth (10.25x.y), $3 политика клиента (JSON), $4 виды проб, $5 сайт, $6 имя сайта → клиент готов
  local ns=$1 net=$2 pk h p a
  if [ ! -s "$LOGS/$ns.pk" ]; then
    pk=$(api POST users "{\"name\":\"sx-$ns\"}" | jqp 'd["public_key"]'); echo "$pk" >"$LOGS/$ns.pk"; sleep 1
    res "sx: client $ns: policy $(api PUT "clients/$(sx_q "$pk")" "$3" | cut -c1-200)"
  fi
  pk=$(cat "$LOGS/$ns.pk")
  [ -s "$LOGS/$ns.orig" ] || api GET "users/$(sx_q "$pk")/config" | jqp 'd["conf"]' >"$LOGS/$ns.orig"
  h=$(hostip); p=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/$ns.orig")
  python3 - "$LOGS/$ns.orig" "$h:${SXPORT:-$p}" "$LOGS/$ns" "$5" "${SXMASK:-32}" <<'PY'
import sys
src, ep, out, site, mask = sys.argv[1:6]
iface, peer, sec = [], [], None
for ln in open(src).read().splitlines():
    s = ln.strip()
    if s.startswith("["):
        sec = s; continue
    if not s or "=" not in s:
        continue
    k, v = [x.strip() for x in s.split("=", 1)]
    if sec == "[Interface]":
        if k == "Address":
            open(out + ".addr", "w").write(v.split(",")[0].strip())
        if k not in ("DNS", "Address", "MTU"):
            iface.append(f"{k} = {v}")
    elif sec == "[Peer]" and k not in ("AllowedIPs", "Endpoint", "PersistentKeepalive"):
        peer.append(f"{k} = {v}")
open(out + ".conf", "w").write("[Interface]\n" + "\n".join(iface) + "\n\n[Peer]\n" + "\n".join(peer)
                               + f"\nEndpoint = {ep}\nAllowedIPs = {site}/{mask}\nPersistentKeepalive = 5\n")
PY
  chmod 600 "$LOGS/$ns.conf"; a=$(cat "$LOGS/$ns.addr")
  { ip netns add "$ns"; ip link add "${ns}0" type veth peer name "${ns}1"; ip link set "${ns}1" netns "$ns"
    ip addr add "$net.1/30" dev "${ns}0"; ip link set "${ns}0" up
    ip netns exec "$ns" sh -c "ip addr add $net.2/30 dev ${ns}1; ip link set ${ns}1 up; ip link set lo up; ip route add $h/32 via $net.1"
    sx_nat "$net.0/30"; sx_ok "${ns}0"
    ip netns exec "$ns" ip link show "${ns}w" || { [ "${SXENG:-}" = kernel ] && ip netns exec "$ns" ip link add "${ns}w" type amneziawg; } || { ip netns exec "$ns" "${SXBIN:-/usr/local/bin/f2-}awg-go" "${ns}w"; sleep 1; }
    ip netns exec "$ns" "${SXBIN:-/usr/local/bin/f2-}awg" setconf "${ns}w" "$LOGS/$ns.conf"
    ip netns exec "$ns" ip addr add "$a" dev "${ns}w"; ip netns exec "$ns" ip link set "${ns}w" mtu "${SXMTU:-1280}" up
    ip netns exec "$ns" ip route add "$5/${SXMASK:-32}" dev "${ns}w"; } >>"$LOGS/sx-net.log" 2>&1
  [ "$4" = - ] || pgrep -f "sxprobe.py $4 $5 " >/dev/null || nohup ip netns exec "$ns" python3 "$SXH/sxprobe.py" "$4" "$5" "$6" 14400 >>"$LOGS/sx-$ns.log" 2>&1 &
}
sx_q() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
sx_up() { # выход SOCKS5, список сайтов, три клиента; ждать, пока выход работает
  local u1 l1 l2 t c1="\"socks5://sxuser:sxpass@$PX:1080\"" c2="\"socks5://$PX:1081\""; sx_net
  [ "$SXK" = wg ] && { c1=$(wgx_conf c1 10.97.0.2); c2=$(wgx_conf c2 10.97.0.3); }
  u1=$(api POST upstreams "{\"name\": \"sox\", \"config\": $c1, \"fallback\": \"block\"}" | jqp 'd["id"]')
  api POST upstreams "{\"name\": \"sox-nologin\", \"config\": $c2, \"fallback\": \"direct\"}" | jqp 'd["id"]' >"$LOGS/sx-u2"
  l1=$(api POST lists '{"kind": "domains", "source": "sx.test", "name": "sx"}' | jqp 'd["id"]'); echo "$u1" >"$LOGS/sx-u1"; echo "$l1" >"$LOGS/sx-l1"
  l2=$(api POST lists '{"kind": "domains", "source": "sd.test", "name": "sd"}' | jqp 'd["id"]')
  res "sx: exit $u1, second exit $(cat "$LOGS/sx-u2"), list $l1"
  sx_cli usa 10.246.0 "{\"outbound\": \"up:$u1\", \"rules_mode\": \"custom\", \"rules\": []}" TLUB "$S3" -
  sx_cli usb 10.246.1 "{\"outbound\": \"block\", \"rules_mode\": \"custom\", \"rules\": [{\"lists\": [\"$l1\"], \"outbound\": \"up:$u1\"}]}" NM "$S4" sx.test
  sx_cli usd 10.246.3 "{\"outbound\": \"up:$u1\", \"rules_mode\": \"custom\", \"rules\": [{\"lists\": [\"$l2\"], \"outbound\": \"direct\"}]}" NM "$S6" sd.test
  sx_cli usc 10.246.2 '{"outbound": "block", "rules_mode": "custom", "rules": []}' TU "$S5" -
  t=$(sx_wait 120) && res "sx: everything goes through the proxy after ${t}s" || res "sx: FAIL not through the proxy in 120s: $(sx_say)"
  sx_base
}
sx_last() { tail -n 400 "$LOGS/sx-$1.log" 2>/dev/null | awk -v k="$2" '$2 == k {v = $3 " " $4} END {print v}'; }
sx_say() { echo "usa T=[$(sx_last usa T)] U=[$(sx_last usa U)]; usb N=[$(sx_last usb N)]; usd N=[$(sx_last usd N)]; usc T=[$(sx_last usc T)]"; }
sx_wait() { # $1 с → через сколько usa (TCP и UDP) и usb снова видны сайту с адреса прокси (три взгляда подряд)
  local i ok=0
  for i in $(seq 1 "$1"); do
    if [ "$(sx_last usa T)" = "OK $PX" ] && [ "$(sx_last usb N)" = "OK $PX" ] && [ "$(sx_last usa U)" = "OK $PX" ] && case "$(sx_last usd N)" in "OK $PX") false ;; OK*) true ;; *) false ;; esac; then ok=$((ok + 1)); else ok=0; fi
    [ "$ok" -ge 3 ] && { echo "$i"; return 0; }; sleep 1
  done
  return 1
}
sx_moved() { # $1 что случилось, $2 каким сайт должен видеть поток UDP, $3 — долгое TCP (оно только читает: узнаёт сам через 20 с тишины)
  local t; for t in $(seq 0 60); do [ "$(sx_last usa U)" = "$2" ] && break; sleep 1; done
  [ "$t" -le 5 ] && res "sxfall: $1: PASS the same UDP flow moved (${t}s)" || res "sxfall: $1: FAIL the same UDP flow: $(sx_last usa U) after ${t}s"
  for t in $(seq 0 60); do [ "$(sx_last usa L | sed 's/ *$//')" = "$3" ] && break; sleep 1; done
  [ "$t" -le 45 ] && res "sxfall: $1: PASS the long connection is open again (${t}s)" || res "sxfall: $1: FAIL the long connection: $(sx_last usa L) after ${t}s"
}
sx_cnt() { ip netns exec usite nft -j list table inet sxcnt 2>/dev/null | python3 -c '
import json, sys
try: d = json.load(sys.stdin)
except ValueError: print("0 0 0"); sys.exit()
c = [e["counter"]["packets"] for x in d.get("nftables", []) for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
print(*(c + [0, 0, 0])[:3])'; }
sx_base() { echo "$(date +%s.%N) $(sx_cnt) $(wc -l <"$LOGS/sx-foreign.log")" >"$LOGS/sx-base"; }
sx_win() { # $1 метка, $2 direct — «Напрямую» здесь законно (панели нет)
  local t0 a b c f n1 n2 n3; read -r t0 a b c f <"$LOGS/sx-base"; read -r n1 n2 n3 <<<"$(sx_cnt)"
  res "$1: sx usa: $(python3 "$SXH/sxwin.py" "$LOGS/sx-usa.log" "$t0" "$PX")"
  res "$1: sx usb: $(python3 "$SXH/sxwin.py" "$LOGS/sx-usb.log" "$t0" "$PX")"
  res "$1: sx usd (Direct by name): $(python3 "$SXH/sxwin.py" "$LOGS/sx-usd.log" "$t0" "$PX")"
  res "$1: sx usc: $(python3 "$SXH/sxwin.py" "$LOGS/sx-usc.log" "$t0" "$PX")"
  if [ $((n1 - a + n2 - b + n3 - c)) = 0 ]; then res "$1: sx past the exit: 0 packets"
  else
    res "$1: $([ "${2:-}" = direct ] && echo "sx (no panel: direct is right)" || echo "FAIL SX-LEAK") packets not from the proxy: S3=$((n1 - a)) S4=$((n2 - b)) S5=$((n3 - c)), the site's log: $(tail -n +$((f + 1)) "$LOGS/sx-foreign.log" | awk '{print $2, $3, $4}' | sort | uniq -c | sort -rn | head -5 | tr -s ' ' | tr '\n' ';')"
    journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'SXLEAK' | head -8 | sed -E 's/MAC=[0-9a-f:]+//' | awk '{t=$1; f=""; for (i = 1; i <= NF; i++) if ($i ~ /^(SXLEAK|SRC|DST|TTL|PROTO|TYPE|CODE|MARK|SPT|DPT|SYN|ACK|FIN|RST)/) f = f " " $i; print "sxpkt " t f}'
  fi
  sx_base
}
sx_ns() { # $1 host | имя контейнера, остальное — команда
  local w=$1; shift; if [ "$w" = host ]; then "$@"; else in_ns "$w" "$@"; fi
}
sx_left() { # $1 метка, $2 gone — от 1.27.0 не должно остаться ничего; before — есть дорога 1.27.0; was — выходы 1.26.0 (hev)
  local di w where rules tabs loc inp prog ports bad="" links kinds seen=""
  if hmode || [ ! -f "$DIR/.env" ] || ! docker container inspect awg-router >/dev/null 2>&1; then where="host"; else where=""; fi
  for w in awg-router-net amnezia-awg2; do [ "$(docker container inspect -f '{{.State.Running}}' "$w" 2>/dev/null)" = true ] && where="$where $w"; done
  [ -n "$where" ] || where=host
  case " $where " in *" host "*) ;; *) where="$where host" ;; esac
  for w in $where; do
    rules=$(sx_ns "$w" ip rule show 2>/dev/null | grep -E '^(19990|20[0-9]{3}):' | tr -s '\t ' ' ' | tr '\n' ';')
    tabs=$(sx_ns "$w" ip route show table all 2>/dev/null | grep -E 'table 2[0-3][0-9][0-9]( |$)' | tr -s ' ' | tr '\n' ';')
    loc=$(echo "$tabs" | grep -c 'local default')
    inp=$(sx_ns "$w" iptables -S INPUT 2>/dev/null | grep -c '0x2000/0xffffff00')
    ports=$(sx_ns "$w" ss -Hltn 2>/dev/null | awk '{print $4}' | grep -cE '^127\.0\.0\.1:1(0[5-9]|1[0-9]|2[0-4])[0-9][0-9]$')
    res "$1: sx state in $w: rules=[$rules] tables=[$tabs] INPUT-marks=$inp program-ports=$ports conntrack=[$(sx_ns "$w" python3 "$SXH/sxct.py" 2>&1 | tail -1 | cut -c1-200)] nft=[$(sx_ns "$w" nft list tables 2>/dev/null | awk '{print $2":"$3}' | grep awgr | tr '\n' ' ')]"
    if [ "$SXK" = wg ]; then
      links=$(sx_ns "$w" ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^awgr([0-9]+|-wg)' | tr '\n' ' '); kinds=$(sx_kinds "$w")
      res "$1: sx tunnels in $w: [$links] of the stand's exits: [$kinds]"; seen="$seen$kinds"
      [ "$2" = gone ] && [ -n "$links" ] && bad="$bad tunnels@$w"; case "$links" in *awgr-wg*) bad="$bad probe@$w" ;; esac
    fi
    if [ "$2" != before ]; then
      echo "$rules" | grep -q 19990 && bad="$bad 19990@$w"; [ "$loc" != 0 ] && bad="$bad local-default@$w"; [ "$inp" != 0 ] && bad="$bad INPUT@$w"
      [ "$ports" != 0 ] && bad="$bad ports@$w"
      [ "$2" = gone ] && [ -n "$rules$tabs" ] && bad="$bad rules-or-tables@$w"
    fi
  done
  if [ "$SXK" = wg ] && [ "$2" != gone ]; then   # 1.27.0 — WireGuard ядра (VAR=nokern — amneziawg-go), 1.26.0 — движок AmneziaWG
    case "$2/${VAR:-}/$(echo "$seen" | grep -oE '=(wireguard|amneziawg|tun)' | sort -u | tr -d '\n')" in
      before/nokern/=tun|before/*/=wireguard|was/*/=tun|was/*/=amneziawg) res "$1: sx PASS the tunnels are of the right kind: $seen" ;;
      *) res "$1: FAIL SX-KIND: [$seen]" ;;
    esac
  fi
  nft list ruleset >"$LOGS/nft-all" 2>&1 && res "$1: the system's nft ($(nft --version | awk '{print $2}')) reads everything, c_late lines $(grep -c 'ct reply ip daddr' "$LOGS/nft-all")" || res "$1: FAIL the system's nft: $(tail -c 200 "$LOGS/nft-all")"
  prog=$(pgrep -af 'socksout\.py|hev-socks5-tunnel' | grep -v pgrep | awk '{for (i = 2; i <= NF; i++) if ($i ~ /socksout\.py|hev-socks5-tunnel$/) print $i}' | sed 's,.*/,,' | sort | uniq -c | tr -s ' ' | tr '\n' ';')
  res "$1: sx programs: [$prog] exits: $(api GET state 2>/dev/null | jqp '[(u["name"], (u.get("health") or {}).get("state"), (u.get("health") or {}).get("healthy"), (u.get("traffic") or {}).get("month")) for u in d["upstreams"]]' 2>/dev/null | cut -c1-400)"
  [ "$2" != before ] && case "$prog" in *socksout*) bad="$bad socksout" ;; esac
  [ "$2" = gone ] && case "$prog" in *hev*) bad="$bad hev" ;; esac
  local ri rp; ri=$(iptables -S INPUT 2>/dev/null | grep -c -- '--comment awgr-rexit-'); rp=$(ss -Hlun 2>/dev/null | grep -cE '[:.]51999 '); di=$(iptables -S INPUT 2>/dev/null | grep -cE -- '-i awg[ws]0 ')
  res "$1: mx reverse exit on the host: INPUT=$ri port-listens=$rp; INPUT of awgw0/awgs0=$di"
  if [ "$2" != before ]; then [ "$ri" != 0 ] && bad="$bad rexit-INPUT"; [ "$2" = gone ] && [ "$rp" != 0 ] && bad="$bad rexit-port"; [ "$di" != 0 ] && bad="$bad INPUT-awgws"; fi
  if [ "$2" != before ]; then [ -z "$bad" ] && res "$1: sx PASS nothing of the 1.27.0 road is left" || res "$1: FAIL SX-LEFT:$bad"; fi
}
sx_probe() { # $1 метка: «Проверить» у выхода
  res "$1: sx 'Check' of the exit: $(api POST probe "{\"outbound\": \"up:$(cat "$LOGS/sx-u1")\"}" | jqp 'json.dumps({k: d.get(k) for k in ("ok", "latency_ms", "udp", "error", "warn", "_err")})' | cut -c1-240)"
}
sx_mem() { # $1 метка: память программ панели
  res "$1: sx memory: $(for p in app.main sniproxy.py dnsproxy.py socksout.py hev-socks5-tunnel; do pgrep -f "$p" | while read -r i; do awk -v p="$p" '/^Pss:/ {s = $2} END {if (s) printf "%s=%.1fMB ", p, s / 1024}' "/proc/$i/smaps_rollup" 2>/dev/null; done; done)"
}
sx_upd() { # $1 архив, $2 версия, $3 вид хвостов (before|was): обновление или откат под нагрузкой
  local t0 rc t log url; [ "$1" = rel ] && url="$REL_URL" || url="file://$LOGS/$1.tgz"
  note "sx: update to $1"; base; sx_base; t0=$(date +%s); log="$LOGS/update-$1-$t0.log"
  env PATH="${PATH#/root/wrap:}" AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; tail -n "${SXTAIL:-14}" "$log"; [ -n "${SXTAIL:-}" ] && { echo "== router.log"; tail -n 40 "$DIR/data/router.log"; docker images; docker ps -a; }   # старые системы: python — самой системы
  t=$(wait_panel "$2" 300) && res "sx update to $1: rc=$rc in $(( $(date +%s) - t0 ))s, panel $2 after ${t}s" || res "sx update to $1: FAIL rc=$rc, panel $2 NOT up (now $(ver))"
  t=$(sx_wait 180) && res "sx update to $1: all through the proxy again (${t}s after the panel)" || res "sx update to $1: FAIL not through the proxy in 180s: $(sx_say)"
  t=$(wait_s2 60) && res "sx update to $1: the Direct client works" || res "sx update to $1: FAIL the Direct client does not"
  sleep 15; sx_win "update to $1"; win "update to $1"; sx_left "after $1" "$3"; sx_probe "after $1"; sx_mem "after $1"
}
sx_again() { # $1 метка, $2 с, остальное — что случилось; снова через прокси
  local l=$1 s=$2 t; shift 2; note "sx: $l"; sx_base; "$@"
  t=$(sx_wait "$s") && res "$l: all through the proxy (${t}s)" || res "$l: FAIL not through the proxy in ${s}s: $(sx_say)"
  sleep 6; sx_win "$l"
}
sx_reboot() { if hmode || [ -f "$HOSTCONF" ]; then reboot_host; else reboot_emu; fi; sx_net; local i; for i in usa usb usc usd usr uss; do [ -s "$LOGS/$i.pk" ] && sx_ok "${i}0"; done; [ -s "$LOGS/usr.pk" ] && { sx_nat 10.246.7.0/30; sx_nat 10.246.8.0/30; }; sx_nat 10.246.0.0/30; sx_nat 10.246.1.0/30; sx_nat 10.246.2.0/30; sx_nat 10.246.3.0/30; }
sx_reconf() { # $1 host|container: смена режима тем же установщиком
  local t log="$LOGS/sxmode-$1.log"; note "sx: to $1"; base; sx_base
  if [ "$1" = host ]; then AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$log" 2>&1
  else AWGR_MODE=container AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$log" 2>&1; fi
  res "sx to $1: rc=$? mode now $(envget AWG_MODE)"; hide_secrets "$DIR"; tail -n 10 "$log"; wait_panel 1.27.0 120 >/dev/null
  t=$(sx_wait 180) && res "sx to $1: all through the proxy (${t}s)" || res "sx to $1: FAIL not through the proxy in 180s: $(sx_say)"
  sleep 15; sx_win "to $1"; win "to $1"; sx_left "to $1" before; sx_probe "to $1"
  if [ "$1" = container ]; then   # на хосте от дороги режима хоста — ничего
    local r i l; r=$(ip rule | grep -cE '^(19990|20[0-9]{3}):'); i=$(iptables -S INPUT | grep -c 0x2000/0xffffff00); l=$(ip route show table all | grep -cE 'table 2[0-3][0-9][0-9]( |$)')
    [ "$r$i$l" = 000 ] && res "to container: sx PASS the host is clean" || res "to container: FAIL SX-LEFT on the host: rules=$r INPUT=$i routes=$l"
  fi
}
sx_uninst() { # $1 keep|remove: удаление; после keep сервер работает сам — сайт видит адрес сервера
  local t rc ans; ans=$(rm_answers "$1"); note "sx: uninstall ($1)"; base; sx_base
  # shellcheck disable=SC2059
  printf "$ans" | timeout 900 script -qec "awg-router uninstall" /dev/null >"$LOGS/sx-uninstall.log" 2>&1; rc=$?
  tr -d '\r' <"$LOGS/sx-uninstall.log" | tail -n 14 | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'; res "sx uninstall $1 rc=$rc"
  if [ "$1" = keep ]; then
    for t in $(seq 1 90); do case "$(sx_last usa T)" in "OK $PX") ;; OK*) break ;; esac; sleep 1; done
    sleep 45; res "sx uninstall keep: $(sx_say) (the server's own NAT now)"
    case "$(sx_last usa T)/$(sx_last usa U)" in "OK "*"/OK "*) res "sx uninstall keep: PASS TCP and the same UDP flow work without the panel" ;; *) res "sx uninstall keep: FAIL after 45 s: $(sx_say)" ;; esac
    sx_win "uninstall keep" direct
  else sleep 10; sx_win "uninstall remove"; fi
  sx_left "uninstall $1" gone
}

sx_engine() { # off — выходы WireGuard на движке AmneziaWG (правка кода в контейнере панели), on — как есть
  local a='if pc.plain and self.wg_kernel(t) else' b='if False else' t; [ "$1" = on ] && { t=$a; a=$b; b=$t; }
  docker exec awg-router sed -i "s/return \"wg\" $a/return \"wg\" $b/" /opt/awg-router/app/engine/tunnels.py; docker exec awg-router grep -c "return \"wg\" $b" /opt/awg-router/app/engine/tunnels.py
  docker restart awg-router >/dev/null; sleep 5; wait_panel 1.27.0 120 >/dev/null; sleep 10
  res "engine of WireGuard exits: $1: $(sx_kinds "$(hmode && echo host || echo awg-router-net)")"
}
sx_warp_del() { # устройство WARP — прочь, чем бы проверка ни кончилась; ключи — с диска
  local w="$LOGS/warp" id tok c n; [ -s "$w/wgcf-account.toml" ] || { rm -rf "$w"; return 0; }
  id=$(sed -nE "s/^device_id *= *['\"](.*)['\"].*/\1/p" "$w/wgcf-account.toml"); tok=$(sed -nE "s/^access_token *= *['\"](.*)['\"].*/\1/p" "$w/wgcf-account.toml")
  for n in v0a2158 v0a1922 v0a4005 v0a2158 v0a1922; do c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 -X DELETE "https://api.cloudflareclient.com/$n/reg/$id" -H "Authorization: Bearer $tok" -H 'User-Agent: okhttp/3.12.1' -H 'CF-Client-Version: a-6.3-2158'); case "$c" in 2*) break ;; esac; sleep 5; done
  res "sxwarp: the device at Cloudflare removed: HTTP $c ($n); asked again: HTTP $(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "https://api.cloudflareclient.com/v0a2158/reg/$id" -H "Authorization: Bearer $tok" -H 'User-Agent: okhttp/3.12.1' -H 'CF-Client-Version: a-6.3-2158')"
  case "$c" in 2*) rm -rf "$w" ;; esac
}
sx_warp_see() { # $1 метка, $2 id выхода
  local t p="" where; where=$(hmode && echo host || echo awg-router-net)
  for t in $(seq 1 60); do p=$(ip netns exec usw curl -sk --max-time 6 https://1.1.1.1/cdn-cgi/trace | sed -n 's/^warp=//p'); [ "$p" = on ] && break; sleep 2; done
  [ "$p" = on ] && res "sxwarp: $1: PASS the client's site says warp=on (try $t)" || res "sxwarp: $1: FAIL the client's site says warp=[$p]"
  for t in 1 2 3 4 5; do ip netns exec usw curl -sk -o /dev/null --max-time 8 -w '%{time_total} ' https://1.1.1.1/cdn-cgi/trace; done | sed "s/^/sxwarp $1: seconds per request: /"; echo
  res "sxwarp: $1: 'Check': $(api POST probe "{\"outbound\": \"up:$2\"}" | jqp 'json.dumps({k: d.get(k) for k in ("ok", "latency_ms", "error", "_err")})' | cut -c1-200); health $(api GET state | jqp 'next(((u.get("health") or {}).get("state"), (u.get("health") or {}).get("healthy")) for u in d["upstreams"] if u["name"] == "WARP")'); kinds: $(for t in $(sx_ns "$where" ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^awgr[0-9]+'); do printf '%s=%s ' "$t" "$(sx_ns "$where" ip -d link show "$t" | grep -oE '^ +(wireguard|amneziawg|tun)' | tr -d ' ')"; done)"
}
sx_warp() {
  [ "${WARP_OK:-}" = yes ] || { res "sxwarp: not started: needs the owner's yes"; return 1; }
  local w="$LOGS/warp" u t url rc
  install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_net
  mkdir -p "$w"; chmod 700 "$w"
  url=$(curl -fsSL https://api.github.com/repos/ViRb3/wgcf/releases/latest | jqp 'next(a["browser_download_url"] for a in d["assets"] if a["name"].endswith("linux_amd64"))'); echo "wgcf: ${url##*/}"
  curl -fsSL --retry 3 -o "$w/wgcf" "$url" && chmod +x "$w/wgcf" || { res "sxwarp: no wgcf"; return 1; }
  trap 'sx_warp_del; scrub_logs "$LOGS"' EXIT
  (cd "$w" && ./wgcf register --accept-tos >reg.log 2>&1); rc=$?; (cd "$w" && ./wgcf generate >gen.log 2>&1)
  for t in $(sed -nE "s/^(device_id|access_token|private_key|license_key) *= *['\"](.*)['\"].*/\2/p" "$w/wgcf-account.toml" 2>/dev/null) $(sed -nE 's/^(PrivateKey|Address) *= *//p' "$w/wgcf-profile.conf" 2>/dev/null | tr ',' ' '); do echo "::add-mask::$t"; done
  [ -s "$w/wgcf-profile.conf" ] || { res "sxwarp: FAIL no profile (register rc=$rc)"; return 1; }
  echo "the profile's lines: $(sed -nE 's/^([A-Za-z]+) *=.*/\1/p' "$w/wgcf-profile.conf" | tr '\n' ' ')"
  u=$(api POST upstreams "$(python3 -c 'import json, sys; print(json.dumps({"name": "WARP", "config": open(sys.argv[1]).read(), "fallback": "block"}))' "$w/wgcf-profile.conf")" | jqp 'd["id"]')
  [ -n "$u" ] || { res "sxwarp: FAIL the panel did not take the config"; return 1; }
  sx_cli usw 10.246.6 "{\"outbound\": \"up:$u\", \"rules_mode\": \"custom\", \"rules\": []}" - 1.1.1.1 -
  sx_warp_see "container mode" "$u"
  api PUT "clients/$(sx_q "$(cat "$LOGS/usw.pk")")" '{"outbound": "direct", "rules_mode": "custom", "rules": []}' >/dev/null; sleep 4
  res "sxwarp: the same client sent Direct: warp=$(ip netns exec usw curl -sk --max-time 6 https://1.1.1.1/cdn-cgi/trace | sed -n 's/^warp=//p') (off is right: the test sees the difference)"
  api PUT "clients/$(sx_q "$(cat "$LOGS/usw.pk")")" "{\"outbound\": \"up:$u\", \"rules_mode\": \"custom\", \"rules\": []}" >/dev/null
  AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/sxmode-warp.log" 2>&1; res "sxwarp: to host mode rc=$? mode now $(envget AWG_MODE)"; hide_secrets "$DIR"; wait_panel 1.27.0 120 >/dev/null
  sx_warp_see "host mode" "$u"
  api DELETE "upstreams/$u" | cut -c1-120; sx_warp_del; trap 'scrub_logs "$LOGS"' EXIT
}
sx_cpu() { awk '/^cpu /{print $2+$3+$4+$7+$8}' /proc/stat; }        # занято, тиков по 10 мс
sx_rate() { # $1 метка: закачка в 1 и 8 потоков через выход — Мбит/с и секунд процессора всей машины на гигабайт
  local r n t v b; pkill -f sxprobe.py; sleep 5
  for i in $(seq 1 60); do v=$(ip netns exec usp env HOSTHDR=x.test timeout 8 "$SXH/nt" ttfb 203.0.113.86 1 1 q 2>/dev/null); case "$v" in *'"n": 1'*) break ;; esac; sleep 1; done
  res "$1: rate: ready after $i: $v, nproc $(nproc)"
  for r in 1 2 3; do for n in 1 8; do
    b=$(ip netns exec usp cat /sys/class/net/uspw/statistics/rx_bytes 2>/dev/null); b=$(ip netns exec usp sh -c 'ip -s -j link show uspw' | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["stats64"]["rx"]["bytes"])'); t=$(sx_cpu)
    v=$(ip netns exec usp env HOSTHDR=x.test "$SXH/nt" down 203.0.113.86 "$n" 12 4 2>&1 | tail -1); t=$(( $(sx_cpu) - t ))
    b=$(( $(ip netns exec usp sh -c 'ip -s -j link show uspw' | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["stats64"]["rx"]["bytes"])') - b ))
    res "$1: rate round $r x$n: $v; cpu $(python3 -c "print(round($t / 100 / ($b / 1e9), 2))") s per GB"; sleep 3
  done; done
}
# ------------------------------------------------------------------ проверка Щ, часть 3: выходы трёх видов сразу (SXK=wg — выходы стенда на WireGuard,
# mx_up добавляет выход SOCKS5 и обратный). Резерв обоих — «Блокировать»: любой их пакет у сайта не с адреса $PX — мимо выхода.
mx_proxy() { ip netns exec upx ip addr add 1.1.1.1/32 dev lo 2>/dev/null && nohup ip netns exec upx python3 "$SRC/tests/e2e_servers.py" http chk 1.1.1.1 >/dev/null 2>&1 &      # цель проверки прокси — в его сети: «перезагрузка» стирает дорогу наружу
  pgrep -f "e2e_servers.py socks $PX 1080" >/dev/null || nohup ip netns exec upx python3 "$SRC/tests/e2e_servers.py" socks "$PX" 1080 sxuser sxpass >>"$LOGS/px.log" 2>&1 & sleep 1; }
mx_call() { # сервер B звонит на порт обратного выхода; на тестовом VPS программы wg нет — awg говорит и с туннелем без маскировки
  ip netns exec upx wg set wgx peer "$(cat "$LOGS/wgx.c3.pub")" endpoint 198.51.100.1:51999 persistent-keepalive 5 allowed-ips 10.97.0.4/32 2>/dev/null \
    || ip netns exec upx "${SXBIN:-/usr/local/bin/f2-}awg" set wgx peer "$(cat "$LOGS/wgx.c3.pub")" endpoint 198.51.100.1:51999 persistent-keepalive 5 allowed-ips 10.97.0.4/32 \
    || res "mx: FAIL the stand's server B does not call"; }
mx_dk() { # $1 сколько раз: перезапуск Docker и каждый пакет мимо выхода — целиком
  local n t; for n in $(seq 1 "$1"); do
    python3 "$SRC/audit/shch3/leakcap.py" 75 "$PX" "$S3,$S4,$S5" >"$LOGS/cap-$n.log" 2>&1 & local p=$!
    sleep 1; sx_base; t=$(date +%s.%N); systemctl restart docker; sleep 74; wait "$p"; sx_win "mxdk round $n" | grep -E 'past the exit|LEAK|sxpkt'
    res "mxdk round $n: packets past the exit: $(grep -c '^cap' "$LOGS/cap-$n.log") (site: $(python3 "$SXH/sxwin.py" "$LOGS/sx-usa.log" "$(cut -d' ' -f1 "$LOGS/sx-base")" "$PX" | grep -oE 'T_max_gap=[^ ]*'))"
    awk -v t="$t" '/^cap/ {printf "CAP +%.2f", $2 - t; for (i = 3; i <= NF; i++) printf " %s", $i; print ""}' "$LOGS/cap-$n.log" | head -20; grep '^way' "$LOGS/cap-$n.log" | tail -n 12; grep -vE '^(cap|way)' "$LOGS/cap-$n.log" | head -3; done
}
mx_up() {
  local s=- u; mx_proxy
  [ -n "${MXREV:-}" ] || s=$(api POST upstreams "{\"name\": \"mix-socks\", \"config\": \"socks5://sxuser:sxpass@$PX:1080\", \"fallback\": \"block\"}" | jqp 'd["id"]')
  u=$(api POST upstreams "$(python3 -c 'import json, sys; k, s = sys.argv[1:]; print(json.dumps({"name": "rev", "fallback": "block", "config": f"[Interface]\nPrivateKey = {k}\nAddress = 10.97.0.4/32\nListenPort = 51999\nMTU = 1380\n\n[Peer]\nPublicKey = {s}\nAllowedIPs = 0.0.0.0/0, ::/0\n"}))' "$(cat "$LOGS/wgx.c3")" "$(cat "$LOGS/wgx.s.pub")")" | jqp 'd["id"]')
  res "mx: exits: socks=$s reverse=$u"; echo "$u" >"$LOGS/mx-rev"
  mx_call
  sx_cli usr 10.246.7 "{\"outbound\": \"up:$u\", \"rules_mode\": \"custom\", \"rules\": []}" TLU "$S3" -
  [ -n "${MXREV:-}" ] || sx_cli uss 10.246.8 "{\"outbound\": \"up:$s\", \"rules_mode\": \"custom\", \"rules\": []}" LTU "$S3" -
  mx_see "added" 120; sx_base
}
mx_see() { # $1 метка, $2 с: клиенты SOCKS5 и обратного выхода у сайта — с адреса выхода (TCP и тот же поток UDP); $3 wait — обратный ждёт (1.26.0)
  local c t v
  for c in ${MXREV:+usr} $([ -n "${MXREV:-}" ] || echo uss usr); do
    if [ "$c" = usr ] && [ "${3:-}" = wait ]; then sleep 5; v="$(sx_last usr T)/$(sx_last usr U)"; case "$v" in OK*|*/OK*) res "mx $1: FAIL usr goes somewhere: $v" ;; *) res "mx $1: PASS usr waits: $v" ;; esac; continue; fi
    for t in $(seq 0 "$2"); do [ "$(sx_last $c T)" = "OK $PX" ] && [ "$(sx_last $c U)" = "OK $PX" ] && break; sleep 1; done
    v="$(sx_last $c T)/$(sx_last $c U)"; case "$v" in "OK $PX/OK $PX") res "mx $1: PASS $c through its exit (${t}s)" ;; *) res "mx $1: FAIL $c after $2 s: $v" ;; esac
  done
  for c in uss usr; do res "mx $1: $c: $(python3 "$SXH/sxwin.py" "$LOGS/sx-$c.log" "$(cut -d' ' -f1 "$LOGS/sx-base")" "$PX")"; done
}
mx_ends() { # $1 метка: чистый конец — хвосты и чужое на месте
  local n; n=$(ip rule show | grep -c '^19990:.*lookup 777'); res "$1: a stranger's ip rule 19990 -> table 777: $n of ${MXFOR:-0}"
}
sx_chain() {
  local t p
  [ "${VAR:-}" = nokern ] && wg_hide
  case "$1" in
    sxup)
      ufw_on; install_from_rel; prep 1.26.0 || return 1; sx_up; sx_left "1.26.0" was; sx_probe "1.26.0"; sx_mem "1.26.0"
      sx_upd br 1.27.0 before
      if [ "$SXK" = wg ]; then sx_again "the tunnel of the exit deleted" 60 sx_ns "$(hmode && echo host || echo awg-router-net)" ip link del "$(sx_kinds host | cut -d= -f1)"
        sx_again "the panel killed" 120 eval 'docker kill awg-router >/dev/null; sleep 8; docker start awg-router'
        sx_again "the AmneziaWG server restarted" 120 eval 'if hmode; then systemctl restart awg-quick@awg0; else docker restart amnezia-awg2; fi'
      else sx_again "the program of the exits killed" 60 pkill -9 -f 'python3 .*socksout\.py'; fi
      sx_again "the domain handler killed" 60 pkill -9 -f 'python3 .*sniproxy\.py'
      sx_again "the panel restarted" 120 docker restart awg-router
      [ "$SXK" = wg ] || { p=$(pgrep -f 'python3 .*socksout\.py' | head -1); sx_again "the program hung" 90 kill -STOP "$p"; }
      if hmode; then sx_again "iptables -F INPUT" 90 iptables -F INPUT; else sx_again "the router restarted" 120 docker restart awg-router-net; fi
      sx_base; sx_reboot; t=$(sx_wait 240) && res "sx reboot: all through the proxy (${t}s)" || res "sx reboot: FAIL not through the proxy in 240s: $(sx_say)"; sleep 10; sx_win "reboot"
      sx_upd rel 1.26.0 was
      sx_upd br 1.27.0 before
      sx_uninst keep
      sx_reboot; sleep 40; res "sx after a reboot without the panel: $(sx_say)"; sx_left "uninstall keep, rebooted" gone ;;
    sxrb)     # короче: только обновление, откат, вперёд
      ufw_on; install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before; sx_upd rel 1.26.0 was; sx_upd br 1.27.0 before ;;
    sxwarp) sx_warp ;;      # Cloudflare WARP (С19), только с «да» владельца
    sxtwo) tw_chain ;;      # этап 3.1, часть 6в: обратный выход на двух настоящих панелях (audit/s31n/tw.sh, BMODE)
    sxfall)   # выход упал, резерв — «Напрямую», и вернулся: открытые соединения не молчат (часть 5)
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up
      api PUT "clients/$(sx_q "$(cat "$LOGS/usa.pk")")" "{\"outbound\": \"up:$(cat "$LOGS/sx-u2")\", \"rules_mode\": \"custom\", \"rules\": []}" | cut -c1-100; sleep 20
      res "sxfall: through the second exit: $(sx_say)"; sx_base
      if [ "$SXK" = wg ]; then ip netns exec upx wg set wgx peer "$(cat "$LOGS/wgx.c2.pub")" remove; else pkill -f 'e2e_servers.py socks 198.51.100.2 1081'; fi
      for t in $(seq 1 400); do [ "$(sx_last usa T)" = "OK 203.0.113.1" ] && break; sleep 1; done; res "sxfall: new connections go Direct after ${t}s"
      sx_moved "fell" "OK 203.0.113.1" "NEW 203.0.113.1"; sx_win "sxfall: fell" direct; sx_base; sleep 30; sx_win "sxfall: 30 s on the fallback" direct
      docker logs awg-router 2>&1 | grep -E 'connections of exits|new port|listen-port' | tail -n 6
      if [ "$SXK" = wg ]; then ip netns exec upx wg set wgx peer "$(cat "$LOGS/wgx.c2.pub")" allowed-ips 10.97.0.3/32; else nohup ip netns exec upx python3 "$SRC/tests/e2e_servers.py" socks "$PX" 1081 >>"$LOGS/px.log" 2>&1 & fi
      for t in $(seq 1 400); do [ "$(sx_last usa T)" = "OK $PX" ] && break; sleep 1; done; res "sxfall: the exit is back, new connections use it after ${t}s"
      sx_moved "came back" "OK $PX" "NEW $PX"; sx_win "sxfall: came back" direct; sx_base; sleep 30; sx_win "sxfall: 30 s on the exit again"
      docker logs awg-router 2>&1 | grep -E 'connections of exits' | tail -n 6
      grep -E ' [LU] ' "$LOGS/sx-usa.log" | tail -n 14 ;;
    sxrate)   # скорость и процессор выхода: 1.26.0 и ветка, та же машина
      install_from_rel; prep 1.26.0 || return 1; sx_up
      ip netns exec usite ip addr add 203.0.113.86/24 dev usite1; chmod 755 "$SXH/nt"; nohup ip netns exec usite "$SXH/nt" site 203.0.113.86 >/dev/null 2>&1 &
      hmode && sx_nat 10.8.0.0/16 -d 203.0.113.86
      sx_cli usp 10.246.4 "{\"outbound\": \"up:$(cat "$LOGS/sx-u1")\", \"rules_mode\": \"custom\", \"rules\": []}" - 203.0.113.86 -
      sx_rate 1.26.0; sx_upd br 1.27.0 before; sx_rate 1.27.0; sx_engine off; sx_rate "1.27.0 on the AmneziaWG engine"; sx_engine on; sx_rate "1.27.0 again" ;;
    sxnowg)   # WireGuard выключен: от 1.27.0 на хосте — только дорога выхода SOCKS5 (has_1270 видит её одну)
      ufw_on; install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before; api PUT server '{"wg": {"on": false}}' | cut -c1-100; sleep 25
      res "sxnowg: WireGuard off: unit $([ -f "$WGUNIT" ] && echo file || echo none), awg-off $([ -f "$DIR/data/awg-off.json" ] && echo yes || echo no)"
      sx_upd rel 1.26.0 was ;;
    sxmode)
      ufw_on; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; sx_left "new install" before
      if [ "$MODE" = host ]; then sx_reconf container; sx_reconf host; else sx_reconf host; sx_reconf container; fi ;;
    sxrm)
      ufw_on; sx_snap pre; rm_snap pre; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; rm_snap inst; sx_uninst remove; rm_snap after; rm_cmp "remove everything" after
      sx_snap after; diff "$LOGS/sx-snap-pre" "$LOGS/sx-snap-after" && res "sxrm: PASS rules, routes and iptables as before the panel" || res "sxrm: FAIL SX-LEFT (the difference above)" ;;
    sxrmup)   # обновились с 1.26.0 и удаляют всё: кто и какой дорогой идёт мимо, пока панель уходит (sxsniff.py)
      ufw_on; install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before
      nohup python3 "$SXH/sxsniff.py" 60 "$PX" "$S3,$S4,$S5,$S6" >"$LOGS/sx-sniff.log" 2>&1 & p=$!
      sleep 3; sx_uninst remove; wait "$p"; sed 's/^/sniff /' "$LOGS/sx-sniff.log" | cut -c1-900 ;;
    sxmodeup) # обновились с 1.26.0 (страж встал на работающий контейнер, у которого и свой NAT) и переходят в другой режим и назад
      ufw_on; install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before
      for m in $([ "$MODE" = host ] && echo container host || echo host container); do
        nohup python3 "$SXH/sxsniff.py" 90 "$PX" "$S3,$S4,$S5,$S6" >"$LOGS/sx-sniff.log" 2>&1 & p=$!
        sleep 3; sx_reconf "$m"; wait "$p"; sed "s/^/sniff $m /" "$LOGS/sx-sniff.log" | cut -c1-900
      done ;;
    sxstop)   # «Когда панель останавливают → Вернуть всё напрямую»: остановка и запуск под живыми соединениями
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; api PUT settings '{"on_stop": "restore"}' | cut -c1-120; sleep 2
      note "sx: the panel stopped with 'Send everything direct'"; sx_base; docker stop awg-router >/dev/null; sleep 60
      res "sxstop: stopped 60 s ago: $(sx_say)"
      case "$(sx_last usa T)/$(sx_last usa U)" in "OK $PX"*|*"/OK $PX") res "sxstop: FAIL still through the proxy" ;; "OK 203.0.113.1"*"/OK 203.0.113.1"*) res "sxstop: PASS TCP and the same UDP flow go direct" ;; *) res "sxstop: FAIL after 60 s: $(sx_say)" ;; esac
      sx_win "sxstop: stopped" direct; sx_left "sxstop: stopped" gone
      sx_base; docker start awg-router >/dev/null; t=$(sx_wait 120) && res "sxstop: started: all through the proxy (${t}s)" || res "sxstop: FAIL not through the proxy: $(sx_say)"
      sx_win "sxstop: started, until its rules" direct; sx_base; sleep 30; sx_win "sxstop: started, with its rules"; sx_left "sxstop: started" before ;;
    sxbad)
      ufw_on; install_from_rel; prep 1.26.0 || return 1; sx_up; note "the new panel does not start"; sx_base
      AWGR_SRC_URL="file://$LOGS/late.tgz" timeout 2400 awg-router update </dev/null >"$LOGS/bad.log" 2>&1; res "sxbad: rc=$?"; tail -n 12 "$LOGS/bad.log"; hide_secrets "$DIR"
      t=$(wait_panel 1.26.0 300) && res "sxbad: 1.26.0 is back (${t}s)" || res "sxbad: FAIL 1.26.0 is not back ($(ver))"
      t=$(sx_wait 180) && res "sxbad: all through the proxy (${t}s)" || res "sxbad: FAIL not through the proxy: $(sx_say)"; sleep 10; sx_win "sxbad"; sx_left "sxbad" was
      sx_upd br 1.27.0 before ;;
    sxrev)    # проверка Щ, 1.12: обратный выход (резерв «Напрямую») и откат на 1.26.0 — его клиенты ждут, а не идут мимо; вперёд — снова через него
      ufw_on; install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before
      u=$(api POST upstreams "$(python3 -c 'import json, sys; k, s = sys.argv[1:]; print(json.dumps({"name": "rev", "fallback": "direct", "config": f"[Interface]\nPrivateKey = {k}\nAddress = 10.97.0.4/32\nListenPort = 51999\nMTU = 1380\n\n[Peer]\nPublicKey = {s}\nAllowedIPs = 0.0.0.0/0, ::/0\n"}))' "$(cat "$LOGS/wgx.c3")" "$(cat "$LOGS/wgx.s.pub")")" | jqp 'd["id"]')
      res "sxrev: the reverse exit: $u"
      ip netns exec upx wg set wgx peer "$(cat "$LOGS/wgx.c3.pub")" endpoint 198.51.100.1:51999 persistent-keepalive 5 allowed-ips 10.97.0.4/32
      sx_cli usr 10.246.7 "{\"outbound\": \"up:$u\", \"rules_mode\": \"custom\", \"rules\": []}" TLU "$S3" -
      rv() { local t; for t in $(seq 1 "$2"); do [ "$(sx_last usr T)" = "OK $PX" ] && [ "$(sx_last usr U)" = "OK $PX" ] && break; sleep 1; done
        case "$(sx_last usr T)/$(sx_last usr U)" in "OK $PX"*/"OK $PX"*) res "sxrev: $1: PASS through the reverse exit (${t}s)" ;; *) res "sxrev: $1: FAIL: T=[$(sx_last usr T)] U=[$(sx_last usr U)]" ;; esac; }
      rvs() { res "$1: rev in the panel: $(api GET state 2>/dev/null | jqp '[(u["name"], u.get("fallback"), (u.get("health") or {}).get("state")) for u in d["upstreams"]]' | cut -c1-300); INPUT: $(iptables -S INPUT | grep -c awgr-rexit); on disk: $(python3 -c 'import json; print([(u["name"], u["fallback"], [x for x in u["config"].splitlines() if x.startswith(("Endpoint", "ListenPort"))]) for u in json.load(open("/opt/awg-router/data/state.json"))["upstreams"] if u["name"] == "rev"])' 2>&1 | tail -1 | cut -c1-200)"; }
      rv "1.27.0" 120; rvs "1.27.0"; t0=$(date +%s.%N); sx_base
      sx_upd rel 1.26.0 was; rvs "1.26.0"
      res "sxrev: on 1.26.0: $(python3 "$SXH/sxwin.py" "$LOGS/sx-usr.log" "$t0" "$PX")"
      case "$(sx_last usr T)/$(sx_last usr U)" in OK*|*/OK*) res "sxrev: 1.26.0: FAIL the client of the reverse exit goes somewhere: $(sx_last usr T) $(sx_last usr U)" ;; *) res "sxrev: 1.26.0: PASS he waits: $(sx_last usr T)" ;; esac
      sleep 200; sx_win "sxrev: 1.26.0, 200 s more (its exit is long 'down')"; res "sxrev: 1.26.0 later: T=[$(sx_last usr T)] U=[$(sx_last usr U)]"
      t0=$(date +%s.%N); sx_upd br 1.27.0 before; rv "1.27.0 again" 150; rvs "1.27.0 again"
      res "sxrev: forward: $(python3 "$SXH/sxwin.py" "$LOGS/sx-usr.log" "$t0" "$PX")" ;;
    sxoff)    # проверка Щ, 1.14: Docker остановлен и запущен снова, выходы под нагрузкой
      ufw_on; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; docker version --format 'docker {{.Server.Version}}'
      sx_again "Docker stopped for 40 s and started" 240 eval 'systemctl stop docker.socket docker; sleep 40; systemctl start docker'
      sx_again "Docker restarted" 240 systemctl restart docker
      sx_again "the panel stopped, Docker restarted, the panel started" 240 eval 'docker stop awg-router >/dev/null; systemctl restart docker; sleep 8; docker start awg-router' ;;
    mxup)     # проверка Щ, 3.01, 3.07: три вида выходов; 1.26.0 → 1.27.0 (VAR=clean — сразу 1.27.0) → откат → вперёд → перезагрузка → удаление «оставить»
      ufw_on
      if [ "${VAR:-}" = clean ]; then install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; else install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before; fi
      mx_up; sx_left "1.27.0" before
      sx_upd rel 1.26.0 was; mx_see "1.26.0" 90 wait
      sx_upd br 1.27.0 before; mx_see "1.27.0 again" 150
      sx_base; sx_reboot; t=$(sx_wait 240) && res "mx reboot: all through the exits (${t}s)" || res "mx reboot: FAIL: $(sx_say)"; mx_proxy; mx_see "reboot" 150; sx_win "mx reboot"
      sx_uninst keep ;;
    mxmode)   # 3.03: режим туда и обратно, обратный выход под звонком
      ufw_on; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; mx_up
      for m in $([ "$MODE" = host ] && echo container host || echo host container); do sx_reconf "$m"; mx_see "to $m" 150; res "to $m: INPUT now: $(iptables -S INPUT | grep -E 'awgr-rexit|awg[ws]0|0x2000' | tr '\n' ';')"; done ;;
    mxmode3)  # 3.03: ICMP мимо выхода при переходе «контейнер → хост» — сколько раз из трёх и какие
      ufw_on; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; mx_up
      for m in host container host container host; do sx_reconf "$m"; mx_see "to $m" 150
        [ "$m" = host ] && { journalctl -k --no-pager -o short-unix --since "-3min" 2>/dev/null | grep SXLEAK | grep ICMP | sed -E 's/MAC=[0-9a-f:]+//' | tail -n 4 | cut -c1-330
          docker logs --timestamps awg-router 2>&1 | grep -E 'tunnel_up|rules_applied|rules before|connections of|sniproxy|DNS' | cut -c12-160 | head -n 14; }; done ;;
    mxstop)   # 3.04: «Вернуть всё напрямую»
      ufw_on; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; mx_up; api PUT settings '{"on_stop": "restore"}' | cut -c1-120; sleep 2
      if [ "${VAR:-}" = many ]; then      # одно ядро, десятки тысяч записей conntrack через выходы: успевает ли панель за 10 с Docker
        for c in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 0 >"$c"; done
        for c in usa uss usr; do ip netns exec $c python3 -c '
import socket, sys
s3 = sys.argv[1]
for a in range(20000):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 20000 + a)); s.sendto(b"x", (s3, 7300)); s.close()
' "$S3"; done
        res "mxstop: cpus $(nproc), conntrack records: $(sx_ns "$(hmode && echo host || echo awg-router-net)" sh -c 'cat /proc/sys/net/netfilter/nf_conntrack_count') of $(cat /proc/sys/net/netfilter/nf_conntrack_max)"
      fi
      note "mx: stopped with 'Send everything direct'"; sx_base; t=$(date +%s.%N); docker stop awg-router >/dev/null; res "mxstop: docker stop took $(python3 -c "import time; print(round(time.time() - $t, 1))")s, exit code $(docker inspect -f '{{.State.ExitCode}}' awg-router) (137 - killed before the end)"; sleep 60
      for c in uss usr; do case "$(sx_last $c T)/$(sx_last $c U)" in "OK 203.0.113.1"*"/OK 203.0.113.1"*) res "mxstop: PASS $c: TCP and the same UDP flow go direct" ;; *) res "mxstop: FAIL $c: $(sx_last $c T)/$(sx_last $c U)" ;; esac; done
      sx_left "mxstop: stopped" gone; docker start awg-router >/dev/null; mx_see "started" 150
      if [ "${VAR:-}" = many ]; then
        docker logs --timestamps awg-router 2>&1 | grep -E 'Stopping|Stopped' | tail -2 | cut -c1-80; res "mxstop: the site from the exit's proxy itself: $(ip netns exec upx ss -Htan 2>/dev/null | awk '{n[$1]++} END {for (k in n) printf "%s=%d ", k, n[k]}'); threads of the proxy $(for p in $(pgrep -f "e2e_servers.py socks $PX 1080"); do awk '/^Threads/{printf "%s ", $2}' /proc/$p/status; done); log: $(tail -n 2 "$LOGS/px.log" | tr '\n' ' ' | cut -c1-200)"
        res "mxstop: a plain request through that proxy from the host: $(timeout 12 curl -s -o /dev/null -w '%{http_code} %{time_total}' --socks5-hostname "sxuser:sxpass@$PX:1080" "http://$S3:8088/" 2>&1)"
        pkill -f "e2e_servers.py socks $PX 1080"; sleep 1; mx_proxy; mx_see "the proxy started anew" 150; fi
      sx_base; sleep 30; sx_win "mxstop: started" ;;
    mxrm)     # 3.02: «убрать всё»; VAR=noimage — без образа панели
      ufw_on; sx_snap pre; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; mx_up
      if [ "${VAR:-}" = noimage ]; then docker stop awg-router >/dev/null; docker image rm -f awg-router:latest; res "mxrm: no panel image"; fi
      sx_uninst remove; sx_snap after; diff "$LOGS/sx-snap-pre" "$LOGS/sx-snap-after" && res "mxrm: PASS rules, routes and iptables as before the panel" || res "mxrm: FAIL SX-LEFT (the difference above)" ;;
    mxbad)    # 3.05: 1.27.0 с тремя видами → 1.26.0 → «поздняя» 1.27.0 падает; её app.leave (VAR=badleave, образ latebad) — тоже
      ufw_on; install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before; mx_up; sx_upd rel 1.26.0 was
      note "mx: the new panel does not start"; sx_base
      AWGR_SRC_URL="file://$LOGS/late.tgz" timeout 2400 awg-router update </dev/null >"$LOGS/bad.log" 2>&1; res "mxbad: rc=$?"; tail -n 14 "$LOGS/bad.log"; hide_secrets "$DIR"
      t=$(wait_panel 1.26.0 300) && res "mxbad: 1.26.0 is back (${t}s)" || res "mxbad: FAIL 1.26.0 is not back ($(ver))"
      t=$(sx_wait 180) && res "mxbad: through the exits (${t}s)" || res "mxbad: FAIL: $(sx_say)"; mx_see "bad" 90 wait; sx_win "mxbad"; sx_left "mxbad" was
      sx_upd br 1.27.0 before; mx_see "after bad" 150 ;;
    mxbad27)  # 3.05: прежняя — тоже 1.27.0: «поздняя» новая панель падает, 1.27.0 возвращается, выходы трёх видов — с ней
      ufw_on; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; mx_up; sx_base; w0=$(docker inspect -f '{{.Image}}' awg-router)
      AWGR_SRC_URL="file://$LOGS/late.tgz" timeout 2400 awg-router update </dev/null >"$LOGS/bad.log" 2>&1; res "mxbad27: rc=$?"; tail -n 14 "$LOGS/bad.log"; hide_secrets "$DIR"
      t=$(wait_panel 1.27.0 300) && res "mxbad27: the panel works (${t}s), the image is $([ "$(docker inspect -f '{{.Image}}' awg-router)" = "$w0" ] && echo "the previous one" || echo "FAIL not the previous one")" || res "mxbad27: FAIL no panel ($(ver))"
      t=$(sx_wait 180) && res "mxbad27: through the exits (${t}s)" || res "mxbad27: FAIL: $(sx_say)"; mx_see "bad27" 150; sx_win "mxbad27"; sx_left "mxbad27" before ;;
    mxcut)    # 3.05б: откат с тремя видами выходов оборван на шаге CUT, «перезагрузка», та же команда
      ufw_on; install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before; mx_up
      sx_base; cutrun "${CUT:-r5}" rel 1.26.0; sx_net; mx_proxy; for p in usa usb usc usd usr uss; do sx_ok "${p}0"; done
      t=$(sx_wait 180) && res "mxcut ${CUT:-r5}: through the exits (${t}s)" || res "mxcut ${CUT:-r5}: FAIL: $(sx_say)"; mx_see "cut ${CUT:-r5}" 90 wait; sx_win "mxcut ${CUT:-r5}"; sx_left "mxcut ${CUT:-r5}" was ;;
    mxcutun)  # 3.05б: удаление («оставить сервер») с тремя видами выходов оборвано на шаге CUT, 150 с без перезагрузки, «перезагрузка», та же команда
      ufw_on; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; mx_up; sx_base
      cutun "${CUT:-o:app.uninstall}"; sx_net; for p in usa usb usc usd usr uss; do sx_ok "${p}0"; done; sleep 40
      res "mxcutun ${CUT:-}: at the end: $(sx_say); uss $(sx_last uss T)/$(sx_last uss U); usr $(sx_last usr T)/$(sx_last usr U)"; sx_left "mxcutun ${CUT:-}" gone ;;
    mxrest)   # проверка Щ, 3.10: перезапуски панели, маршрутизатора, Docker и обновление 1.27.0 → 1.27.0 (другой образ): через сколько снова обратный выход, кто держит его порт
      ufw_on; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; mx_up
      nohup python3 "$SRC/audit/shch3/pwatch.py" 51999 3000 >"$LOGS/pw.log" 2>&1 &
      rs() { local l=$1 t0; shift; sleep 25; note "mxrest: $l"; sx_base; t0=$(date +%s.%N); "$@"; sleep 6; mx_see "$l" 300
        res "$l: usa: $(python3 "$SXH/sxwin.py" "$LOGS/sx-usa.log" "$(cut -d' ' -f1 "$LOGS/sx-base")" "$PX")"; sx_win "$l" | grep -E 'past the exit|LEAK'
        awk -v t="$t0" '$2 >= t - 1 {printf "PW +%.1f %s\n", $2 - t, substr($0, index($0, "port="))}' "$LOGS/pw.log" | head -30
        docker logs --since 6m --timestamps awg-router 2>&1 | grep -iE 'reverse|«rev»|\brev\b|51999|port_busy|upstream_error' | tail -n 8; }
      rs "the panel restarted" docker restart awg-router
      [ "$MODE" = host ] || rs "the router restarted" docker restart awg-router-net
      rs "Docker restarted" systemctl restart docker
      rs "updated to another image of 1.27.0" eval 'AWGR_SRC_URL="file://$LOGS/brx.tgz" timeout 2400 awg-router update </dev/null >"$LOGS/upx.log" 2>&1; tail -n 3 "$LOGS/upx.log"'
      rs "Docker restarted again" systemctl restart docker ;;
    mxorph)   # 3.10: почему порт обратного выхода занят ~105 с после перезапуска маршрутизатора: осиротевшие TCP программ панели держат старую сеть?
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; mx_up
      nohup python3 "$SRC/audit/shch3/pwatch.py" 51999 3000 >"$LOGS/pw.log" 2>&1 &
      ro() { local l=$1 t0; sleep 25; note "mxorph: $l"; res "$l: TCP in the router before: $(in_ns awg-router-net ss -Htanp | awk '{print $1}' | sort | uniq -c | tr -s ' ' | tr '\n' ';') programs: $(in_ns awg-router-net ss -Htanp | grep -oE '"[a-z0-9_.-]+",pid' | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
        shift; "$@"; sx_base; t0=$(date +%s.%N); docker restart awg-router-net >/dev/null; mx_see "$l" 200
        awk -v t="$t0" '$2 >= t - 1 {printf "PW +%.1f %s %s\n", $2 - t, $3, $4}' "$LOGS/pw.log" | head -8; }
      ro "as it is" true
      ro "tcp_orphan_retries=1 in the router" in_ns awg-router-net sysctl -w net.ipv4.tcp_orphan_retries=1
      ro "the reverse tunnel deleted right before" eval 'in_ns awg-router-net ip link del "$(in_ns awg-router-net ip -o link | grep -oE "awgr5" | head -1)"'
      ro "as it is again" true
      pkill -f sxprobe.py; sleep 150; for s in "usr 7 TLU" "usa 0 TLUB"; do set -- $s; sx_cli "$1" "10.246.$2" "{}" "$3" "$S3" -; done; sleep 5; sx_base
      res "only the clients of WireGuard exits are left (nothing goes through the panel's programs)"; docker restart awg-router-net >/dev/null; t0=$(date +%s); for t in $(seq 1 200); do [ "$(sx_last usr T)" = "OK $PX" ] && [ "$t" -gt 4 ] && break; sleep 1; done; res "without connections of the programs: usr again after ${t}s: $(sx_last usr T)"; tail -n 4 "$LOGS/pw.log" | cut -c1-90 ;;
    mxhold)   # 3.10: что остаётся в старой сети маршрутизатора после его перезапуска: держим её сами и смотрим сокеты в ней
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; mx_up
      ho() { local l=$1 s; sleep 25; note "mxhold: $l"; touch /run/nsold; mount --bind "/proc/$(docker inspect -f '{{.State.Pid}}' awg-router-net)/ns/net" /run/nsold
        nsenter --net=/run/nsold ss -Htanpo state all 2>/dev/null | grep -v TIME-WAIT | tr -s ' ' | cut -c1-170 | sed 's/^/before: /'
        shift; "$@"; for s in 3 15 30 60 90 110 130; do while [ $(( $(date +%s) - T0 )) -lt "$s" ]; do sleep 0.5; done
          echo "+${s}s TCP: $(nsenter --net=/run/nsold ss -Htan | awk '{print $1}' | sort | uniq -c | tr -s ' ' | tr '\n' ';') UDP: $(nsenter --net=/run/nsold ss -Huanp | wc -l)"
          nsenter --net=/run/nsold ss -Htanpoe 2>/dev/null | grep -v TIME-WAIT | tr -s ' ' | cut -c1-200 | head -8 | sed "s/^/   /"; done
        umount /run/nsold; sleep 3; res "$l: the port after the old network is let go: $(ss -Huan 'sport = :51999' | wc -l) sockets"; mx_see "$l" 200; }
      docker restart awg-router >/dev/null; sleep 20
      ho "the router restarted" eval 'T0=$(date +%s); docker restart awg-router-net >/dev/null'
      ho "Docker restarted" eval 'T0=$(date +%s); systemctl restart docker' ;;
    mxdk)     # 3.11: перезапуск Docker в режиме контейнера после обновления с 1.26.0; VAR=one — на одном ядре
      if [ "${VAR:-}" = one ]; then for c in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 0 >"$c"; done; res "mxdk: cpus online: $(nproc)"; fi
      install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before; mx_up; sleep 10; mx_dk 8 ;;
    mxflush)  # 3.01б: от 1.27.0 на хосте — один обратный выход, а его правило INPUT стёрто (ufw reload, iptables -F) в миг отката: has_1270 его не видит
      install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before; api PUT server '{"wg": {"on": false}}' | cut -c1-100; MXREV=1; mx_up
      systemctl disable --now "$(basename "$WGUNIT")" >/dev/null 2>&1; rm -f "$WGUNIT"; systemctl daemon-reload; sleep 25      # как с чистой установки: WireGuard не включали ни разу
      res "mxflush: before: INPUT $(iptables -S INPUT | grep -c awgr-rexit), 19990 $(ip rule | grep -c '^19990:'), unit $([ -f "$WGUNIT" ] && echo file || echo none), awg-off $([ -f "$DIR/data/awg-off.json" ] && echo yes || echo no), tunnels [$(ip -o link show type wireguard | awk -F': ' '{print $2}' | tr '\n' ' ')]"
      ( while :; do for x in iptables ip6tables; do $x -S INPUT 2>/dev/null | grep awgr-rexit | sed 's/^-A /-D /' | while read -r r; do $x $r 2>/dev/null; done; done; sleep .05; done ) & fl=$!
      sx_upd rel 1.26.0 was; kill "$fl"; grep -E 'Taking what|does.t know' "$LOGS"/*rel*.log | head -3; mx_see "1.26.0 after the rollback, its INPUT rule gone" 60 wait
      res "mxflush: after: port 51999 listens $(ss -lunH 'sport = :51999' | wc -l), tunnels wg [$(ip -o link show type wireguard | awk -F': ' '{print $2}' | tr '\n' ' ')], all awgr* [$(ip -o link | grep -oE 'awgr[0-9]+' | tr '\n' ' ')]" ;;
    mxldk)    # 3.11: «Вернуть всё напрямую», запуск, перезапуск Docker (на VPS — два пакета мимо выхода): что это за пакеты; VAR=noharm — без остановки
      install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before; mx_up
      for n in 1 2 3; do
        api PUT settings '{"on_stop": "restore"}' | cut -c1-60; sleep 3; docker stop awg-router >/dev/null; sleep 45; docker start awg-router >/dev/null; mx_see "started again $n" 150; api PUT settings '{"on_stop": "keep"}' | cut -c1-60; sleep 25
        mx_dk 1; done; true ;;
    mxfor)    # 3.09: чужое ip rule с приоритетом 19990: работают ли при нём выходы SOCKS5, на месте ли оно после работы, отката и удаления. VAR=control — без него
      mxd() { res "$1: the panel says of its exits: $(api GET state 2>/dev/null | jqp '[(u["name"], (u.get("health") or {}).get("state"), (u.get("health") or {}).get("healthy"), str((u.get("health") or {}).get("error"))[:80]) for u in d["upstreams"]]' | cut -c1-500)"; res "$1: rules now: $(ip rule show | grep -E '^(19990|2000[0-9]):' | tr -s '\t ' ' ' | tr '\n' ';') exit tables: $(for x in 2004 2005; do ip route show table $x | tr -s ' ' | tr '\n' ','; echo -n ' | '; done)"; docker logs --since 40s awg-router 2>&1 | grep -iE 'ip |rule|prefix|batch' | tail -n 5; }
      ufw_on; install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; ip route add 192.0.2.0/24 dev lo table 777; MXFOR=1
      printf 'rule del priority 19990 to None/32\nrule add from 192.0.2.9 lookup 777 priority 29990\n' >/tmp/b1; ip -force -batch /tmp/b1; res "mxfor: iproute2 $(ip -V | grep -oE '[0-9.]+$'): a wrong prefix in a batch with -force: rc=$?, the next command $(ip rule show | grep -q '^29990:' && echo done || echo NOT done)"; ip rule del priority 29990 2>/dev/null
      in_ip=$(docker exec awg-router ip -V 2>&1); docker exec -i awg-router ip -force -batch - </tmp/b1 >/dev/null 2>&1; res "mxfor: the same in the panel's image ($in_ip): the next command $(ip rule show | grep -q '^29990:' && echo done || echo NOT done)"; ip rule del priority 29990 2>/dev/null
      [ "${VAR:-}" = control ] || ip rule add from 192.0.2.7 lookup 777 priority 19990
      sx_up; mx_up; mx_ends "with the exits"; mxd "with it"
      if [ "${VAR:-}" != control ]; then
        ip rule del from 192.0.2.7 priority 19990; mx_see "the stranger's rule removed" 90; mxd "without it"
        ip rule add from 192.0.2.7 lookup 777 priority 19990; sleep 30; mx_see "the stranger's rule added to working exits" 30; mxd "added later"
        ip rule del from 192.0.2.7 priority 19990; ip rule add to 192.0.2.128/25 lookup 777 priority 19990; sleep 40; mx_ends "a stranger's rule with 'to', 40 s later"; mx_see "a stranger's rule with 'to'" 30
        ip rule add from 192.0.2.7 lookup 777 priority 19990
      fi
      sx_upd rel 1.26.0 was; mx_ends "after the rollback" ;;
    mxkill)   # Щ3.06, «не проверено»: dockerd убит при обратном выходе; панель потом поднимают руками (Щ1.04)
      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; sx_up; mx_up; sx_base; p=$(systemctl show docker -p MainPID --value); kill -9 "$p"; sleep 3
      for t in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 1; done; res "mxkill: Docker answers again (${t}s); containers: $(docker ps --format '{{.Names}}' | tr '\n' ' ')"
      mx_see "dockerd killed, the panel as Docker left it" 60; sx_win "mxkill: before the panel" | grep -E 'past|LEAK|sxpkt'
      docker start awg-router >/dev/null; mx_see "dockerd killed, docker start awg-router" 200; sx_win "mxkill" | grep -E 'usa|past|LEAK|sxpkt' ;;
    sxkill)   # проверка Щ, 1.14: dockerd убит (нехватка памяти, сбой) и поднят systemd — кто из контейнеров вернулся; VAR=old — выпуск 1.26.0
      ufw_on; if [ "${VAR:-}" = old ]; then install_from_rel; prep 1.26.0 || return 1; else install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; fi; sx_up
      # посторонние контейнеры для сравнения: сразу выходит по TERM, выходит через 6 с, TERM не слышит
      for m in unless-stopped always; do
        docker run -d --name "ctl-fast-$m" --restart "$m" alpine:3.22 sh -c 'trap "exit 0" TERM; while :; do sleep 0.2; done' >/dev/null
        docker run -d --name "ctl-slow-$m" --restart "$m" alpine:3.22 sh -c 'trap "sleep 6; exit 0" TERM; while :; do sleep 0.2; done' >/dev/null
        docker run -d --name "ctl-deaf-$m" --restart "$m" alpine:3.22 sh -c 'trap "" TERM; while :; do sleep 0.2; done' >/dev/null
      done
      see() { docker ps -a --format '{{.Names}}' | sort | while read -r n; do res "$1: $(docker inspect -f '{{.Name}} policy={{.HostConfig.RestartPolicy.Name}} running={{.State.Running}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} started={{.State.StartedAt}} finished={{.State.FinishedAt}} restarts={{.RestartCount}}' "$n")"; done; }
      see "before"; docker version --format 'docker {{.Server.Version}}'; systemctl show docker -p Restart -p RestartUSec -p KillMode
      for i in 1 2; do
        note "sx: dockerd killed, round $i"; sx_base; t0=$(date +%s); p=$(systemctl show docker -p MainPID --value); kill -9 "$p"
        for t in $(seq 1 60); do sleep 1; [ "$(systemctl show docker -p MainPID --value)" != "$p" ] && docker info >/dev/null 2>&1 && break; done
        res "sxkill $i: Docker answers again after ${t}s (systemd did it: pid $p -> $(systemctl show docker -p MainPID --value))"
        t=$(sx_wait 150) && res "sxkill $i: PASS all through the proxy after $(( $(date +%s) - t0 ))s" || res "sxkill $i: FAIL not through the proxy in 150s: $(sx_say)"
        sx_win "sxkill $i"; see "after kill $i"
        journalctl -u docker --no-pager --since "@$t0" | cut -c1-330 | grep -vE 'level=debug' | tail -n 45
        docker logs --since "$t0" awg-router 2>&1 | tail -n 15
        res "sxkill $i: a plain restart of Docker heals it?"; systemctl restart docker; t=$(sx_wait 60) && res "sxkill $i: yes (${t}s)" || { res "sxkill $i: no"; docker start awg-router; t=$(sx_wait 90) && res "sxkill $i: 'docker start awg-router' does (${t}s)" || res "sxkill $i: FAIL and not by docker start either"; }
        see "healed $i"
      done ;;
    sxcut)
      ufw_on; install_from_rel; prep 1.26.0 || return 1; sx_up; sx_upd br 1.27.0 before
      sx_base; cutrun "${CUT:-r5}" rel 1.26.0; sx_net; for p in usa usb usc usd; do sx_ok "${p}0"; done
      t=$(sx_wait 180) && res "sxcut ${CUT:-r5}: all through the proxy (${t}s)" || res "sxcut ${CUT:-r5}: FAIL not through the proxy: $(sx_say)"; sleep 10; sx_win "sxcut ${CUT:-r5}"; sx_left "sxcut ${CUT:-r5}" was ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
sx_snap() { { ip rule; ip route show table all | grep -vE 'usite|uc[01]|us[abcdrs][01]|px[01]|docker|cache|fe80|ff00|^broadcast|^multicast'; iptables -S INPUT; } 2>/dev/null | grep -vE 'awgr-|px0|ufw|f2b|DOCKER|linkdown|expires' | sed 's/ proto [a-z]*//' | sort >"$LOGS/sx-snap-$1"; }
# shellcheck source=/dev/null
. "$SRC/audit/s31n/tw.sh"   # этап 3.1, часть 6в: две панели
