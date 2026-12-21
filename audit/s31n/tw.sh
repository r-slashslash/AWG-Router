# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд этапа 3.1, часть 6в: обратный выход на двух настоящих панелях (ветка audit-tmp-31i-st; подключается из
# audit/s31h/sx.sh, цепочка sxtwo; задания «where: two» в audit/s31h/jobs.json). Удалить с веткой audit-tmp-31i-st.
# Панель A — настоящий установщик на машине GitHub (MODE own|host), панель B — настоящий установщик в контейнере LXD на той же машине
# (BMODE own|host; audit/m6/lxc.sh с LXNET=two: мост lxdbr0 — 192.168.199.0/24, к сетям стенда без подмены адреса, имя
# panel-a.test отвечает DNS моста — dnsmasq LXD). Обе панели — 1.26.0 из выпуска, потом ветка.
# B звонит A: у B клиенты «panel-a» (AmneziaWG) и «panel-a-wg» (WireGuard) с dial = panel-a.test:<порт>; их конфиги — обратные
# выходы rev-awg и rev-wg на A. На B «panel-a» идёт «Напрямую» (сайт видит адрес B), «panel-a-wg» — через выход B b-exit (сервер
# WireGuard стенда в сети upx: сайт видит PX).
# Клиенты A (amneziawg-go, каждый в своей сети; sxprobe.py):
#   ura — «По умолчанию» rev-awg (резерв «Блокировать»): S7 — новые TCP, долгое, поток UDP;  urw — rev-wg: S8;
#   urr — «Блокировать», сайт S9 — правилом через rev-awg;  urb — «Блокировать»: S10 — ни пакета;
#   urg — «Блокировать», сайт S11 — правилом с балансировкой rev-awg + rev-wg.
# Итог смотрит САЙТ: у каждого сайта счётчики nft по адресу отправителя — B, PX или другой («мимо»: адрес A или клиента).
# Пакеты на lxdbr0 — twcap.py (маскировка: у порта AmneziaWG ни одного заголовка обычного WireGuard). Чужой в порт — twjunk.py.
TWD="$SRC/audit/s31n"; TWN=192.168.199; TWA=$TWN.1; TWA2=$TWN.250; TWNAME=panel-a.test; TWP1=51900; TWP2=51901
S7=203.0.113.87; S8=203.0.113.88; S9=203.0.113.89; S10=203.0.113.90; S11=203.0.113.91
BX() { lxc exec awgr -- env MODE="${BMODE:-own}" CHAIN="$CHAIN/B" UFW="${UFWB:-0}" SXK=wg ENGINE=go F2_LOGS=/root/sx \
  PANEL_REF="${PANEL_REF:-}" PANELX_REF="${PANELX_REF:-}" bash /root/src/audit/m6/st.sh "$@"; }
bapi() { BX fn api "$@" | grep -v '^::add-mask::'; }
twpy() { python3 "$TWD/tw.py" "$@"; }

# ------------------------------------------------------------------ сторона B (внутри LXD: st.sh fn twb_…)
twb_install() { # 1.26.0 из выпуска настоящим установщиком, потом ветка
  local t; archives >/dev/null 2>&1; ufw_on; install_from_rel
  t=$(wait_panel 1.26.0 300) && res "B: 1.26.0 is up (${t}s)" || { res "B: FAIL 1.26.0 is not up"; tail -n 30 "$LOGS/install.log"; return 1; }
  twb_upd br 1.27.0
}
twb_upd() { # $1 архив (br | rel), $2 версия
  local url log rc t t0; [ "$1" = rel ] && url="$REL_URL" || url="file://$LOGS/$1.tgz"
  t0=$(date +%s); log="$LOGS/update-$1-$t0.log"
  AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR" >/dev/null; tail -n 6 "$log"
  t=$(wait_panel "$2" 300) && res "B: update to $1: rc=$rc in $(( $(date +%s) - t0 ))s, panel $2 (${t}s)" \
    || { res "B: FAIL update to $1: rc=$rc, now $(ver)"; return 1; }
}
twb_peer() { # $1 ключ клиента: его строки в конфиге сервера AmneziaWG (на диске) — Endpoint и PersistentKeepalive
  local f
  if [ "$MODE" = host ]; then f=$(cat /etc/amnezia/amneziawg/awg0.conf 2>/dev/null); else f=$(docker exec amnezia-awg2 cat /opt/amnezia/awg/awg0.conf 2>/dev/null); fi
  printf '%s\n' "$f" | python3 -c '
import sys
k, sec, got = sys.argv[1], [], []
for ln in sys.stdin.read().splitlines() + ["["]:
    if ln.strip().startswith("["):
        if any(x.replace(" ", "") == "PublicKey=" + k for x in sec):
            got = [x.strip() for x in sec if x.split("=")[0].strip() in ("Endpoint", "PersistentKeepalive", "AllowedIPs")]
        sec = []
    sec.append(ln)
print(" ".join(got) or "no such peer")' "$1"
}

# ------------------------------------------------------------------ сторона A и стенд (машина GitHub)
tw_lxnet() { # ufw на A не мешает LXD (DHCP и DNS моста); пересылка моста — выше правил ufw
  ufw allow in on lxdbr0 to any port 53 >/dev/null 2>&1; ufw allow in on lxdbr0 to any port 67 proto udp >/dev/null 2>&1
  local c d; for c in DOCKER-USER FORWARD; do for d in -i -o; do iptables -D "$c" "$d" lxdbr0 -j ACCEPT 2>/dev/null; iptables -I "$c" "$d" lxdbr0 -j ACCEPT 2>/dev/null; done; done
}
baddr() { lxc exec awgr -- ip -4 -o addr show eth0 | awk '{split($4, a, "/"); print a[1]; exit}'; }
tw_sites() { # сайты S7–S11 со счётчиками по отправителю; сеть upx с сервером WireGuard (выход B) — sx_net
  local i s r=""; sx_net
  BADDR=$(baddr); echo "$BADDR" >"$LOGS/tw-baddr"; res "tw: B's address (what the site must see): ${BADDR:-none}"
  for i in $S7 $S8 $S9 $S10 $S11; do ip netns exec usite ip addr add "$i/24" dev usite1 2>/dev/null; done
  for s in $S7 $S8 $S9 $S11; do r="$r
    ip daddr $s ip saddr $BADDR counter
    ip daddr $s ip saddr $PX counter
    ip daddr $s ip saddr != { $BADDR, $PX } counter"; done
  ip netns exec usite nft -f - <<NFT
table inet twcnt
delete table inet twcnt
table inet twcnt {
  chain i {
    type filter hook prerouting priority -298; policy accept;$r
    ip daddr $S10 counter
    ip daddr { $S7, $S8, $S9, $S10, $S11 } ip saddr != { $BADDR, $PX } limit rate 10/second log prefix "TWPAST " level debug
  }
}
NFT
  if hmode; then for i in $S7 $S8 $S9 $S10 $S11; do sx_nat 10.8.0.0/16 -d "$i"; done; fi
  pgrep -f "sxsite.py $BADDR" >/dev/null || nohup ip netns exec usite python3 "$SXH/sxsite.py" "$BADDR" "$LOGS/tw-foreign.log" $S7 $S8 $S9 $S10 $S11 >"$LOGS/twsite.log" 2>&1 &
  touch "$LOGS/tw-foreign.log"; sleep 1
}
tw_cnt() { ip netns exec usite nft -j list table inet twcnt 2>/dev/null | twpy cnt; }
tw_base() { echo "$(date +%s.%N)|$(tw_cnt)" >"$LOGS/tw-base"; }
tw_win() { # $1 метка, $2 кто может прийти к сайтам (tw.py win)
  local t0 was; IFS='|' read -r t0 was <"$LOGS/tw-base"
  res "$1: $(twpy win "$was" "$(tw_cnt)" "$2")"
  res "$1: ura $(python3 "$SXH/sxwin.py" "$LOGS/sx-ura.log" "$t0" "$BADDR") | urw $(python3 "$SXH/sxwin.py" "$LOGS/sx-urw.log" "$t0" "$PX") | urr $(python3 "$SXH/sxwin.py" "$LOGS/sx-urr.log" "$t0" "$BADDR") | urg $(python3 "$SXH/sxwin.py" "$LOGS/sx-urg.log" "$t0" "$BADDR") | urb $(python3 "$SXH/sxwin.py" "$LOGS/sx-urb.log" "$t0" "$BADDR")"
  journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'TWPAST' | head -6 | sed -E 's/MAC=[0-9a-f:]+//' \
    | awk '{f=""; for (i = 1; i <= NF; i++) if ($i ~ /^(SRC|DST|TTL|PROTO|SPT|DPT|SYN|ACK|FIN|RST)/) f = f " " $i; print "twpkt " $1 f}'
  tw_base
}
tw_see() { # $1 с, остальное — «клиент:вид=адрес»: через сколько все видят своё (три взгляда подряд)
  local n=$1 i ok=0 p k good; shift
  for i in $(seq 1 "$n"); do
    good=1; for p in "$@"; do k=${p#*:}; [ "$(sx_last "${p%%:*}" "${k%%=*}")" = "OK ${p#*=}" ] || good=0; done
    if [ "$good" = 1 ]; then ok=$((ok + 1)); else ok=0; fi
    [ "$ok" -ge 3 ] && { echo "$i"; return 0; }; sleep 1
  done
  return 1
}
tw_say() { echo "ura T=[$(sx_last ura T)] U=[$(sx_last ura U)] L=[$(sx_last ura L)]; urw T=[$(sx_last urw T)]; urr T=[$(sx_last urr T)]; urg T=[$(sx_last urg T)]; urb T=[$(sx_last urb T)]"; }
tw_bview() { res "$1: B: $(bapi GET state | twpy bview)"; }
tw_aview() { res "$1: A: $(api GET state | twpy aview "$(cat "$LOGS/tw-r1")" "$(cat "$LOGS/tw-r2")")"; }
tw_capsum() { # $1 метка, $2 с (время) — пакеты обратных выходов на мосту
  local l; python3 "$TWD/twcap.py" sum "$LOGS/twcap.log" "$2" 9999999999 "$TWP1" "$TWP2" | while read -r l; do res "$1: bridge: $l"; done
}
tw_junk() { # $1 метка: чужой в порты A — из LXD (адрес B, другой сокет) и из сети клиента на хосте
  local h1; h1=$(sed -nE 's/^H1 *= *([0-9]+).*/\1/p' "$LOGS/tw-c1.conf" | head -1)
  res "$1: a stranger from LXD: $(lxc exec awgr -- python3 /root/src/audit/s31n/twjunk.py "$TWA" "$TWP1" "${h1:--}") ; $(lxc exec awgr -- python3 /root/src/audit/s31n/twjunk.py "$TWA" "$TWP2" -)"
  res "$1: a stranger from another network: $(ip netns exec ucli python3 "$TWD/twjunk.py" "$(hostip)" "$TWP1" "${h1:--}") ; $(ip netns exec ucli python3 "$TWD/twjunk.py" "$(hostip)" "$TWP2" -)"
}
tw_tspu() { # «блокировка у провайдера» (ради неё обратный выход): A не может начать новый поток к B — только ответы на его звонок;
  # своя таблица nft хоста (панель её не трогает), счётчик — сколько попыток A не пустили
  nft -f - <<NFT
table inet twtspu
delete table inet twtspu
table inet twtspu {
  chain out {
    type filter hook output priority -10; policy accept;
    ip daddr $BADDR udp sport { $TWP1, $TWP2 } ct state new counter drop
  }
}
NFT
}
tw_tspu_cnt() { nft -j list table inet twtspu 2>/dev/null | python3 -c 'import json, sys; d = json.load(sys.stdin); print(sum(e["counter"]["packets"] for x in d.get("nftables", []) for e in (x.get("rule", {}).get("expr") or []) if "counter" in e))' 2>/dev/null; }
tw_block() { # $1 строки правил (prerouting и output) — своя таблица nft хоста: iptables панель переставляет (её разрешение — выше общих запретов)
  nft -f - <<NFT
table inet twblock
delete table inet twblock
table inet twblock {
  chain pre {
    type filter hook prerouting priority -300; policy accept;
    ${1:-}
  }
  chain out {
    type filter hook output priority -300; policy accept;
    ${2:-}
  }
}
NFT
}
tw_unblock() { nft delete table inet twblock 2>/dev/null; }
tw_diag_on() { # счётчики раньше всех таблиц хоста: с какого адреса A шлёт B и на какой B звонит; после conntrack — новый ли это поток
  nft -f - <<NFT
table inet twdiag
delete table inet twdiag
table inet twdiag {
  chain pre {
    type filter hook prerouting priority -400; policy accept;
    ip saddr $BADDR ip daddr $TWA udp dport $TWP1 counter comment "in-awg-old"
    ip saddr $BADDR ip daddr $TWA2 udp dport $TWP1 counter comment "in-awg-new"
    ip saddr $BADDR ip daddr $TWA udp dport $TWP2 counter comment "in-wg-old"
    ip saddr $BADDR ip daddr $TWA2 udp dport $TWP2 counter comment "in-wg-new"
  }
  chain out {
    type filter hook output priority -400; policy accept;
    ip daddr $BADDR ip saddr $TWA udp sport $TWP1 counter comment "out-awg-old"
    ip daddr $BADDR ip saddr $TWA2 udp sport $TWP1 counter comment "out-awg-new"
    ip daddr $BADDR ip saddr $TWA udp sport $TWP2 counter comment "out-wg-old"
    ip daddr $BADDR ip saddr $TWA2 udp sport $TWP2 counter comment "out-wg-new"
  }
  chain outct {
    type filter hook output priority -150; policy accept;
    ip daddr $BADDR udp sport $TWP1 ct state new counter comment "out-awg-ctnew"
    ip daddr $BADDR udp sport $TWP2 ct state new counter comment "out-wg-ctnew"
  }
}
NFT
}
tw_adump() { # A: что видит туннель обратного выхода (адрес B, рукопожатие, байты) — без ключей
  local i l
  for i in $(api GET state | twpy aview "$(cat "$LOGS/tw-r1")" "$(cat "$LOGS/tw-r2")" | grep -o 'iface=awgr[0-9]*' | cut -d= -f2 | sort -u); do
    l=$( { docker exec awg-router awg show "$i" dump || docker exec awg-router wg show "$i" dump || docker exec awg-router-net wg show "$i" dump \
      || docker exec awg-router-net awg show "$i" dump; } 2>/dev/null | awk -v now="$(date +%s)" 'NR > 1 {printf "endpoint=%s handshake=%s rx=%s tx=%s", $3, ($5 > 0 ? now - $5 "s" : "never"), $6, $7}')
    printf '%s: %s; ' "$i" "${l:-?}"
  done
}
tw_diag() { # $1 метка
  res "$1: counters: $(nft -j list table inet twdiag 2>/dev/null | python3 -c 'import json, sys
out = []
for x in json.load(sys.stdin).get("nftables", []):
    r = x.get("rule")
    if r and r.get("comment"):
        out.append("%s=%s" % (r["comment"], sum(e["counter"]["packets"] for e in r.get("expr") or [] if "counter" in e)))
print(" ".join(out))' 2>/dev/null) tspu_refused=$(tw_tspu_cnt)"
  res "$1: A's tunnels: $(tw_adump)"
}
tw_b_setup() { # B: клиенты с dial (имя A), выход B; конфиги клиентов — A
  local k1 k2 bx i
  res "tw: B resolves $TWNAME: [$(lxc exec awgr -- getent ahostsv4 "$TWNAME" | awk 'NR == 1 {print $1}')], the panel's resolv.conf: [$(lxc exec awgr -- docker exec awg-router cat /etc/resolv.conf 2>/dev/null | grep -v '^#' | tr '\n' ' ')]"
  k1=$(bapi POST users "{\"name\": \"panel-a\", \"dial\": \"$TWNAME:$TWP1\"}" | jqp 'd.get("public_key") or ""')
  for i in $(seq 1 30); do
    k2=$(bapi POST users "{\"name\": \"panel-a-wg\", \"proto\": \"wg\", \"dial\": \"$TWNAME:$TWP2\"}" | jqp 'd.get("public_key") or ""'); [ -n "$k2" ] && break; sleep 3
  done
  echo "$k1" >"$LOGS/tw-bk1"; echo "$k2" >"$LOGS/tw-bk2"
  [ -n "$k1" ] && [ -n "$k2" ] || { res "tw: FAIL B did not add the clients ($k1/$k2)"; return 1; }
  bapi GET "users/$(sx_q "$k1")/config" | jqp 'd["conf"]' >"$LOGS/tw-c1.conf"
  bapi GET "users/$(sx_q "$k2")/config" | jqp 'd["conf"]' >"$LOGS/tw-c2.conf"
  for i in 1 2; do res "tw: B's config of client $i: [$(sed -nE 's/^([A-Za-z0-9]+) *= *(.*)/\1/p' "$LOGS/tw-c$i.conf" | tr '\n' ' ')] ListenPort=$(sed -nE 's/^ListenPort *= *//p' "$LOGS/tw-c$i.conf") Endpoint=[$(sed -nE 's/^Endpoint *= *//p' "$LOGS/tw-c$i.conf")]"; done
  bx=$(bapi POST upstreams "{\"name\": \"b-exit\", \"config\": $(wgx_conf c3 10.97.0.4), \"fallback\": \"block\"}" | jqp 'd.get("id") or ""'); echo "$bx" >"$LOGS/tw-bx"
  res "tw: B's own exit $bx; panel-a-wg through it: $(bapi PUT "clients/$(sx_q "$k2")" "{\"outbound\": \"up:$bx\", \"rules_mode\": \"custom\", \"rules\": []}" | cut -c1-80)"
  for i in $(seq 1 90); do bapi GET state | twpy bview | grep -q "panel-a: to=$TWNAME:$TWP1 at=$TWA:$TWP1" && break; sleep 1; done
  tw_bview "B's clients the server calls (${i}s)"
}
tw_a_setup() { # A: выходы из конфигов B; клиенты A
  local r1 r2 l9 l11 i
  r1=$(api POST upstreams "$(python3 -c 'import json, sys; print(json.dumps({"name": "rev-awg", "config": open(sys.argv[1]).read(), "fallback": "block"}))' "$LOGS/tw-c1.conf")")
  r2=$(api POST upstreams "$(python3 -c 'import json, sys; print(json.dumps({"name": "rev-wg", "config": open(sys.argv[1]).read(), "fallback": "block"}))' "$LOGS/tw-c2.conf")")
  res "tw: A took B's configs as exits: $(echo "$r1" | cut -c1-120) / $(echo "$r2" | cut -c1-120)"
  r1=$(echo "$r1" | jqp 'd.get("id") or ""'); r2=$(echo "$r2" | jqp 'd.get("id") or ""'); echo "$r1" >"$LOGS/tw-r1"; echo "$r2" >"$LOGS/tw-r2"
  [ -n "$r1" ] && [ -n "$r2" ] || return 1
  for i in $(seq 1 120); do [ "$(api GET state | twpy aview "$r1" "$r2" | grep -o 'healthy=True' | wc -l)" = 2 ] && break; sleep 1; done
  tw_aview "the exits on A (${i}s after they were added)"
  res "tw: A's firewall: [$(iptables -S INPUT | grep -E 'rexit|ufw-before-input|DROP' | head -4 | tr '\n' ';')]"
  l9=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S9/32\", \"name\": \"tw9\"}" | jqp 'd["id"]')
  l11=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S11/32\", \"name\": \"tw11\"}" | jqp 'd["id"]')
  sx_cli ura 10.246.10 "{\"outbound\": \"up:$r1\", \"rules_mode\": \"custom\", \"rules\": []}" TLU "$S7" -
  sx_cli urw 10.246.11 "{\"outbound\": \"up:$r2\", \"rules_mode\": \"custom\", \"rules\": []}" TU "$S8" -
  sx_cli urr 10.246.12 "{\"outbound\": \"block\", \"rules_mode\": \"custom\", \"rules\": [{\"lists\": [\"$l9\"], \"outbound\": \"up:$r1\"}]}" TL "$S9" -
  sx_cli urb 10.246.13 '{"outbound": "block", "rules_mode": "custom", "rules": []}' TU "$S10" -
  sx_cli urg 10.246.14 "{\"outbound\": \"block\", \"rules_mode\": \"custom\", \"rules\": [{\"lists\": [\"$l11\"], \"outbound\": \"up:$r1\", \"balance\": [\"$r1\", \"$r2\"], \"balance_fb\": \"block\"}]}" TU "$S11" -
}
tw_bpol() { # $1 политика клиента panel-a на B (JSON)
  bapi PUT "clients/$(sx_q "$(cat "$LOGS/tw-bk1")")" "$1" | cut -c1-80
}
tw_again() { # $1 метка, $2 с, остальное — что случилось: через сколько снова через B
  local l=$1 s=$2 t; shift 2; note "tw: $l"; tw_base; "$@"
  t=$(tw_see "$s" "ura:T=$BADDR" "ura:U=$BADDR" "urw:T=$PX" "urr:T=$BADDR") && res "$l: through B again (${t}s)" || res "$l: FAIL not through B in ${s}s: $(tw_say)"
  sleep 8; tw_win "$l" "S7=b S8=px S9=b S11=b,px S10=none"
}
tw_silent() { # B молчит для rev-awg: его звонки к порту A — в DROP на A; резерв, «Блокировать», балансировка
  local t r1; r1=$(cat "$LOGS/tw-r1"); note "tw: B's calls to $TWP1 dropped on A"; tw_base
  tw_block "iifname \"lxdbr0\" udp dport $TWP1 counter drop"
  for t in $(seq 1 300); do api GET state | twpy aview "$r1" | grep -q 'healthy=False' && break; sleep 1; done
  res "tw silent: rev-awg is down after ${t}s: $(api GET state | twpy aview "$r1")"
  tw_win "tw silent: until the exit is down (into the tunnel, B still gets it)" "S7=b S8=px S9=b S11=b,px S10=none"
  t=$(tw_see 120 "urg:T=$PX") && res "tw silent: balancing: urg is on rev-wg (${t}s)" || res "tw silent: FAIL balancing: urg $(sx_last urg T)"
  sleep 10; tw_base; sleep 20; tw_win "tw silent: the exit is down, its fallback Block" "S7=none S8=px S9=none S11=px S10=none"
  res "tw silent: A's events: $(api GET state | twpy events exit_no_call upstream_failed)"
  res "tw silent: the fallback Direct: $(api PUT "upstreams/$r1" '{"fallback": "direct"}' | cut -c1-60)"
  sleep 10; tw_base; sleep 20; tw_win "tw silent: the fallback Direct (A's own address is right)" "S7=past S8=px S9=past S11=px S10=none"
  res "tw silent: ura now: $(sx_last ura T)"
  api PUT "upstreams/$r1" '{"fallback": "block"}' >/dev/null; sleep 10
  tw_unblock; tw_base
  t=$(tw_see 200 "ura:T=$BADDR" "ura:U=$BADDR" "urr:T=$BADDR") && res "tw silent: B is heard again, through it (${t}s)" || res "tw silent: FAIL not through B again: $(tw_say)"
  sleep 8; tw_win "tw silent: B is heard again" "S7=b S8=px S9=b S11=b,px S10=none"
}
tw_move() { # имя A — на другой адрес: B звонит туда без перезапуска; прежний закрыт
  local t c0; note "tw: $TWNAME moves to $TWA2"
  # сначала DNS моста (LXD при этом заново настраивает мост и стирает адреса, вписанные руками), потом новый адрес A на мосту
  tw_diag_on; lxc network set lxdbr0 raw.dnsmasq "address=/$TWNAME/$TWA2"; sleep 3
  ip addr add "$TWA2/32" dev lxdbr0 2>/dev/null; c0=$(date +%s)
  res "tw move: A's addresses on the bridge: [$(ip -4 -o addr show lxdbr0 | awk '{print $4}' | tr '\n' ' ')]"
  for t in $(seq 1 200); do bapi GET state | twpy bview | grep -q "panel-a: to=$TWNAME:$TWP1 at=$TWA2:$TWP1" && break; sleep 1; done
  tw_bview "tw move: B looked the name up again (${t}s)"
  tw_bview "tw move: before the old address is gone"; tw_diag "tw move: before the old address is gone"
  # прежнего адреса больше нет: ни к нему, ни с него (у людей — хостер отдал адрес другому), и A сам шлёт с нового: у сервера с одним
  # адресом другого нет. Прежний остаётся на мосту только потому, что B без него без шлюза; источник к B — новый (src маршрута).
  # Без этого amneziawg-go на A отвечает с главного адреса моста, а не с того, куда звонил B (круги 4 и 5) — это «у A два адреса», этап 4
  tw_block "ip daddr $TWA udp dport { $TWP1, $TWP2 } counter drop" "ip saddr $TWA udp sport { $TWP1, $TWP2 } counter drop"
  ip route replace "$TWN.0/24" dev lxdbr0 proto kernel scope link src "$TWA2"; tw_base; c0=$(date +%s)
  res "tw move: A's own way to B now: [$(ip -4 route show "$TWN.0/24" dev lxdbr0)]"
  local dp; ( sleep 150; tw_diag "tw move: 150s after the old address is gone"; sleep 100; tw_diag "tw move: 250s after the old address is gone" ) & dp=$!
  t=$(tw_see 400 "ura:T=$BADDR" "urw:T=$PX") && res "tw move: through B after the old address is gone (${t}s)" || res "tw move: FAIL not through B in 400s: $(tw_say)"
  wait "$dp"; tw_diag "tw move: the window is over"
  res "tw move: A's addresses on the bridge now: [$(ip -4 -o addr show lxdbr0 | awk '{print $4}' | tr '\n' ' ')]"
  tw_bview "tw move: after"; tw_win "tw move: the old address is gone" "S7=b,none S8=px,none S9=b,none S11=b,px,none S10=none"; tw_capsum "tw move" "$c0"
  res "tw move: A's tries to open a flow to B that the 'blocking' refused so far: $(tw_tspu_cnt)"
  # прежний адрес снова открыт (A по-прежнему шлёт с нового, B звонит по имени — на новый): дальше цепочка идёт так
  tw_unblock; t=$(tw_see 200 "ura:T=$BADDR" "urw:T=$PX") && res "tw move: the old address is open again: through B (${t}s)" || res "tw move: FAIL the old address is open again: $(tw_say)"
  tw_diag "tw move: the old address is open again"
}
tw_chain() {
  local t c0 k1
  [ -n "${BMODE:-}" ] || { echo "BMODE?"; return 2; }
  tw_lxnet; ufw_on; tw_lxnet
  install_from_rel; prep 1.26.0 || return 1
  note "tw: B in LXD (MODE=$BMODE), 1.26.0 → the branch; A → the branch at the same time"
  ( BX fn twb_install >"$LOGS/tw-b-install.log" 2>&1 ) & t=$!
  upd br 1.27.0
  wait "$t"; grep -v '^::add-mask::' "$LOGS/tw-b-install.log" | tail -n 30
  [ "$(bapi GET state | jqp 'd["version"]["current"]' 2>/dev/null)" = 1.27.0 ] || { res "tw: FAIL B is not on 1.27.0"; return 1; }
  tw_sites
  nohup python3 "$TWD/twcap.py" run lxdbr0 "$TWP1,$TWP2" "$LOGS/twcap.log" 7000 >"$LOGS/twcap.out" 2>&1 &
  tw_tspu; tw_b_setup || return 1
  tw_a_setup || return 1
  tw_base; t=$(tw_see 120 "ura:T=$BADDR" "ura:U=$BADDR" "urw:T=$PX" "urr:T=$BADDR") && res "tw: A's clients go through B (${t}s)" || res "tw: FAIL A's clients do not go through B: $(tw_say)"
  t=$(tw_see 60 "urg:T=$BADDR") || t=$(tw_see 30 "urg:T=$PX"); res "tw: urg (balancing) now: $(sx_last urg T)"
  sleep 10; tw_win "tw: through B" "S7=b S8=px S9=b S11=b,px S10=none"
  tw_junk "tw: the port"; tw_capsum "tw: from the start" 0
  # правила B действуют на «panel-a»: выход B, «Блокировать», снова «Напрямую»
  k1=$(cat "$LOGS/tw-bk1")
  tw_bpol "{\"outbound\": \"up:$(cat "$LOGS/tw-bx")\", \"rules_mode\": \"custom\", \"rules\": []}" >/dev/null
  t=$(tw_see 60 "ura:T=$PX" "urr:T=$PX") && res "tw: B sends panel-a through its exit (${t}s)" || res "tw: FAIL B's exit: $(tw_say)"
  sleep 8; tw_base; sleep 20; tw_win "tw: B sends panel-a through its exit" "S7=px S8=px S9=px S11=px,b S10=none"
  tw_bpol '{"outbound": "block", "rules_mode": "custom", "rules": []}' >/dev/null; sleep 10; tw_base; sleep 20
  tw_win "tw: B blocks panel-a" "S7=none S8=px S9=none S11=px,none S10=none"
  tw_bpol '{"outbound": "inherit", "rules_mode": "inherit", "rules": []}' >/dev/null
  t=$(tw_see 90 "ura:T=$BADDR" "urr:T=$BADDR") && res "tw: B sends panel-a direct again (${t}s)" || res "tw: FAIL back to direct: $(tw_say)"
  sleep 8; tw_base; sleep 10; tw_win "tw: B sends panel-a direct again" "S7=b S8=px S9=b S11=b,px S10=none"
  # A: панель перезапущена (звонок в ответ), туннель выхода убран
  tw_again "tw: the panel A restarted" 120 docker restart awg-router
  tw_again "tw: the tunnel of rev-wg deleted" 120 sx_ns "$(hmode && echo host || echo awg-router-net)" ip link del "$(api GET state | jqp "next(u['iface'] for u in d['upstreams'] if u['id'] == '$(cat "$LOGS/tw-r2")')")"
  tw_aview "tw: after the restarts"
  tw_silent
  tw_move
  # откат A на 1.26.0: клиенты A ждут, B звонит дальше; снова вперёд
  upd rel 1.26.0; c0=$(date +%s); tw_base; sleep 30
  tw_win "tw: A on 1.26.0: its clients wait" "S7=none S8=none S9=none S11=none S10=none"
  res "tw: A on 1.26.0: the reverse ports: host [$(ss -Hlunp 2>/dev/null | grep -E ':(5190[01]) ' | tr -s ' ' | tr '\n' ';')] INPUT [$(iptables -S INPUT | grep -c rexit)] tunnels [$(ip -o link show | grep -oE 'awgr[0-9]+' | tr '\n' ' ')]"
  tw_capsum "tw: A on 1.26.0" "$c0"; tw_bview "tw: A on 1.26.0"
  upd br 1.27.0; tw_base
  t=$(tw_see 240 "ura:T=$BADDR" "ura:U=$BADDR" "urw:T=$PX" "urr:T=$BADDR") && res "tw: A forward again: through B (${t}s)" || res "tw: FAIL A forward: $(tw_say)"
  sleep 8; tw_win "tw: A forward again" "S7=b S8=px S9=b S11=b,px S10=none"; tw_aview "tw: A forward again"
  # откат B на 1.26.0: его сервер AmneziaWG звонит A дальше (строки клиента в конфиге сервера остались), WireGuard у 1.26.0 нет
  note "tw: B rolls back to 1.26.0"; tw_base; BX fn twb_upd rel 1.26.0 | grep -v '^::add-mask::'
  res "tw: B on 1.26.0: panel-a in the server's config: $(BX fn twb_peer "$k1" | grep -v '^::add-mask::')"
  t=$(tw_see 180 "ura:T=$BADDR" "urr:T=$BADDR") && res "tw: B on 1.26.0: A's clients go through it (${t}s)" || res "tw: FAIL B on 1.26.0: $(tw_say)"
  sleep 8; tw_win "tw: B on 1.26.0" "S7=b S8=none,px S9=b S11=b,px,none S10=none"; tw_aview "tw: B on 1.26.0"
  BX fn twb_upd br 1.27.0 | grep -v '^::add-mask::'; tw_base
  t=$(tw_see 240 "ura:T=$BADDR" "urw:T=$PX" "urr:T=$BADDR") && res "tw: B forward again: through B (${t}s)" || res "tw: FAIL B forward: $(tw_say)"
  sleep 8; tw_win "tw: B forward again" "S7=b S8=px S9=b S11=b,px S10=none"; tw_bview "tw: B forward again"
  tw_junk "tw: the port at the end"; tw_capsum "tw: the whole run" 0
  res "tw: A's tries to open a flow to B that the 'blocking' refused in the whole run: $(tw_tspu_cnt)"
}
