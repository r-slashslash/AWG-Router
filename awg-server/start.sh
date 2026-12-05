#!/bin/bash
# Запуск сервера AmneziaWG (по образцу start.sh приложения AmneziaVPN)
D=${AWGR_AWG_DIR:-/opt/amnezia/awg}       # другая папка — только тесты
CONF=$D/awg0.conf
echo "Container startup"

awg-quick down "$CONF" 2>/dev/null

# 1.27.0, режим контейнера: этот контейнер — вход, а правила, выходы и DNS — у маршрутизатора (app/routernet.py). До
# сервера — страж (файл пишет панель): трафик клиентов только на адрес готовности маршрутизатора, IPv6 клиентов — отказ.
# Нет связи или страж не встал — пересылка от клиентов закрыта: трафику некуда идти (не мимо маршрутизатора). Свои NAT и
# правила «до панели» входу не нужны. Файла нет (панель удалена, или она ещё до 1.27.0) — как раньше, ниже.
GUARD=$D/awgr-guard-awg0.nft
if [ -f "$GUARD" ] && command -v nft >/dev/null 2>&1; then
  hdr=$(head -n 1 "$GUARD")
  val() { printf '%s\n' "$hdr" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -n 1; }
  IN=$(val input); READY=$(val ready); SUB=$(val subnet); RT=$(val table); IFC=$(val iface); C2C=$(val c2c)
  IFC=${IFC:-awg0}
  LINK=$(ip -o -4 addr 2>/dev/null | awk -v ip="$IN" '{split($4, a, "/"); if (a[1] == ip) {print $2; exit}}')
  if [ -z "$LINK" ] || ! sed "s/@LINK@/$LINK/g" "$GUARD" | nft -f -; then
    echo "AWG Router guard: no link to the router — clients wait for it"
    nft -f - <<NFT
table ip awgr_guard
delete table ip awgr_guard
table ip awgr_guard {
	chain g_forward {
		type filter hook forward priority filter - 2; policy accept;
		iifname "$IFC" reject with icmp type admin-prohibited
	}
}
NFT
  fi
  # маршрутизатор мог помнить прежний адрес оборудования входа (Docker даёт его заново при каждом запуске): объявить свой
  if [ -n "$LINK" ] && command -v arping >/dev/null 2>&1; then
    arping -q -U -c 2 -I "$LINK" -s "$IN" "$IN" >/dev/null 2>&1 &
  fi
  GUARD6=$D/awgr-guard6-awg0.nft
  [ -f "$GUARD6" ] && { nft -f "$GUARD6" 2>/dev/null || echo "AWG Router guard: IPv6 rules were not applied"; }
  if [ -n "$LINK" ] && [ -n "$SUB" ] && [ -n "$RT" ] && [ -n "$READY" ]; then
    ip rule del pref "$RT" 2>/dev/null
    ip rule del pref "$((RT - 8))" 2>/dev/null
    ip route replace default via "$READY" dev "$LINK" onlink table "$RT"
    ip rule add pref "$RT" from "$SUB" iif "$IFC" lookup "$RT"
    # «Клиенты видят друг друга»: клиент к клиенту этого сервера — прямо здесь, не через маршрутизатор
    [ "$C2C" = 1 ] && ip rule add pref "$((RT - 8))" to "$SUB" iif "$IFC" lookup main
  fi
  GUARDED=1
else
  # Правила AWG Router до подъёма сервера: панель узнаёт о перезапуске контейнера не сразу, а в новой сети
  # контейнера её правил нет — клиенты эти секунды шли бы мимо выходов напрямую. Файл пишет панель (те же
  # правила, что остаются при её остановке); через секунды она заменит их своими.
  HOLD=$D/awgr-hold-awg0.nft
  if [ -f "$HOLD" ] && command -v nft >/dev/null 2>&1; then
    nft -f "$HOLD" || echo "AWG Router rules were not applied"
  fi
  # IPv6 клиентов — отдельной командой: без IPv6 в ядре эта таблица не встанет, а правила выше — должны
  HOLD6=$D/awgr-hold6-awg0.nft
  if [ -f "$HOLD6" ] && command -v nft >/dev/null 2>&1; then
    nft -f "$HOLD6" 2>/dev/null || echo "AWG Router IPv6 rules were not applied"
  fi
  # пакеты клиентов, которые conntrack считает неверными (FIN и ACK соединений, чьих записей в этой сети нет: контейнер
  # пересоздан или перезапущен), NAT не подменяет — они ушли бы с адресом клиента. Панель их отбрасывает своими правилами
  # (проверка Ф, Ф2-10), а здесь — и до неё, и без неё: файл «до панели» прежней версии после обновления с 1.26.0 (до
  # первого прохода новой панели), удалённая панель (проверка Х, Х1-04)
  iptables -A FORWARD -i awg0 -m state --state INVALID -j DROP
fi

[ -f "$CONF" ] && awg-quick up "$CONF"
# вход со стражем: подмена адреса и пересылка — у маршрутизатора
[ "${GUARDED:-0}" = 1 ] && exec tail -f /dev/null

# подсеть клиентов — из Address в конфиге (например 10.8.1.0/24)
SUBNET=$(awk -F' *= *' '/^Address/ {print $2; exit}' "$CONF" | cut -d, -f1)
SUBNET=${SUBNET:-10.8.1.0/24}

iptables -A INPUT -i awg0 -j ACCEPT
iptables -A FORWARD -i awg0 -j ACCEPT
iptables -A OUTPUT -o awg0 -j ACCEPT
# основная сеть контейнера — та, где маршрут по умолчанию. С сетями исходящих адресов (zz-awgr-out-K) Docker после
# перезапуска может дать ей другое имя (eth2…), а не eth0 или eth1 — тогда «Напрямую» шло бы без подмены адреса
WAN=$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
OUTS="eth0 eth1"
if [ -n "$WAN" ]; then case " $OUTS " in *" $WAN "*) ;; *) OUTS="$OUTS $WAN" ;; esac; fi
for o in $OUTS; do
  iptables -A FORWARD -i awg0 -o "$o" -s "$SUBNET" -j ACCEPT
done
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
for o in $OUTS; do
  iptables -t nat -A POSTROUTING -s "$SUBNET" -o "$o" -j MASQUERADE
done

tail -f /dev/null
