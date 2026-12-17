#!/bin/bash
# Запуск сервера AmneziaWG (по образцу start.sh приложения AmneziaVPN)
D=${AWGR_AWG_DIR:-/opt/amnezia/awg}       # другая папка — только тесты и вход WireGuard
# 1.27.0, этап 2.2: тот же образ — и вход обычного WireGuard (контейнер awg-router-wg, его создаёт панель: app/wginput.py)
PROTO=${AWGR_PROTO:-awg}
IFACE=${AWGR_IFACE:-awg0}
CONF=$D/$IFACE.conf
echo "Container startup"

if [ "$PROTO" = wg ]; then
  wg-quick down "$CONF" 2>/dev/null; awg-quick down "$CONF" 2>/dev/null
else
  awg-quick down "$CONF" 2>/dev/null
fi

# 1.27.0, режим контейнера: этот контейнер — вход, а правила, выходы и DNS — у маршрутизатора (app/routernet.py). До
# сервера — страж (файл пишет панель): трафик клиентов только на адрес готовности маршрутизатора, IPv6 клиентов — отказ.
# Нет связи или страж не встал — пересылка от клиентов закрыта: трафику некуда идти (не мимо маршрутизатора). Свои NAT и
# правила «до панели» входу не нужны. Файла нет (панель удалена, или она ещё до 1.27.0) — как раньше, ниже.
# закрытый страж: трафик клиентов — отказ, ни в связь, ни мимо неё (тот же, что routernet.closed_ruleset)
closed() {
  nft -f - <<NFT
table ip awgr_guard
delete table ip awgr_guard
table ip awgr_guard {
	chain g_forward {
		type filter hook forward priority filter - 2; policy accept;
		iifname "$1" reject with icmp type admin-prohibited
	}
}
NFT
}
GUARD=$D/awgr-guard-$IFACE.nft
if [ -f "$GUARD" ] && command -v nft >/dev/null 2>&1; then
  hdr=$(head -n 1 "$GUARD")
  val() { printf '%s\n' "$hdr" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -n 1; }
  IN=$(val input); READY=$(val ready); SUB=$(val subnet); RT=$(val table); IFC=$(val iface); C2C=$(val c2c)
  DIRECT=$(val direct)
  IFC=${IFC:-$IFACE}
  LINK=$(ip -o -4 addr 2>/dev/null | awk -v ip="$IN" '{split($4, a, "/"); if (a[1] == ip) {print $2; exit}}')
  if [ -z "$LINK" ] || ! sed "s/@LINK@/$LINK/g" "$GUARD" | nft -f -; then
    echo "AWG Router guard: no link to the router — clients wait for it"
    closed "$IFC" || CLOSED_FAILED=1
  fi
  # маршрутизатор мог помнить прежний адрес оборудования входа (Docker даёт его заново при каждом запуске): объявить свой
  if [ -n "$LINK" ] && command -v arping >/dev/null 2>&1; then
    arping -q -U -c 2 -I "$LINK" -s "$IN" "$IN" >/dev/null 2>&1 &
  fi
  GUARD6=$D/awgr-guard6-$IFACE.nft
  [ -f "$GUARD6" ] && { nft -f "$GUARD6" 2>/dev/null || echo "AWG Router guard: IPv6 rules were not applied"; }
  if [ -n "$LINK" ] && [ -n "$SUB" ] && [ -n "$RT" ] && [ -n "$READY" ]; then
    ip rule del pref "$RT" 2>/dev/null
    ip rule del pref "$((RT - 8))" 2>/dev/null
    ip route replace default via "$READY" dev "$LINK" onlink table "$RT"
    ip rule add pref "$RT" from "$SUB" iif "$IFC" lookup "$RT"
    # «Клиенты видят друг друга»: клиент к клиенту этого сервера — прямо здесь, не через маршрутизатор
    [ "$C2C" = 1 ] && ip rule add pref "$((RT - 8))" to "$SUB" iif "$IFC" lookup main
    # DNS приложения (AmneziaDNS) — прямо из этого контейнера, он в её сети (сервер, перенесённый установщиком из контейнера
    # приложения, этап 2.3, часть 5а): те же приоритеты, что routernet.guard_routes, — до 7 адресов
    i=1
    for d in $(printf '%s' "$DIRECT" | tr ',' ' '); do
      [ "$i" -le 7 ] || break
      ip rule del pref "$((RT - i))" 2>/dev/null
      ip rule add pref "$((RT - i))" to "$d/32" iif "$IFC" lookup main
      i=$((i + 1))
    done
  fi
  GUARDED=1
elif [ "$PROTO" = wg ]; then
  # Вход WireGuard без файла стража (удалили руками, папку подменили) — закрыт: у него нет «прежнего пути» со своим NAT,
  # как у контейнера AmneziaWG до 1.27.0. Клиенты ждут панель (она пишет файл стража каждым проходом), а не идут мимо
  # маршрутизатора
  echo "AWG Router guard: no guard file — clients are refused until the panel writes it"
  closed "$IFACE" || CLOSED_FAILED=1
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
  # 1.27.0, этап 2.4, часть 2д: сервер, оставленный удалением панели, — DNS его клиентов. В их конфигах с «DNS на сервере»
  # только адрес сервера, а программы DNS панели больше нет: запросы к нему — первому серверу из «Серверов DNS» (файл пишет
  # удаление панели, app/dnsaway.py). Отдельной командой: её отказ не мешает ни правилам выше, ни серверу
  AWAY=$D/awgr-away-$IFACE.nft
  if [ -f "$AWAY" ] && command -v nft >/dev/null 2>&1; then
    nft -f "$AWAY" 2>/dev/null || echo "AWG Router: DNS of the clients without the panel was not set up"
  fi
  # пакеты клиентов, которые conntrack считает неверными (FIN и ACK соединений, чьих записей в этой сети нет: контейнер
  # пересоздан или перезапущен), NAT не подменяет — они ушли бы с адресом клиента. Панель их отбрасывает своими правилами
  # (проверка Ф, Ф2-10), а здесь — и до неё, и без неё: файл «до панели» прежней версии после обновления с 1.26.0 (до
  # первого прохода новой панели), удалённая панель (проверка Х, Х1-04)
  iptables -A FORWARD -i awg0 -m state --state INVALID -j DROP
fi

if [ "$PROTO" = wg ]; then
  # Вход WireGuard: ни настоящий, ни закрытый страж не встал (nft не работает) — сервер не поднимается вовсе: без стража
  # пересылка от клиентов шла бы по основной таблице входа мимо маршрутизатора
  if [ "${CLOSED_FAILED:-0}" = 1 ]; then
    echo "AWG Router guard: nft does not work — the WireGuard server is not started"
    exec tail -f /dev/null
  fi
  # WireGuard ядра Linux (с 5.6; модуль — из смонтированного /lib/modules хоста). Ядро его не умеет (OpenVZ, LXC без
  # модуля на хосте) — awg-quick: модуль AmneziaWG или amneziawg-go, без параметров маскировки они совместимы с WireGuard
  modprobe -q wireguard 2>/dev/null
  if [ -f "$CONF" ]; then
    if ip link add awgr-wgprobe type wireguard 2>/dev/null; then
      ip link del awgr-wgprobe 2>/dev/null
      wg-quick up "$CONF"
    else
      echo "AWG Router: no WireGuard in this kernel — the WireGuard server runs on AmneziaWG without masking"
      awg-quick up "$CONF"
    fi
  fi
  exec tail -f /dev/null
fi

# что сказал awg-quick — в файл: журнала у своего контейнера нет (--log-driver none), и установщик, чей перенос или обновление
# не поднял сервер, не мог назвать причину (install.sh, own_log; Ч4б.10). Файл не пишется — запуск от него не зависит
QLOG=${AWGR_QUICK_LOG:-/tmp/awg-quick.log}
{ : >"$QLOG"; } 2>/dev/null || QLOG=/dev/null
if [ -f "$CONF" ]; then
  awg-quick up "$CONF" >"$QLOG" 2>&1
  cat "$QLOG"
fi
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
