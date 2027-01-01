#!/bin/bash
# Маршрутизатор AWG Router (режим контейнера, 1.27.0; app/routernet.py). Входы (контейнеры AmneziaWG) отдают трафик
# клиентов только на его адрес готовности AWGR_READY_IP. Порядок: правила панели «до панели» → маршруты к подсетям
# клиентов → адрес готовности. Нет файла правил или он не встал — адреса нет: трафику клиентов некуда идти (не мимо
# выходов). Пересылку включает Docker при создании (внутри контейнера настройки ядра только для чтения) — держит
# трафик адрес готовности. Через секунды панель заменит эти правила своими.
D=${AWGR_DIR:-/opt/awgr}                  # другая папка — только тесты
echo "Router startup"

# интерфейс связи — по постоянному адресу: имена eth* Docker даёт по порядку подключения, и они меняются (П34)
LINK=$(ip -o -4 addr 2>/dev/null | awk -v ip="$AWGR_LINK_IP" '{split($4, a, "/"); if (a[1] == ip) {print $2; exit}}')
[ -n "$LINK" ] || echo "AWG Router: no link interface with $AWGR_LINK_IP"

# Docker до 28 даёт интерфейсу связи один и тот же адрес оборудования при каждом запуске (выводит его из IP): вход, который
# его помнит, слал трафик клиентов сюда ещё до правил ниже — мимо «Блокировать» и выходов (проверка Ф, Ф1-02). Новый
# случайный адрес — первым делом: прежний ведёт в никуда, вход спросит заново и получит ответ только после правил (адрес
# готовности). Docker 28 и новее и так дают случайный — второй раз ничего не меняет
if [ -n "$LINK" ]; then
  mac=$(od -An -N5 -tx1 /dev/urandom 2>/dev/null | tr -s ' \n' ':' | sed 's/^://; s/:$//')
  if [ -z "$mac" ] || ! ip link set dev "$LINK" address "02:$mac" 2>/dev/null; then
    echo "AWG Router: the link keeps its hardware address"
  fi
fi

ok=0
if [ -n "$LINK" ] && [ -f "$D/awgr-hold.nft" ] && command -v nft >/dev/null 2>&1; then
  if sed "s/@LINK@/$LINK/g" "$D/awgr-hold.nft" | nft -f -; then
    ok=1
  else
    echo "AWG Router rules were not applied: clients wait for the panel"
  fi
fi
# IPv6 — отдельной командой: без IPv6 в ядре эта таблица не встанет, а правила выше — должны
if [ -n "$LINK" ] && [ -f "$D/awgr-hold6.nft" ] && command -v nft >/dev/null 2>&1; then
  sed "s/@LINK@/$LINK/g" "$D/awgr-hold6.nft" | nft -f - 2>/dev/null || echo "AWG Router IPv6 rules were not applied"
fi

# маршруты к подсетям клиентов — через постоянный адрес их входа; mtu — сколько входит в его туннель: «пакет велик» сайту отвечает
# маршрутизатор, у которого есть запись соединения, а не вход своей сетью Docker (Я1а.10)
if [ -n "$LINK" ] && [ -f "$D/routes" ]; then
  while read -r net via mtu; do
    [ -n "$net" ] && [ -n "$via" ] && ip route replace "$net" via "$via" dev "$LINK" ${mtu:+mtu lock "$mtu"}
  done < "$D/routes"
fi

if [ "$ok" = 1 ]; then
  ip addr add "$AWGR_READY_IP/${AWGR_LINK_PREFIX:-28}" dev "$LINK" 2>/dev/null
  # входы могли помнить прежний адрес оборудования (маршрутизатор пересоздан): объявить новый сразу
  if command -v arping >/dev/null 2>&1; then
    arping -q -U -c 2 -I "$LINK" -s "$AWGR_READY_IP" "$AWGR_READY_IP" >/dev/null 2>&1 || true
  fi
  echo "AWG Router: ready ($AWGR_READY_IP on $LINK)"
fi

# Docker останавливает маршрутизатор (перезапуск его или самого Docker, обновление): туннели выходов — прочь сейчас. Сокет туннеля
# обратного выхода — в сети хоста, а эта сеть живёт, пока в ней есть незакрытое соединение программ панели (~105 с без единого
# процесса), и всё это время порт был занят прежним туннелем: выход ждал почти две минуты (Щ3.06). Без exec: после него ловушки нет
leave() {
  for i in $(ip -o link show 2>/dev/null | sed -nE 's/^[0-9]+: (awgr[0-9]+)[@:].*/\1/p'); do ip link del "$i" 2>/dev/null; done
  exit 0
}
trap leave TERM INT
tail -f /dev/null &
wait $!
