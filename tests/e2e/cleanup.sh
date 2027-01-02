#!/usr/bin/env bash
# Убирает за tests/e2e/upgrade.sh всё, что ставит install.sh: панель, её образы, правила
# маршрутизации, сервер AmneziaWG (контейнер amnezia-awg2 или awg-quick@awg0 на хосте).
# ТОЛЬКО для тестовой машины: удаляет сервер AmneziaWG вместе с клиентами. Docker остаётся.
set -u
DIR=/opt/awg-router

if [ -f "$DIR/docker-compose.yml" ] && command -v docker >/dev/null; then
  (cd "$DIR" && docker compose down --remove-orphans) || true
  # правила маршрутизации панели на сервере AWG — так же, как `awg-router uninstall`. Только если образ панели есть:
  # после `awg-router uninstall` с оставленным сервером его нет, и compose собрал бы панель на месте (0,6 ГБ кэша
  # сборки на VPS за два прогона, З9 проверки З), а правила уже убрало то удаление
  if docker image inspect awg-router:latest >/dev/null 2>&1; then
    (cd "$DIR" && timeout 120 docker compose run --rm --no-deps -T awg-router python3 -m app.uninstall) || true
  fi
fi
if command -v docker >/dev/null; then
  # 1.27.0: и маршрутизатор режима контейнера с его томом и сетью связи, и входы WireGuard и SOCKS5 (этап 2.4: порт
  # прокси держит его программа — без контейнера порт закрыт)
  for c in $(docker ps -aq --filter name='^awg-router$' --filter name='^amnezia-awg2' --filter name='^awg-router-net$' \
             --filter name='^awg-router-wg$' --filter name='^awg-router-socks$' 2>/dev/null); do
    docker rm -f "$c" || true
  done
  docker volume rm awgr-router 2>/dev/null || true
  docker network rm awgr-link 2>/dev/null || true
  # сеть своего адреса «Напрямую» (1.25.0) — по метке: имя у каждой своё
  for n in $(docker network ls -q --filter label=awg-router.addr 2>/dev/null); do docker network rm "$n" || true; done
  for i in $(docker images -q awg-router; docker images -q amnezia-awg2; docker images -q awg-router-net
             docker images -q 'ghcr.io/r-slashslash/awg-router'); do
    docker image rm -f "$i" || true
  done
fi

# сервер AmneziaWG на хосте и сервер WireGuard на хосте (1.27.0, режим хоста)
systemctl disable --now awg-router-wg 2>/dev/null || true
systemctl disable --now awg-quick@awg0 2>/dev/null || true
rm -f /etc/systemd/system/awg-quick@.service /etc/systemd/system/awg-router-wg.service && systemctl daemon-reload 2>/dev/null || true
ip link del awg0 2>/dev/null || true
ip link del awgw0 2>/dev/null || true
# кабель входа SOCKS5 режима хоста (этап 2.4, часть 3в2: уходит с контейнером, но и без него)
ip link del awgs0 2>/dev/null || true
# Правила файрвола и таблицы — по образцу имени, а не списком (Я8а.38): список отставал от кода, таблицы 1.27.0 оставались
# после панели, которая не убрала за собой сама (убита, образа нет), и следующая проверка шла по чужому следу.
# iptables: пометка awgr-…, интерфейсы клиентов (DNS на сервере, посредник, пересылка), метка выхода SOCKS5 и NAT подсетей
# серверов (подсети — из их файлов, поэтому до удаления папок)
nets=$(grep -rhsE '^Address *=' "$DIR/awg-server" /etc/amnezia 2>/dev/null | python3 -c 'import ipaddress, re, sys
for x in re.findall(r"(?:\d+\.){3}\d+/\d+", sys.stdin.read()): print("-s", ipaddress.ip_interface(x).network)' 2>/dev/null | sort -u)
ours='--comment "?awgr-|-[io] (awg0|awgw0|awgs0)( |$)|--mark 0x2000/0xffffff00'
for t in iptables ip6tables; do
  command -v "$t" >/dev/null || continue
  for c in "filter INPUT" "filter FORWARD" "nat POSTROUTING"; do
    { "$t" -t "${c% *}" -S "${c#* }" 2>/dev/null | grep -E -- "$ours"
      [ -z "$nets" ] || [ "$c" != "nat POSTROUTING" ] || "$t" -t nat -S POSTROUTING 2>/dev/null | grep -F -- "$nets" | grep -vE -- "$ours"
    } | sed 's/^-A /-D /' | while read -r r; do
      # shellcheck disable=SC2086
      "$t" -t "${c% *}" $r 2>/dev/null || true
    done
  done
done
nft list tables 2>/dev/null | grep -oE '[a-z0-9]+ awgr[a-z0-9_]*$' | while read -r f t; do nft delete table "$f" "$t" || true; done
while ip rule del priority 19990 2>/dev/null; do :; done
for l in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^awgr[0-9]+' | cut -d@ -f1); do
  ip link del "$l" || true
done
ip rule show 2>/dev/null | awk -F: '$1 >= 20000 && $1 < 21000 {print $1}' | while read -r p; do
  ip rule del priority "$p" || true
done
# свой адрес сервера, добавленный панелью (режим хоста): метка <интерфейс>:awgr
ip -o -4 addr show 2>/dev/null | awk '$0 ~ /:awgr/ {print $2, $4}' | while read -r d a; do ip addr del "$a" dev "$d" || true; done
rm -rf "$DIR" /etc/amnezia /usr/local/bin/awg /usr/local/bin/awg-quick /usr/local/bin/amneziawg-go \
       /usr/local/bin/wg /usr/local/bin/wg-quick /usr/local/bin/awg-router /usr/local/lib/awg-router \
       /etc/modules-load.d/amneziawg.conf /etc/modprobe.d/awg-router-amneziawg.conf \
       /etc/sysctl.d/90-awg-router.conf /etc/sysctl.d/90-awg-router-panic.conf /run/awgr-rules
echo "cleaned"
