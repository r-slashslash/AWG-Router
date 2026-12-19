#!/usr/bin/env bash
# Временный стенд этапа 3.1, части 2б (#89): куда распределяются клиенты балансировки после запуска панели.
# Настоящая установка панели из этой копии, три настоящих выхода AmneziaWG (контейнеры с разной задержкой), 30 клиентов.
set -uo pipefail
MODE="${ST_MODE:-container}"
DIR=/opt/awg-router
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOGS=/tmp/st-logs; mkdir -p "$LOGS"
. "$SRC/tests/e2e/secrets.sh"
modprobe sch_netem 2>/dev/null || { apt-get install -y -qq "linux-modules-extra-$(uname -r)" >/dev/null 2>&1; modprobe sch_netem; }
mkdir -p "$DIR"
tar -C "$SRC" --exclude=.git -cf - . | tar -C "$DIR" -xf -
[ -z "${ST_OLD:-}" ] || sed -i 's/bal_wait=() if hold else self.bal_wait(st))/bal_wait=())/' "$DIR/app/engine/routes.py"
AWGR_INSTALL="$MODE" AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1 \
  || { tail -30 "$LOGS/install.log"; exit 1; }
hide_secrets "$DIR"
IMG=$(docker container inspect -f '{{.Config.Image}}' awg-router)
echo "installed, $MODE, image $IMG"
host=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
A() { docker run --rm --entrypoint awg "$IMG" "$@"; }
AI() { docker run --rm -i --entrypoint awg "$IMG" "$@"; }
n=0
for ms in ${ST_RTT:-5 60 150}; do
  n=$((n + 1))
  sk=$(A genkey); sp=$(AI pubkey <<<"$sk"); ck=$(A genkey); cp=$(AI pubkey <<<"$ck")
  echo "::add-mask::$sk"; echo "::add-mask::$ck"
  mkdir -p "$LOGS/ex$n"
  printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\n' "$sk" "$cp" >"$LOGS/ex$n/awg0.conf"
  docker run -d --name "ex$n" --restart unless-stopped --cap-add NET_ADMIN --device /dev/net/tun -p "5300$n:51820/udp" \
    -v "$LOGS/ex$n:/c:ro" -v "$SRC/audit/bal:/s:ro" --entrypoint sh "$IMG" -c "tc qdisc add dev eth0 root netem delay ${ms}ms; amneziawg-go awg0 && awg setconf awg0 /c/awg0.conf && ip addr add 10.99.$n.1/24 dev awg0 && ip link set awg0 up && ip addr add 198.51.100.80/32 dev lo && exec python3 -u /s/site.py E$n" >/dev/null
  printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.%s.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s:5300%s\n' "$ck" "$n" "$sp" "$host" "$n" >"$LOGS/ex$n.conf"
done
sleep 2
docker exec ex1 awg show | sed 's/[A-Za-z0-9+\/]\{42,\}=*/***/g'
E() { grep -E "^$1=" "$DIR/.env" | tail -1 | cut -d= -f2-; }
ST_PORT=$(E PANEL_PORT) ST_BASE=$(E PANEL_BASE_PATH) ST_PASS=$(E PANEL_PASSWORD) ST_MODE=$MODE ST_LOGS=$LOGS \
  PYTHONPATH="$SRC" ST_IMG="$IMG" ST_HOST="$host" python3 "$SRC/audit/bal/${ST_KIND:-st}.py"
rc=$?
docker logs --tail 60 awg-router 2>&1 | grep -v 'GET /' | tail -40
exit $rc
