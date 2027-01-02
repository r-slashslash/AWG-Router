#!/usr/bin/env bash
# ВРЕМЕННО, Я чат 4б: pebble (сервер ACME для проверок) и проверочный Let's Encrypt. lego.sh <образ панели>
set -uo pipefail
img=$1; here="$(cd "$(dirname "$0")" && pwd)"; mkdir -p /tmp/c
curl -fsSL --retry 3 -o /tmp/c/ca.pem https://raw.githubusercontent.com/letsencrypt/pebble/main/test/certs/pebble.minica.pem
docker run -d --name pebble --network host -e PEBBLE_VA_ALWAYS_VALID=1 -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 ghcr.io/letsencrypt/pebble:latest >/dev/null; sleep 5; docker logs pebble 2>&1 | tail -3
run() { # $1 сервер ACME, дальше — доводы lego.py
  local s=$1 ca=(); shift; case "$s" in *14000*) ca=(-e LEGO_CA_CERTIFICATES=/c/ca.pem);; esac
  docker run --rm --network host -e ACME_SERVER="$s" -e ACME_HTTP_PORT=5002 -e TLS_MODE=letsencrypt -e ACME_PROFILE= "${ca[@]}" -v /tmp/acme:/data -v /tmp/c:/c:ro -v "$here:/w:ro" --entrypoint python3 "$img" /w/lego.py "$@" 2>&1 | grep -E "RESULT|Error|WARNING" | cut -c1-900
}
P=https://localhost:14000/dir; L=https://acme-staging-v02.api.letsencrypt.org/directory
echo "== pebble: the first try is cut off"
iptables -I OUTPUT -p tcp --dport 14000 -j DROP; ip6tables -I OUTPUT -p tcp --dport 14000 -j DROP; run $P cut; iptables -D OUTPUT -p tcp --dport 14000 -j DROP; ip6tables -D OUTPUT -p tcp --dport 14000 -j DROP
run $P again; run $P again
for w in json key empty; do echo "== pebble: $w is torn"; run $P again $w; done
echo "== Let's Encrypt staging: the first try is cut off"
rm -rf /tmp/acme; iptables -I OUTPUT -p tcp --dport 443 -j DROP; NAME=audit-ya.example.com run $L cut; iptables -D OUTPUT -p tcp --dport 443 -j DROP
run $L staging; run $L staging
