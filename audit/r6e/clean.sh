#!/bin/bash
# clean.sh <host|container> <new|old> — Я8а.38: панель убита вместе с образом, правила и службы на месте, потом tests/e2e/cleanup.sh: что осталось в системе
set -uo pipefail
MODE=$1; WHICH=$2; DIR=/opt/awg-router; L=$(mktemp -d)
say() { echo "RESULT $*"; }
snap() {
  { for t in filter nat mangle; do iptables -t $t -S 2>/dev/null | sed "s/^/ipt $t /"; ip6tables -t $t -S 2>/dev/null | sed "s/^/ipt6 $t /"; done
    nft list tables 2>/dev/null | sed 's/^/nft /'; ip rule show | sed 's/^/rule /'; ip -o link show | awk -F': ' '{print "link " $2}' | sed 's/@.*//' | grep -v 'link veth'; ip -o -4 addr show | awk '{print "addr " $2, $4}'
    ls -d /etc/modules-load.d/* /etc/sysctl.d/* /etc/modprobe.d/* /etc/systemd/system/*.service /opt/* /usr/local/bin/* /usr/local/lib/awg* /etc/amnezia /run/awgr* 2>/dev/null | sed 's/^/file /'
    docker ps -a --format 'container {{.Names}}'; docker network ls --format 'network {{.Name}}'; docker volume ls --format 'volume {{.Name}}'; docker images --format 'image {{.Repository}}'
  } | sort -u; }
envget() { grep -E "^$1=" "$DIR/.env" | tail -1 | cut -d= -f2-; }
api() { python3 - "$1" "$2" "${3:-}" <<PY
import http.cookiejar, json, sys, urllib.request
base = "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/"
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
def call(m, p, body=None):
    r = urllib.request.Request(base + p, method=m, headers={"Content-Type": "application/json"}, data=json.dumps(body).encode() if body is not None else None)
    try: return json.loads(op.open(r, timeout=90).read() or b"{}")
    except urllib.error.HTTPError as e: return {"HTTP": e.code, "why": e.read().decode()[:300]}
call("POST", "login", {"password": "$(envget PANEL_PASSWORD)"})
m, p, b = sys.argv[1:4]
print(json.dumps(call(m, p, json.loads(b) if b else None)))
PY
}
snap >"$L/before"
(cat install.sh | AWGR_SRC_URL="file://$PWD/awg-router.tar.gz" AWGR_INSTALL=$MODE AWGR_ACCESS=ssh AWGR_ENGINE=go bash; exit "${PIPESTATUS[1]}") >"$L/i.log" 2>&1; say "$MODE $WHICH: install rc=$?"
sleep 15
api PUT server '{"awg_on": true, "wg": {"on": true}, "socks": {"on": true}}' | cut -c1-120
for p in awg wg socks; do api POST users "{\"name\": \"c-$p\", \"proto\": \"$p\"}" | cut -c1-60; done
api PUT server '{"panel_dns": true, "confirm": true}' | cut -c1-120
k=$(docker exec awg-router wg genkey); q=$(docker exec awg-router wg genkey | docker exec -i awg-router wg pubkey)
api POST upstreams "$(python3 -c 'import json,sys; print(json.dumps({"name": "rev", "fallback": "block", "config": f"[Interface]\nPrivateKey = {sys.argv[1]}\nAddress = 10.99.0.2/32\nListenPort = 51900\n\n[Peer]\nPublicKey = {sys.argv[2]}\nAllowedIPs = 0.0.0.0/0\n"}))' "$k" "$q")" | cut -c1-100
id=$(api POST lists '{"kind": "domains", "name": "e2e", "source": "blocked.test"}' | python3 -c 'import json,sys; print(json.load(sys.stdin).get("id"))')
api PUT routing "{\"rules\": [{\"lists\": [\"$id\"], \"outbound\": \"block\"}]}" | cut -c1-80
sleep 40
snap >"$L/with"; say "$MODE $WHICH: with the panel: $(comm -13 "$L/before" "$L/with" | wc -l) new lines: $(comm -13 "$L/before" "$L/with" | awk '{print $1}' | sort | uniq -c | tr '\n' ' ')"
comm -13 "$L/before" "$L/with" | grep -E '^(nft|ipt|file|rule)' | cut -c1-170
docker rm -f awg-router >/dev/null; docker image rm -f awg-router:latest >/dev/null 2>&1; docker images -q ghcr.io/r-slashslash/awg-router | sort -u | xargs -r docker image rm -f >/dev/null 2>&1
if [ "$WHICH" = old ]; then git show fc33d15:tests/e2e/cleanup.sh >"$L/cleanup.sh" 2>/dev/null || cp audit/r6e/cleanup-old.sh "$L/cleanup.sh"; else cp tests/e2e/cleanup.sh "$L/cleanup.sh"; fi
bash "$L/cleanup.sh" >"$L/c.log" 2>&1; say "$MODE $WHICH: cleanup rc=$?, $(tail -1 "$L/c.log")"
snap >"$L/after"; left=$(comm -13 "$L/before" "$L/after"); gone=$(comm -23 "$L/before" "$L/after")
say "$MODE $WHICH: left after it: $(printf '%s' "$left" | grep -c .); gone that was there: $(printf '%s' "$gone" | grep -c .)"
printf '%s\n' "$left" | sed '/^$/d; s/^/RESULT left: /' | cut -c1-200; printf '%s\n' "$gone" | sed '/^$/d; s/^/RESULT gone: /' | cut -c1-200
