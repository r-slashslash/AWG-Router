#!/bin/bash
# new nft (the panel image's Alpine) loads the table; the system's nft of each old distribution reads it in the same network
set -u
D=$(mktemp -d); chmod 755 "$D"; python3 audit/ya13/oldnft.py "$D" || exit 1
docker build -q -t newnft - <<X
FROM alpine:3.25
RUN apk add --no-cache nftables
X
for i in debian:11 debian:12 debian:13 ubuntu:20.04 ubuntu:22.04 ubuntu:24.04; do
  docker build -q -t "old-${i/:/-}" - <<X >/dev/null || echo "RESULT $i image FAILED"
FROM $i
RUN apt-get update -qq && apt-get install -y -qq nftables >/dev/null
X
done
for f in plain shared fixed; do
  docker rm -f ns >/dev/null 2>&1; docker run -d --name ns --cap-add NET_ADMIN -v "$D:/d:ro" newnft sleep 900 >/dev/null
  docker exec ns nft -f /d/$f.nft; echo "RESULT $f load by $(docker exec ns nft --version | head -1) rc=$?"
  for i in debian:11 debian:12 debian:13 ubuntu:20.04 ubuntu:22.04 ubuntu:24.04; do
    for cmd in "nft list ruleset" "nft list tables" "nft add table inet mine"; do
      docker run --rm --network container:ns --cap-add NET_ADMIN "old-${i/:/-}" sh -c "$cmd" >/tmp/o 2>/tmp/e; rc=$?
      echo "RESULT $f | $i | $cmd | rc=$rc | $(wc -l </tmp/o) lines | $(tail -1 /tmp/e | cut -c1-120)"
    done
  done
done
for i in debian:11 debian:12 debian:13 ubuntu:20.04 ubuntu:22.04 ubuntu:24.04; do echo "RESULT version $i $(docker run --rm "old-${i/:/-}" nft --version)"; done
