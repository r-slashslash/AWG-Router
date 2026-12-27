#!/usr/bin/env bash
# Файл «до панели» режима хоста загружает nft самой системы: случайные файлы на настоящих nft дистрибутивов; и читает ли старый nft набор, который поставил nft панели.
#   bash nfts.sh <папка с файлами> <образ панели>
set -u
F=$1 PANEL=$2
modprobe -a nft_queue nft_nat nft_masq nft_reject_inet nft_ct nft_limit 2>/dev/null
for os in ubuntu:20.04 ubuntu:22.04 ubuntu:24.04 debian:11 debian:12 debian:13; do
  n=nf-$(echo $os | tr ':.' '--')
  docker rm -f "$n" >/dev/null 2>&1
  docker run -d --name "$n" --privileged -v "$F:/f:ro" "$os" sleep 3000 >/dev/null || { echo "RESULT note [nft] $os: no image"; continue; }
  docker exec "$n" sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends nftables' >/tmp/apt.$n 2>&1 || { echo "RESULT note [nft] $os: apt: $(tail -n 1 /tmp/apt.$n | cut -c1-160)"; docker rm -f "$n" >/dev/null; continue; }
  v=$(docker exec "$n" nft --version | awk '{print $2}')
  docker exec "$n" sh -c 'ok=0; bad=0; for f in /f/hold-*.nft /f/hold6.nft; do nft flush ruleset; if nft -f $f 2>/tmp/e && nft list ruleset >/tmp/l 2>/tmp/e; then ok=$((ok+1)); else bad=$((bad+1)); [ $bad -le 2 ] && echo "   $f: $(head -c 300 /tmp/e | tr "\n" " ")"; fi; done; nft flush ruleset; echo "loaded $ok, refused $bad"' >/tmp/o.$n 2>&1
  r=$(tail -n 1 /tmp/o.$n); case "$r" in *"refused 0"*) k=PASS;; *) k=FAIL;; esac
  echo "RESULT $k [nft] $os (nft $v): the «before the panel» files of host mode — $r"; grep '^   ' /tmp/o.$n
  # набор в силе ставит nft из образа панели в ту же сеть; служба сервера перед запуском спрашивает его nft системы (ExecStartPre)
  docker exec "$n" sh -c 'mkdir -p /tmp/x' ; good=0; crash=0
  for f in "$F"/live-*.nft; do
    b=$(basename "$f")
    docker exec "$n" nft flush ruleset 2>/dev/null || docker run --rm --privileged --network "container:$n" --entrypoint nft "$PANEL" flush ruleset
    docker run --rm --privileged --network "container:$n" -v "$F:/f:ro" --entrypoint nft "$PANEL" -f "/f/$b" 2>/tmp/le || { echo "   the panel's own nft: $b $(head -c 200 /tmp/le)"; continue; }
    docker exec "$n" sh -c '! nft list table ip awgr >/dev/null 2>/tmp/e'; rc=$?
    if [ $rc = 1 ]; then good=$((good+1)); else crash=$((crash+1)); [ $crash -le 2 ] && echo "   $b: the system's nft can't read the panel's table: $(docker exec "$n" sh -c 'nft list table ip awgr >/dev/null; echo code $?' 2>&1 | head -c 200)"; fi
  done
  [ $crash = 0 ] && k=PASS || k=FAIL
  echo "RESULT $k [nft] $os (nft $v): the service sees the panel's table (else it would load its own file over it) — read $good, not read $crash"
  docker rm -f "$n" >/dev/null
done
