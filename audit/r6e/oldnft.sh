#!/bin/bash
# Набор режима хоста с пределом правила, который делят ядро и программа SOCKS5, читает nft самой системы (Я13а.05): Debian 11, 12, Ubuntu 20.04, 22.04
set -u
D=$(mktemp -d); chmod 755 "$D"; python3 - "$D" <<'P' || exit 1
import os,sys,tempfile
sys.path.insert(0,os.getcwd()); os.environ.setdefault("DATA_DIR",tempfile.mkdtemp())
from app import nftgen
sox={"num":1,"snat":"","mtu":8500,"sox":{"port":10500,"lims":{2:10501}}}; awg={"num":3,"snat":"10.9.0.2","mtu":1280}
for n,sh in (("plain",set()),("shared",{2})):
    t=nftgen.generate(["awg0"],{"a":["1.1.1.0/24"]},[sox,awg],{"rules":[],"default":1},{},labels=True,limits={2:(1000,2000)},host_nft=True,shared=sh)
    assert ("rc_2" in t)==bool(sh)
    open(f"{sys.argv[1]}/{n}.nft","w").write(t)
P
docker pull -q "$PANEL" >/dev/null && docker tag "$PANEL" newnft
echo "RESULT the panel's image: $(docker run --rm --entrypoint sh newnft -c 'nft --version; iptables --version; ip -V; dumb-init --version 2>&1' | tr '\n' ' ')"
sudo modprobe -a nft_ct nft_limit nft_nat nft_masq nft_queue 2>/dev/null
for i in debian:11 debian:12 debian:13 ubuntu:22.04 ubuntu:24.04 ubuntu:26.04; do
  t="old-${i/:/-}"
  docker build -q -t "$t" - <<X >/dev/null || { echo "RESULT note $i: no image"; continue; }
FROM $i
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables >/dev/null 2>&1
X
  for f in plain shared; do
    docker rm -f ns >/dev/null 2>&1; docker run -d --name ns --cap-add NET_ADMIN -v "$D:/d:ro" --entrypoint sleep newnft 900 >/dev/null
    docker exec ns nft -f /d/$f.nft || { echo "RESULT FAIL [oldnft] $f: the panel's own nft refused"; continue; }
    r=$(docker run --rm --network container:ns --cap-add NET_ADMIN "$t" bash -c 'nft --version | cut -d" " -f2; nft list tables >/dev/null 2>&1; echo tables rc=$?; nft list table ip awgr >/dev/null 2>&1; echo table rc=$?; nft add table inet his >/dev/null 2>&1; echo his rc=$?' 2>&1 | tr '\n' ' ')
    case "$r" in *"tables rc=0 table rc=0 his rc=0"*) k=PASS ;; *) k=FAIL ;; esac
    echo "RESULT $k [oldnft] $i, $f: $r"
  done
done
