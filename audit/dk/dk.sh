#!/usr/bin/env bash
# ВРЕМЕННЫЙ: Docker после неудачного запуска (порт занят) — публикует ли порт следующий запуск и чем это лечится. Root.
sudo_() { "$@"; }
hold() { python3 -c "
import socket,time,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('0.0.0.0',5353+$1)); print('held',flush=True); time.sleep(600)" >/tmp/h$1 & HP=$!; for i in $(seq 50); do grep -q held /tmp/h$1 && break; sleep 0.1; done; }
free() { kill $HP; wait $HP 2>/dev/null; }
st() { echo "   $1: $(docker inspect -f '{{.State.Status}} ports {{json .NetworkSettings.Ports}} nets {{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' $N) | ss: $(ss -Hlnu | grep -c ":$P ")"; }
echo "docker $(docker version -f '{{.Server.Version}}')"
docker network create -d bridge --internal dklink >/dev/null
docker pull -q alpine:3.22 >/dev/null
i=0
try() { # $1 — сети: one|two; дальше — лечение
  i=$((i+1)); N=dk$i; P=$((5353+i)); local nets=$1 cure=$2; shift
  docker create --name $N -p $P:$P/udp alpine:3.22 sleep 1000 >/dev/null; [ "$nets" = two ] && docker network connect dklink $N
  echo "== $nets, $cure"
  docker start $N >/dev/null; st "first start"; docker stop -t 1 $N >/dev/null
  hold $i; docker start $N >/dev/null 2>/tmp/e; echo "   busy start: rc=$? $(tail -c 90 /tmp/e)"; st "after the refusal"
  case $cure in
    busyagain) docker start $N >/dev/null 2>/tmp/e; echo "   busy again: rc=$? $(tail -c 60 /tmp/e)"; st "started again while busy"; free; docker stop -t 1 $N >/dev/null; docker start $N; st "freed, stop and start";;
    plain) free; docker start $N >/dev/null; st "freed, start"; docker stop -t 1 $N >/dev/null; docker start $N >/dev/null; st "then stop and start";;
    restart) free; docker start $N >/dev/null; docker restart -t 1 $N >/dev/null; st "freed, start and restart";;
    stopfirst) free; docker stop -t 1 $N >/dev/null; docker start $N >/dev/null; st "freed, stop (not running) and start";;
    disc) free; docker network disconnect -f bridge $N 2>/tmp/e; echo "   disconnect rc=$? $(tail -c 80 /tmp/e)"; docker network connect bridge $N 2>/tmp/e; echo "   connect rc=$? $(tail -c 80 /tmp/e)"; docker start $N >/dev/null; st "freed, bridge off and on, start";;
  esac
  docker rm -f $N >/dev/null
}
for n in one two; do for c in busyagain plain restart stopfirst disc; do try $n $c; done; done
