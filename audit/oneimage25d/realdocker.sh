#!/usr/bin/env bash
# Этап 2.5, часть 3 (временная ветка audit-tmp-25d; в v1.27.0 не уходит): куски install.sh с одним образом — на настоящем
# Docker машины GitHub. $1 — ссылка на образ ветки в ghcr.io по отпечатку (собран и подписан шагом выше).
# Печатает строки RESULT: что скачано, какие имена у одного Id, точка входа своего контейнера, и как настоящий Docker
# снимает имена и образы — то же, что решает поддельный Docker тестов (tests/fake_docker_p5.py): сверка подделки.
set -uo pipefail
REF="$1"
W="$(mktemp -d)"; mkdir -p "$W/data" "$W/awg-server/data"
cut_fn() { # функция из install.sh: однострочная — её строка, иначе до первой строки «}»
  awk -v n="$1() {" 'index($0, n) == 1 {p = 1; print; if ($0 ~ /}[[:space:]]*$/) exit; next} p {print} p && /^}$/ {exit}' install.sh
}
fns() { for f in "$@"; do cut_fn "$f"; done; }
HEAD='step() { echo "STEP $1"; }; ok() { echo "OK $1"; }; warn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }
buildx_ver() { docker buildx version 2>/dev/null | head -1; }; IMAGE=awg-router:latest; ROUTER=awg-router-net; SRV_NAME=amnezia-awg2'
res() { echo "RESULT $*"; }
tags() { docker image inspect -f '{{join .RepoTags " "}}' "$1" 2>/dev/null || echo GONE; }
clean() {
  docker rm -f amnezia-awg2 awg-router-wg awg-router-socks awg-router-net amnezia-awg2-moved-20261213-101010 >/dev/null 2>&1
  for i in $(docker images -q --no-trunc | sort -u); do docker image rm -f "$i" >/dev/null 2>&1; done
}

# 1) одно скачивание и имена одного образа (как у установщика: panel_image, server_image)
clean
printf 'PANEL_IMAGE=%s\n' "$REF" >"$W/IMAGES"
out="$(DIR="$W" LOG="$W/data/build.log" bash -c "$HEAD
$(fns image_ref docker_arch pull_image build_image no_ready_image last_line with_spinner panel_image server_image)
panel_image; server_image; docker tag \"\$ROUTER\" \"\$SRV_NAME\"" 2>&1)"
echo "$out" | sed 's/^/  /'
id="$(docker image inspect -f '{{.Id}}' awg-router:latest)"
res "pulls: $(echo "$out" | grep -c 'STEP Downloading the panel') builds: $(echo "$out" | grep -c 'STEP Building')"
res "one id under every name: $([ "$(docker image inspect -f '{{.Id}}' awg-router-net)" = "$id" ] && [ "$(docker image inspect -f '{{.Id}}' amnezia-awg2)" = "$id" ] && echo yes || echo NO)"
res "arch: $(docker image inspect -f '{{.Architecture}}' "$id") (machine $(uname -m))"
res "image config: Entrypoint=$(docker image inspect -f '{{json .Config.Entrypoint}}' "$id") Healthcheck=$(docker image inspect -f '{{json .Config.Healthcheck}}' "$id") Volumes=$(docker image inspect -f '{{json .Config.Volumes}}' "$id")"

# 2) свой контейнер — как его делает установщик (run_server_container): своя точка входа, проверки здоровья нет
printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.1.0/24\nListenPort = 41234\n' "$(docker run --rm --entrypoint awg "$id" genkey)" >"$W/awg-server/data/awg0.conf"
SRV_DATA="$W/awg-server/data" AWG_PORT=41234 LINK_NET=awgr-link DIR="$W" bash -c "$HEAD
$(fns link_input_ip router_up own_session last_line run_server_container)
EXTRA_NETS=(); run_server_container" >"$W/run.log" 2>&1
sleep 5
res "own container: Entrypoint=$(docker inspect -f '{{json .Config.Entrypoint}}' amnezia-awg2) Cmd=$(docker inspect -f '{{json .Config.Cmd}}' amnezia-awg2) Healthcheck=$(docker inspect -f '{{json .Config.Healthcheck}}' amnezia-awg2) health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' amnezia-awg2)"
res "own container first process: $(docker top amnezia-awg2 -eo args 2>/dev/null | sed -n 2p) | status $(docker inspect -f '{{.State.Status}}' amnezia-awg2) | panel inside running: $(docker top amnezia-awg2 -eo args 2>/dev/null | grep -c 'app.main')"
res "own container awg0: $(docker exec amnezia-awg2 ip link show awg0 >/dev/null 2>&1 && echo up || echo DOWN)"
res "anonymous volumes: $(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}' amnezia-awg2 | wc -w)"

# 3) удаление образа: настоящий Docker против того, что решает подделка
G="$(fns image_gone panel_image_gone)"
scenario() { # $1 имя, $2 состояние контейнера amnezia-awg2: running | exited | none | moved
  clean
  docker pull -q "$REF" >/dev/null; docker tag "$REF" awg-router:latest; docker tag awg-router:latest amnezia-awg2
  local i; i="$(docker image inspect -f '{{.Id}}' awg-router:latest)"
  case "$2" in
    running|exited) docker run -d --name amnezia-awg2 --entrypoint sleep amnezia-awg2 600 >/dev/null
                    [ "$2" = exited ] && docker stop -t 1 amnezia-awg2 >/dev/null ;;
    moved) docker create --name amnezia-awg2-moved-20261213-101010 --entrypoint sleep amnezia-awg2 600 >/dev/null ;;
  esac
  echo "  containers: $(docker ps -a --format '{{.Names}}:{{.Image}}:{{.State}}' | tr '\n' ' ')"
  bash -x -c "$HEAD
$G
panel_image_gone" 2>&1 | grep -E '^\+ (docker|image_gone|\[)' | sed 's/^/    /'
  res "uninstall ($1): $(tags "$i") | $(docker image inspect "$i" >/dev/null 2>&1 && echo STAYS || echo GONE)"
}
scenario "kept own running" running
scenario "kept own stopped" exited
scenario "nothing uses it" none
scenario "a copy set aside" moved

# 4) как Docker снимает имена: -f по Id у работающего и у остановленного, по имени без -f, по Id без -f
probe() { # $1 имя, $2 running|exited, $3 команда
  clean
  docker pull -q "$REF" >/dev/null; docker tag "$REF" awg-router:latest; docker tag awg-router:latest amnezia-awg2
  local i; i="$(docker image inspect -f '{{.Id}}' awg-router:latest)"
  docker run -d --name amnezia-awg2 --entrypoint sleep amnezia-awg2 600 >/dev/null
  [ "$2" = exited ] && docker stop -t 1 amnezia-awg2 >/dev/null
  eval "$3" >/dev/null 2>&1; local rc=$?
  res "docker ($1, container $2): rc=$rc names: $(tags "$i")"
}
probe "rm -f by Id" running 'docker image rm -f "$i"'
probe "rm -f by Id" exited 'docker image rm -f "$i"'
probe "rm by Id" exited 'docker image rm "$i"'
probe "rm by name" running 'docker image rm awg-router:latest'
probe "rm by the last name" exited 'docker image rm awg-router:latest; docker image rm amnezia-awg2'
clean
