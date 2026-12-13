#!/usr/bin/env bash
# Этап 2.5, часть 3: как этот Docker снимает имена и удаляет образ (хранилище образов: graphdriver или containerd) —
# подробно, с выводом каждой команды. $1 — ссылка на образ ветки по отпечатку.
set -uo pipefail
REF="$1"
echo "RESULT docker $(docker version --format '{{.Server.Version}}') driver: $(docker info -f '{{.Driver}} {{json .DriverStatus}}')"
show() { echo "  # $*"; "$@" 2>&1 | sed 's/^/    /'; echo "    rc=${PIPESTATUS[0]}"; }
state() {
  local i="$1"
  echo "  state: inspect=$(docker image inspect -f '{{json .RepoTags}} {{json .RepoDigests}}' "$i" 2>&1 | head -1)"
  echo "  images -a:"; docker image ls -a --digests --no-trunc | sed 's/^/    /'
}
clean() {
  docker rm -f $(docker ps -aq) >/dev/null 2>&1
  for i in $(docker images -aq --no-trunc | sort -u); do docker image rm -f "$i" >/dev/null 2>&1; done
  docker image prune -af >/dev/null 2>&1
}
fresh() { clean; docker pull -q "$REF" >/dev/null; docker tag "$REF" awg-router:latest; docker tag awg-router:latest amnezia-awg2
  docker image inspect -f '{{.Id}}' awg-router:latest; }

echo "=== A: rm -f by Id, nothing uses it"
i=$(fresh); state "$i"; show docker image rm -f "$i"; state "$i"
r=$(docker image inspect "$i" >/dev/null 2>&1 && echo STAYS || echo GONE); echo "RESULT A rm -f by Id, unused: $r"
echo "=== B: untag panel name, then rm -f by Id, nothing uses it (panel_image_gone)"
i=$(fresh); show docker image rm awg-router:latest; state "$i"; show docker image rm -f "$i"; state "$i"
r=$(docker image inspect "$i" >/dev/null 2>&1 && echo STAYS || echo GONE); echo "RESULT B untag + rm -f by Id, unused: $r"
echo "=== C: rm by Id (no -f), only a digest left, unused (old image after an update)"
i=$(fresh); docker image rm awg-router:latest >/dev/null; docker image rm amnezia-awg2 >/dev/null; state "$i"; show docker image rm "$i"; state "$i"
r=$(docker image inspect "$i" >/dev/null 2>&1 && echo STAYS || echo GONE); echo "RESULT C rm by Id, digest only, unused: $r"
echo "=== D: rm by Id (no -f), digest only, stopped container uses it"
i=$(fresh); docker create --name px --entrypoint sleep amnezia-awg2 600 >/dev/null
docker image rm awg-router:latest >/dev/null; docker image rm amnezia-awg2 >/dev/null 2>&1; state "$i"; show docker image rm "$i"; state "$i"
r=$(docker image inspect "$i" >/dev/null 2>&1 && echo STAYS || echo GONE); echo "RESULT D rm by Id, digest only, stopped user: $r"
echo "=== E: rm -f by Id, stopped container uses it"
i=$(fresh); docker create --name px --entrypoint sleep amnezia-awg2 600 >/dev/null; show docker image rm -f "$i"; state "$i"
echo "RESULT E rm -f by Id, stopped user: names=$(docker image inspect -f '{{json .RepoTags}}' "$i" 2>/dev/null || echo GONE) start=$(docker start px >/dev/null 2>&1 && echo ok || echo FAILS)"
echo "=== F: ancestor filter by Id"
i=$(fresh); docker create --name py --entrypoint sleep amnezia-awg2 600 >/dev/null
echo "RESULT F ancestor by Id: $(docker ps -aq --filter "ancestor=$i" | wc -l) by short: $(docker ps -aq --filter "ancestor=${i:7:12}" | wc -l)"
echo "=== G: rm by name, container uses the image, other names left"
i=$(fresh); docker run -d --name pz --entrypoint sleep amnezia-awg2 600 >/dev/null; show docker image rm awg-router:latest; state "$i"
echo "RESULT G rm by name, others left: $(docker image inspect -f '{{json .RepoTags}}' "$i")"
echo "=== H: rm by name — the last name, stopped container uses it"
i=$(fresh); docker create --name pw --entrypoint sleep amnezia-awg2 600 >/dev/null; docker image rm awg-router:latest >/dev/null
show docker image rm amnezia-awg2; state "$i"
echo "RESULT H rm by the last name, stopped user: $(docker image inspect -f '{{json .RepoTags}}' "$i" 2>/dev/null || echo GONE)"
echo "=== I: system df after clean"
clean; docker system df | sed 's/^/  /'
echo "=== J: panel_image_gone by hand, nothing uses it"
i=$(fresh); show docker image rm awg-router:latest; show docker ps -aq --filter "ancestor=$i"; show docker image rm -f "$i"; state "$i"
echo "RESULT J panel_image_gone by hand, unused: $(docker image inspect "$i" >/dev/null 2>&1 && echo STAYS || echo GONE)"
echo "=== K: the installer's own functions, nothing uses it"
i=$(fresh)
cut_fn() { awk -v n="$1() {" 'index($0, n) == 1 {p = 1; print; if ($0 ~ /}[[:space:]]*$/) exit; next} p {print} p && /^}$/ {exit}' install.sh; }
bash -x -c "IMAGE=awg-router:latest
$(cut_fn image_gone)
$(cut_fn panel_image_gone)
panel_image_gone" 2>&1 | sed 's/^/    /'
echo "RESULT K installer functions, unused: $(docker image inspect "$i" >/dev/null 2>&1 && echo STAYS || echo GONE)"
