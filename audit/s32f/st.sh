#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 3.2, часть 3г: поставить панель и гонять dv.py. Root, одноразовая машина или тестовый VPS (там — через audit/s32f/vps).
#   MODE=container|host PANEL_REF=<образ ветки в ghcr.io> bash st.sh install upd|new  — 1.26.0 и обновление на ветку | чистая установка ветки
#   … bash st.sh dv <сценарии через запятую>
set -uo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIR=/opt/awg-router; A=${DV_ARC:-/root/dv-arc}; mkdir -p "$A" "$A/logs"
MODE="${MODE:-container}"
REL_URL=https://github.com/r-slashslash/AWG-Router/releases/download/v1.26.0/awg-router.tar.gz
# shellcheck source=/dev/null
. "$SRC/tests/e2e/secrets.sh"
[ -f "$DIR/.env" ] && hide_secrets "$DIR"
mkarch() { # архив кода с IMAGES на образ ветки
  local d; d=$(mktemp -d); mkdir "$d/awg-router"
  if [ -d "$SRC/.git" ]; then git -c safe.directory='*' -C "$SRC" archive HEAD | tar -x -C "$d/awg-router"; else cp -a "$SRC/." "$d/awg-router/"; fi
  rm -rf "$d/awg-router/audit"; echo "PANEL_IMAGE=$PANEL_REF" >"$d/awg-router/IMAGES"
  tar -czf "$A/branch.tgz" -C "$d" awg-router; rm -rf "$d"
}
inst() { # $1 архив, $2 имя журнала
  mkdir -p "$DIR" && tar -xzf "$1" --strip-components=1 -C "$DIR" || exit 1
  AWGR_INSTALL="$MODE" AWGR_ACCESS=ssh AWGR_ENGINE="${ENGINE:-go}" bash "$DIR/install.sh" </dev/null >"$A/logs/$2.log" 2>&1; local rc=$?
  hide_secrets "$DIR"; echo "install $2 ($MODE): rc=$rc"; [ "$rc" = 0 ] || exit 1
}
case "$1" in
  install)
    [ -e "$DIR" ] && { echo "$DIR exists"; exit 1; }
    mkarch
    if [ "$2" = upd ]; then
      curl -fsSL --retry 5 -o "$A/from.tgz" "$REL_URL" || exit 1
      inst "$A/from.tgz" from
      AWGR_SRC_URL="file://$A/branch.tgz" awg-router update </dev/null >"$A/logs/update.log" 2>&1; rc=$?
      echo "update: rc=$rc"; [ "$rc" = 0 ] || exit 1
    elif [ "$2" = old ]; then curl -fsSL --retry 5 -o "$A/from.tgz" "$REL_URL" || exit 1; inst "$A/from.tgz" from
    else inst "$A/branch.tgz" new; fi
    docker ps --format '{{.Names}} {{.Status}}' ;;
  update)       # поставленный 1.26.0 → этот код (часть 12)
    AWGR_SRC_URL="file://$A/branch.tgz" awg-router update </dev/null >"$A/logs/update.log" 2>&1; rc=$?
    echo "update: rc=$rc"; [ "$rc" = 0 ] || exit 1
    docker ps --format '{{.Names}} {{.Status}}' ;;
  logson)       # журнал панели (по умолчанию его нет): только для стенда
    sed -i 's/driver: *"\{0,1\}none"\{0,1\}/driver: json-file/' "$DIR/docker-compose.yml" && (cd "$DIR" && docker compose up -d awg-router 2>&1 | tail -2)
    docker inspect -f 'log driver: {{.HostConfig.LogConfig.Type}}' awg-router ;;
  dv)
    [ -f "$A/from.tgz" ] || curl -fsSL --retry 5 -o "$A/from.tgz" "$REL_URL"
    MODE=$MODE FROM_URL="file://$A/from.tgz" TO_URL="file://$A/branch.tgz" python3 "$SRC/audit/s32f/dv.py" "$2" ;;
  reinst)       # «убрать всё» и чистая установка ветки
    printf 'yes\n2\n2\n' | timeout 900 script -qec "awg-router uninstall" /dev/null >"$A/logs/reinst-un.log" 2>&1; echo "uninstall: rc=$?"
    [ -e "$DIR" ] && { echo "$DIR is still here"; tail -n 20 "$A/logs/reinst-un.log"; exit 1; }
    inst "$A/branch.tgz" reinst ;;
  clean) python3 "$SRC/audit/s32f/dv.py" clean ;;
esac
