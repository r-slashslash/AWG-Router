#!/usr/bin/env bash
# Поставить панель из кода ветки настоящим установщиком (без audit/). MODE=container|host ACCESS=public|ssh. Журнал — в файл: адрес машины не печатается.
set -uo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; DIR=/opt/awg-router
git -c safe.directory='*' -C "$SRC" diff --quiet ba4ea098a648a04034fa53e6d7535fc0179ae7b1 HEAD -- app install.sh tests awg-server Dockerfile 2>/dev/null && echo "code = ba4ea09"
. "$SRC/tests/e2e/secrets.sh"
mkdir -p "$DIR" && git -c safe.directory='*' -C "$SRC" archive HEAD | tar -x -C "$DIR" && rm -rf "$DIR/audit"
for h in acme-v02.api.letsencrypt.org; do echo "127.0.0.1 $h" >>/etc/hosts; done      # настоящий Let's Encrypt не трогаем
systemctl disable --now nginx apache2 2>/dev/null
AWGR_INSTALL="$MODE" AWGR_ACCESS="$ACCESS" AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >/root/install.log 2>&1; rc=$?
hide_secrets "$DIR"; echo "install ($MODE, $ACCESS): rc=$rc"
[ "$rc" = 0 ] || { grep -vE '([0-9]{1,3}\.){3}[0-9]{1,3}' /root/install.log | tail -30; exit 1; }
sed -i 's/driver: *"\{0,1\}none"\{0,1\}/driver: json-file/' "$DIR/docker-compose.yml"
docker ps --format '{{.Names}} {{.Status}}'
