#!/usr/bin/env bash
# Шаг стенда внутри контейнера LXD: x.sh <шаг upg.sh> [параметр]
exec sudo lxc exec awgr -- env UPG_LOGS=/root/upg bash /root/src/audit/upg127/upg.sh container "$@"
