#!/usr/bin/env bash
# Шаг стенда: внутри контейнера LXD (WHERE=lxc) или прямо на машине (WHERE=plain). x.sh <шаг upg.sh> [параметр]
if [ "${WHERE:-lxc}" = plain ]; then
  exec sudo env UPG_LOGS=/root/upg bash audit/upg127/upg.sh container "$@"
fi
exec sudo lxc exec awgr -- env UPG_LOGS=/root/upg bash /root/src/audit/upg127/upg.sh container "$@"
