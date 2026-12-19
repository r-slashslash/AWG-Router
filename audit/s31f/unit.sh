#!/bin/bash
# unit.sh <папка-копия> <лог> [nobody] — полный прогон в копии
d=${1:?}; l=${2:?}
rm -rf "/tmp/${d:?}" && mkdir "/tmp/$d" && cd /home/claude/awg-router && tar --exclude=./.git --exclude=__pycache__ -cf - . | tar -xf - -C "/tmp/$d" && chmod -R a+rwX "/tmp/$d"
cd "/tmp/$d"
if [ "$3" = nobody ]; then runuser -u nobody -- env HOME=/tmp AWGR_PREV_SRC=/tmp/prev126 python3 -W always::ResourceWarning -m unittest discover tests > "$l" 2>&1
else AWGR_PREV_SRC=/tmp/prev126 python3 -W always::ResourceWarning -m unittest discover tests > "$l" 2>&1; fi
echo "rc $?" >> "$l"
