#!/bin/bash
# проверка Щ, 3.06 (Щ3.01): совет «обновите ядро» на НАСТОЯЩИХ списках apt Debian и Ubuntu: какое ядро поставит команда, которую печатает установщик, и новее ли оно
# работающего. Подделка одна — uname (ядро, заголовков которого в списках уже нет) и какие мета-пакеты стоят (dpkg-query). Функции — install.sh ветки как есть.
set -u
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
cat >/tmp/kreal-in.sh <<'IN'
set -uo pipefail
[ -z "${BP:-}" ] || echo "$BP" >/etc/apt/sources.list.d/bp.list
apt-get update -qq >/dev/null 2>&1
src=$(mktemp); sed -n '/^BOOT_DIR=/,/^install_kernel()/p' /install.sh | sed '$d' >"$src"
warn(){ echo "  MSG: $1"; }; kfail(){ :; }; kernel_apt_update(){ :; }
export AWGR_BOOT=/tmp/boot AWGR_WHY=1; mkdir -p /tmp/boot; : >"/tmp/boot/vmlinuz-$UN"; OS_RELEASE=/etc/os-release; KERNEL_APT=""
uname(){ echo "$UN"; }
dpkg-query(){ local x; for x in $INST; do echo "ii  $x"; done; }
. "$src"
echo "== $NAME: running $UN, meta packages installed: ${INST:-none}"
echo "  headers of the running kernel in the lists: $(apt-cache show "linux-headers-$UN" >/dev/null 2>&1 && echo yes || echo no)"
out=$(kernel_stale); echo "  the installer: $(echo "$out" | grep '^why=')"
pk=$(echo "$out" | grep -oE 'linux-image-[a-z0-9.+-]+' | head -1)
[ -n "$pk" ] || { echo "  no command"; exit 0; }
new=$(apt-get install -s --no-install-recommends "$pk" 2>/dev/null | sed -nE 's/^Inst linux-image-(unsigned-)?([0-9][^ ]*) .*/\2/p' | head -1)
top=$(printf '%s\n%s\n' "$UN" "$new" | sort -V | tail -1)
echo "  RESULT $NAME: the command installs kernel $new; the newest of the two (what GRUB boots) is $top - $([ "$top" = "$new" ] && echo 'PASS newer than the running one' || echo 'FAIL the reboot comes back to the same kernel')"
IN
one() { # имя | образ | ядро | мета-пакеты | строка источника
  docker run --rm -v "$SRC/install.sh:/install.sh:ro" -v /tmp/kreal-in.sh:/in.sh:ro -e NAME="$1" -e UN="$3" -e INST="$4" -e BP="${5:-}" "$2" bash /in.sh 2>&1 | grep -vE 'Pull|Digest|Status|Download|Unable|Verif'
}
B12="deb http://deb.debian.org/debian bookworm-backports main"
one "Debian 12, its own kernel, old" debian:12 6.1.0-18-amd64 "linux-image-amd64"
one "Debian 12, the 6.12 kernel of its own repository, without backports in the lists" debian:12 6.12.41+deb12-amd64 "linux-image-6.12-amd64 linux-image-amd64"
one "Debian 12, the same, only the meta package of 6.12" debian:12 6.12.41+deb12-amd64 "linux-image-6.12-amd64"
one "Debian 12, backports in the lists" debian:12 6.12.41+deb12-amd64 "linux-image-amd64" "$B12"
one "Debian 12, an older kernel from backports (+bpo), cloud" debian:12 6.12.9+bpo-cloud-amd64 "linux-image-cloud-amd64" "$B12"
one "Debian 13, its own kernel, old" debian:13 6.12.41+deb13-amd64 "linux-image-amd64"
one "Debian 13, a kernel from backports" debian:13 7.1.3+deb13-amd64 "linux-image-amd64" "deb http://deb.debian.org/debian trixie-backports main"
one "Ubuntu 22.04, HWE next to the usual one" ubuntu:22.04 6.5.0-28-generic "linux-image-generic linux-image-generic-hwe-22.04"
one "Ubuntu 22.04, HWE alone" ubuntu:22.04 6.5.0-28-generic "linux-image-generic-hwe-22.04"
one "Ubuntu 24.04, HWE next to the usual one" ubuntu:24.04 6.11.0-19-generic "linux-image-generic linux-image-generic-hwe-24.04"
one "Ubuntu 24.04, a cloud image (virtual)" ubuntu:24.04 6.8.0-41-generic "linux-image-virtual"
