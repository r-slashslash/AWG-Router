#!/bin/bash
# проверка Щ, 3.06 (Щ3.01): что на самом деле дают репозитории — новее ли ядро мета-пакета, чем ядро из backports или HWE, и есть ли заголовки прежних ядер.
set -u
one() { # $1 образ, $2 строка backports или пусто, остальное — пакеты
  local img=$1 bp=$2; shift 2
  docker run --rm "$img" bash -c '
    [ -z "$1" ] || echo "$1" >/etc/apt/sources.list.d/bp.list; shift
    apt-get update -qq >/dev/null 2>&1; . /etc/os-release; echo "== $PRETTY_NAME"
    for p in "$@"; do v=$(apt-cache policy "$p" | awk "/Candidate/{print \$2}"); echo "$p candidate=${v:-not in the lists} depends=$(apt-cache depends "$p" 2>/dev/null | awk "/Depends: linux-image-[0-9]/{print \$2}" | head -1)"; done
    echo "headers in the lists:"; apt-cache search "^linux-headers-[0-9]" | awk "{print \$1}" | grep -E "(amd64|generic)$" | sort -V | tail -40 | tr "\n" " "; echo' _ "$bp" "$@"
}
one debian:12 "deb http://deb.debian.org/debian bookworm-backports main" linux-image-amd64 linux-image-cloud-amd64
one debian:13 "deb http://deb.debian.org/debian trixie-backports main" linux-image-amd64 linux-image-cloud-amd64
one ubuntu:22.04 "" linux-image-generic linux-image-generic-hwe-22.04
one ubuntu:24.04 "" linux-image-generic linux-image-generic-hwe-24.04
