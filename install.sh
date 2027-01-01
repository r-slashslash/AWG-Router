#!/usr/bin/env bash
# AWG Router installer — a control panel for AmneziaWG.
#   curl -fsSL https://raw.githubusercontent.com/r-slashslash/AWG-Router/main/install.sh | bash
#   bash install.sh                — install or update (settings are kept)
#   bash install.sh --update       — download the latest version from GitHub and update
#   bash install.sh --reconfigure  — choose the server mode and access method again
#   bash install.sh --info         — show the panel link and password
#   bash install.sh --install-kernel — build and load the AmneziaWG kernel module (awg-router install-kernel)
#   bash install.sh --uninstall    — remove the panel; asks whether to remove the AWG server and the panel settings too (awg-router uninstall)
# Non-interactive:
#   AWGR_MODE=container|host  AWGR_ACCESS=public|ssh  bash install.sh
#   if AmneziaWG is missing:   AWGR_INSTALL=container|host  AWGR_AWG_PORT=4782 (empty — a random free 4-digit one)
#   move the Amnezia container's server to the host (same keys, port, clients): AWGR_MODE=host AWGR_MOVE=yes
#     (a server is on the host already: AWGR_REPLACE=yes sets it aside first)
#   a new server on the host next to a container that stays: AWGR_MODE=host AWGR_INSTALL=host
#   an AmneziaWG container not made by the panel: move its server into the panel's own container (same keys, port,
#     clients) or keep it as it is: AWGR_APP=move|keep (an update without a terminal moves nothing unless told)
#   awg-router reconfigure without a terminal: whatever is not named here stays as it was answered before
#   replace the AmneziaWG server found on the host with a new one (new keys): AWGR_REPLACE=yes
#     (also a container not made by this script that has no config or doesn't run; without it nothing is changed)
#   panel port:                AWGR_PORT=4821 (empty — a random free 4-digit one)
#   panel domain:              AWGR_DOMAIN=panel.example.com (empty — by IP)
#   panel domain in client configs instead of the IP: AWGR_CLIENT_DOMAIN=yes|no
#   port 80 taken by nginx or Apache: AWGR_WEB=yes adds the Let's Encrypt validation file to it
#   build the image here instead of downloading the ready one: AWGR_BUILD=1
#   how long to wait for a ready image before building it here: AWGR_PULL_TIMEOUT=600 (seconds)
#   go back to an earlier version (as root, not after sudo):
#     AWGR_SRC_URL=https://github.com/r-slashslash/AWG-Router/releases/download/vX.Y.Z/awg-router.tar.gz awg-router update
set -uo pipefail
# "su" without a dash keeps an ordinary user's PATH, with no sbin folders in it: ufw, nft and modprobe were "not there", so the panel's port
# stayed closed and the last line said "ready" all the same (Я8а.02). At the end of PATH; it goes over exec to the downloaded install.sh too
export PATH="${PATH:-/usr/bin:/bin}:/usr/local/sbin:/usr/sbin:/sbin"

REPO="${AWGR_REPO:-r-slashslash/AWG-Router}"
BRANCH="${AWGR_BRANCH:-main}"
# An update started from the panel downloads from the address the server goes out from (1.25.0, System > "Which
# address the server itself uses"): the panel passes it as AWGR_FROM. Unset (from the console) - as before.
# --connect-timeout: GitHub that loses the packets instead of refusing was waited for two minutes a try, nine with the repeats, before the way round
# was taken (Я8а.29: so it is blocked in Russia and Iran); --speed-*: nor is an answer that stops halfway waited for till --max-time
curl() { command curl --connect-timeout 10 --speed-limit 1 --speed-time 30 ${AWGR_FROM:+--interface "$AWGR_FROM"} "$@"; }

INSTALL_DIR="${AWGR_DIR:-/opt/awg-router}"

# One installer at a time (1.26.0): two at once (two consoles, or a console during an update from the panel) re-created
# the same containers, and both could end with "Failed to start" and no panel at all. Taken before anything is
# downloaded and held to the end — the descriptor goes over exec to the downloaded install.sh (same process, same $$).
INSTALL_LOCK="${AWGR_LOCK:-/run/awg-router-install.lock}"
install_lock() {
  command -v flock >/dev/null 2>&1 || return 0
  [ "${AWGR_LOCKED:-}" = "$$" ] && return 0
  { exec 9>>"$INSTALL_LOCK"; } 2>/dev/null || return 0
  if ! flock -n 9; then
    sleep 1                                     # the holder writes its number right after taking the lock
    local pid; pid="$(cat "$INSTALL_LOCK" 2>/dev/null)"
    # Only a live installer counts: without systemd a daemon an earlier run started (dockerd) can hold the descriptor
    if [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" != "$$" ] && [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" != "" ] \
       && [ "$(basename "$(readlink "/proc/$pid/exe")")" = bash ]; then
      echo "Another AWG Router installer is running: nothing was changed. Run the same command again when it ends." >&2
      exit 1
    fi
    exec 9>&-
    return 0
  fi
  echo "$$" >"$INSTALL_LOCK"
  export AWGR_LOCKED="$$"
}

# Downloads the code from GitHub into the new folder $1 (put_code moves it into the panel's folder later).
# Branch main: the archive attached to the latest release (GitHub counts its downloads), checked
# against its .sha256. If github.com fails to serve either of the two (in Russia /releases/download/ sometimes
# answers HTTP 504), the same files come through api.github.com, which redirects straight to the
# file storage. The branch archive is used only when the repository has no release yet (HTTP 404
# from github.com): a network error or a bad checksum stops here, so an update never installs
# unreleased code instead of the version it announced. A release of this project named in AWGR_SRC_URL (a rollback) comes
# the very same way: it had none round github.com, and going back was impossible while updating worked (Я8а.06). Another
# branch or any other address: just that, taken as it is.
fetch_code() {
  local tmp url code sum="" assets api_url api_sum_url api rel="" ok=0 what later="Nothing was changed; try again later."
  local accept="Accept: application/octet-stream"
  tmp="$(mktemp -d)" || return 1
  # $1 the file, $2 seconds for a try, then curl's arguments → "HTTP <code>" of an answer that came whole, otherwise curl's own words about it.
  # "HTTP 000, try again later" was all that was said of a server without DNS (Я8а.28), and of an archive cut off halfway — that it is corrupted
  _get() {
    local c rc
    c="$(curl -sSL --retry 3 --max-time "$2" -w '%{http_code}' -o "$1" "${@:3}" 2>"$tmp/err")"; rc=$?
    if [ "$rc" != 0 ]; then c="$(tail -n 1 "$tmp/err" | sed 's/^curl: ([0-9]*) *//' | cut -c1-150)"; echo "${c:-curl: error $rc}"; return "$rc"; fi
    echo "HTTP $c"
  }
  if [ -z "${AWGR_SRC_URL:-}" ] && [ "$BRANCH" = main ]; then
    rel=latest; url="https://github.com/$REPO/releases/latest/download/awg-router.tar.gz"
  elif [[ "${AWGR_SRC_URL:-}" =~ ^https://github\.com/([^/]+/[^/]+)/releases/download/(v[0-9][0-9.]*)/awg-router\.tar\.gz$ ]] \
       && [ "${BASH_REMATCH[1],,}" = "${REPO,,}" ]; then
    rel="tags/${BASH_REMATCH[2]}"; url="$AWGR_SRC_URL"
  fi
  if [ -n "$rel" ]; then
    code="$(_get "$tmp/src.tgz" 300 "$url")"
    [ "$code" != "HTTP 200" ] || sum="$(_get "$tmp/sum" 60 "$url.sha256")"
    case "$code|$sum" in
      "HTTP 200|HTTP 200"|"HTTP 200|HTTP 404"|"HTTP 404|") ;;        # 404 is an answer: there is no such file, and no way round to it
      *)
        what="the release"; [ -z "$sum" ] || what="the checksum of the release"
        echo "github.com did not serve $what (${sum:-$code}), trying api.github.com …" >&2
        api="$(_get "$tmp/api" 30 "https://api.github.com/repos/$REPO/releases/$rel")"
        # "name file-url" for each file of the release; grep -o makes it work whatever the JSON layout
        assets=$([ "$api" != "HTTP 200" ] || grep -oE '"(url|name)": *"[^"]*"' "$tmp/api" \
          | awk -F'"' '$2 == "url" && $4 ~ /\/releases\/assets\/[0-9]+$/ { u = $4; next }
                       $2 == "name" && u != "" { print $4, u; u = "" }') || true
        api_url=$(printf '%s\n' "$assets" | awk '$1 == "awg-router.tar.gz" { print $2; exit }')
        api_sum_url=$(printf '%s\n' "$assets" | awk '$1 == "awg-router.tar.gz.sha256" { print $2; exit }')
        if [ -n "$api_url" ] && [ -n "$api_sum_url" ]; then
          [ "$code" = "HTTP 200" ] || api="$(_get "$tmp/src.tgz" 300 -H "$accept" "$api_url")"
          [ "$api" != "HTTP 200" ] || api="$(_get "$tmp/sum" 60 -H "$accept" "$api_sum_url")"
        elif [ "$api" = "HTTP 200" ]; then api="not all files of the release are there"; fi
        # whole only with both files; and what both addresses answered is said: a 404 here must not be taken for "no release yet" (the branch)
        if [ "$api" = "HTTP 200" ]; then code="$api"; sum="$api"
        else sum="${sum:+$sum; api.github.com: $api}"; [ -n "$sum" ] || code="$code; api.github.com: $api"; fi ;;
    esac
    if [ "$code" = "HTTP 200" ]; then
      if [ "$sum" != "HTTP 200" ]; then
        rm -rf "$tmp"; echo "Could not download the checksum of the release ($sum). $later" >&2; return 1
      fi
      if ! echo "$(tr -d '\000' <"$tmp/sum" | awk '{print $1; exit}')  $tmp/src.tgz" | sha256sum -c --status 2>/dev/null \
         || ! tar -tzf "$tmp/src.tgz" >/dev/null 2>&1; then
        rm -rf "$tmp"; echo "The release archive failed its checksum check. $later" >&2; return 1
      fi
      ok=1
    elif [ "$code" != "HTTP 404" ] || [ "$rel" != latest ]; then
      [ "$code" != "HTTP 404" ] || later="There is no such release. Nothing was changed."
      rm -rf "$tmp"; echo "Could not download ${AWGR_SRC_URL:-the latest release} ($code). $later" >&2; return 1
    fi
  fi
  if [ "$ok" != 1 ]; then
    url="${AWGR_SRC_URL:-https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH}"
    if ! code="$(_get "$tmp/src.tgz" 300 -f "$url")" || ! { code="not an archive"; tar -tzf "$tmp/src.tgz" >/dev/null 2>&1; }; then
      rm -rf "$tmp"; echo "Could not download $url ($code)" >&2; return 1
    fi
  fi
  # Installers before 1.25.0 update Docker Compose and buildx to the latest versions from GitHub on every run — not
  # pinned and not checked by this project. Said before anything changes; on a terminal there is time to cancel.
  if [ -n "${AWGR_SRC_URL:-}" ]; then
    local v
    v=$(tar -xzOf "$tmp/src.tgz" --wildcards '*/app/version.py' 2>/dev/null | sed -n 's/^VERSION = "\([0-9.]*\)".*/\1/p' | head -1)
    if [ -n "$v" ] && [ "$v" != 1.25.0 ] && [ "$(printf '%s\n1.25.0\n' "$v" | sort -V | head -1)" = "$v" ]; then
      echo "Warning: the installer of AWG Router $v updates Docker Compose and buildx to unchecked latest versions from GitHub."
      if [ -t 1 ]; then echo "Nothing has been changed yet: Ctrl+C within 15 seconds cancels."; sleep 15; fi
    fi
  fi
  # read whole: on a full disk tar says the same about every file, a hundred lines of it (Ч4а.05)
  local rc why
  why="$({ mkdir -p "$1" && tar -xzf "$tmp/src.tgz" --strip-components=1 -C "$1"; } 2>&1)"; rc=$?
  rm -rf "$tmp"
  [ "$rc" = 0 ] && return 0
  rm -rf "${1:?}"
  case "$why" in
    *"No space left on device"*) echo "Nothing was changed: no room on the disk in $(dirname "$1"). Free some space and run the same command again." >&2 ;;
    *) echo "Nothing was changed: the archive could not be unpacked ($(printf '%s' "$why" | tail -n 1 | cut -c1-120))." >&2 ;;
  esac
  return 1
}

# The downloaded version goes into the panel's folder only here, once nothing can stop it any more. Before, it was unpacked right over
# that folder, and a rollback that then stopped ("Nothing was changed": its images did not come, the SSH connection dropped while they did)
# left the older version's code, docker-compose.yml and IMAGES there: the next "awg-router reconfigure" quietly put the older
# panel in, next to a router, a WireGuard server and a SOCKS5 input it knows nothing of (Ч4а.02). Renames only, so a full disk
# can't stop it halfway (Ч4а.05). app/ goes whole: a module the version doesn't have must not stay from the other one (an
# older app/engine.py loses to a newer app/engine/ when the image is built here). The rest file by file: what is the person's and the
# panel's own (.env, data/, awg-server/data …) is not in the archive and stays. docker-compose.yml, IMAGES and install.sh — what every
# later command goes by — last and at once: cut off before them, the folder still works as the version it was.
# IMAGES of an earlier release must not outlive it: a branch archive has none, so its image is built here.
put_code() { # $1 the downloaded version's folder, $2 the panel's folder → 1: something could not be moved
  (
    trap '' HUP INT TERM                        # a moment, and never left halfway by a dropped connection
    sync -f "$1" 2>/dev/null || sync            # on the disk before the renames: a power loss must not leave empty files
    mkdir -p "$2" && to="$(cd "$2" && pwd)" && from="$(cd "$1" && pwd)" && cd "$from" || exit 1
    if [ -d app ] && [ -f "$to/app/version.py" ]; then
      mv "$to/app" "$from.app" || exit 1
      mv app "$to/app" || { mv "$from.app" "$to/app"; exit 1; }
      rm -rf "${from:?}.app"
    fi
    while IFS= read -r d; do
      mkdir -p "$to/$d" && find "$d" -maxdepth 1 ! -type d ! -path ./docker-compose.yml ! -path ./IMAGES ! -path ./install.sh \
        -exec sh -c 'to="$1"; shift; mv -f "$@" "$to/"' sh "$to/$d" {} + || exit 1
    done < <(find . -type d)
    [ -f IMAGES ] || rm -f "$to/IMAGES"
    set -- docker-compose.yml
    [ ! -f IMAGES ] || set -- "$@" IMAGES
    mv -f "$@" install.sh "$to/" || exit 1
    cd / && rm -rf "${from:?}"
  )
}

ver_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }   # $1 >= $2

# An update to a release older than 1.25.0 on ARM (a rollback): that release has no AmneziaWG server image for ARM, so
# its installer says the new AmneziaWG container did not come up and starts the current one again. Say so first.
rollback_note() {
  local v
  case "$(uname -m)" in aarch64|arm64) ;; *) return 0 ;; esac
  v="$(sed -n 's/^VERSION = "\([0-9.]*\)".*/\1/p' "$1/app/version.py" 2>/dev/null | head -1)"
  [ -n "$v" ] && [ "$v" != 1.25.0 ] && [ "$(printf '%s\n1.25.0\n' "$v" | sort -V | head -1)" = "$v" ] || return 0
  echo "Note: AWG Router $v has no AmneziaWG server image for ARM: the AmneziaWG container stays as it is."
}

# The AmneziaVPN app's container: since 1.26.0 the panel turns off its Docker restart policy and starts it itself, after
# its own rules (a container that came up first after a reboot let clients past the exits). Without the panel (uninstall)
# or with an older one (rollback) nobody would start it after a reboot: its own policy goes back ($1 — the panel's folder).
# The record goes only once the policy is back: Docker that didn't answer lost it, and the container stayed down for good after a
# reboot (Ч4а.01). $2 "keep" — the record stays in any case (an uninstall stopped halfway: the same command again reads it).
app_autostart_back() {
  local f="$1/data/app-autostart.json" n p c left=0
  [ -f "$f" ] && command -v docker >/dev/null 2>&1 || return 0
  while IFS=: read -r n p c; do
    [ -n "$n" ] && [ -n "$p" ] || continue
    if docker update --restart="$p${c:+:$c}" "$n" >/dev/null 2>&1; then
      echo "AmneziaWG container $n starts on its own again (restart policy: $p)"
    elif docker container inspect "$n" >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then    # not just gone
      left=1
      echo "AmneziaWG container $n does not start on its own yet: docker update --restart=$p${c:+:$c} $n"
    fi
  done < <(grep -o '"[A-Za-z0-9_.-]*": *"[a-z-]*\(:[0-9]*\)\?"' "$f" | tr -d '" ')
  [ "$left" = 1 ] || [ "${2:-}" = keep ] || rm -f "$f"
}

# A release archive carries IMAGES: the ready image the release workflow built from the same commit (PANEL_IMAGE; since
# 1.27.0 the only one — one image for everything; before it also SERVER_IMAGE, the AmneziaWG server's), pinned by digest
# (the archive itself passed its .sha256 check, and a digest names exactly one image).
# Downloading one needs only the registry, so an update works where the build cannot reach its
# sources (Alpine packages and git over HTTPS are filtered in Russia, China, Iran). The image is built
# here when there is no IMAGES (a branch or AWGR_SRC_URL), AWGR_BUILD=1, no image for this CPU, or
# the registry does not answer within AWGR_PULL_TIMEOUT seconds. Up here: a rollback below 1.27.0 needs them before exec.
image_ref() { # $1 key in IMAGES, $2 the IMAGES file (the installed one by default) → the reference, or nothing
  [ "${AWGR_BUILD:-}" = 1 ] && return 0
  local f="${2:-$DIR/IMAGES}"
  [ -f "$f" ] || return 0
  grep -E "^$1=" "$f" | tail -1 | cut -d= -f2- \
    | grep -E '^[a-z0-9][a-z0-9./_-]*@sha256:[0-9a-f]{64}$' || true
}

docker_arch() { # this server's CPU in Docker's words (amd64, arm64 …)
  case "$(docker info -f '{{.Architecture}}' 2>/dev/null || uname -m)" in
    x86_64|amd64) echo amd64 ;; aarch64|arm64) echo arm64 ;; armv7l|armhf|arm) echo arm ;; *) uname -m ;;
  esac
}

# One connection cut in the middle used to be enough for a build here — 430 MB from the same filtered sources instead of 31, 3 GB of
# free disk — and for "Build failed" over the disk space, while the same command again went through in half a minute (Ч4а.08). So up
# to three tries within AWGR_PULL_TIMEOUT (a layer already here is not downloaded again), but not where a repeat can't help.
# --foreground: without it timeout puts the download into a process group of its own, where Ctrl+C never came — a rollback
# cancelled at this very step went on to the end and took WireGuard and SOCKS5 away (Ч4а.04). Not every timeout knows it (busybox).
pull_image() { # $1 reference, $2 local tag (empty — only downloaded), $3 log → 130: cancelled (Ctrl+C)
  [ -n "$1" ] || return 1
  local rc=1 want got try left cut=0 fg=() max="${AWGR_PULL_TIMEOUT:-600}" t0=$SECONDS t1 mark="${3%/*}/pulling" boot torn=0
  # A download cut off by a power loss leaves layers that Docker takes for whole ones, with empty files in them: it never fetched them again, and the
  # panel made of them didn't start, however many times the command was repeated (a new install: nor did the servers). So a mark stays from
  # the start of a download until its files are on the disk. Found after another boot: see below, "torn"
  boot="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
  if [ -f "$mark" ] && [ "$(cat "$mark" 2>/dev/null)" != "$boot" ] && [ "${4:-}" != again ]; then torn=1
  else echo "$boot" >"$mark"; sync "$mark"; fi 2>/dev/null
  [[ "$max" =~ ^[0-9]+$ ]] || max=600
  timeout --foreground 5 true 2>/dev/null && fg=(--foreground)
  trap 'cut=1' INT
  for try in 1 2 3; do
    if [ "$try" != 1 ]; then
      sleep "${AWGR_PULL_PAUSE:-5}"
      kill -0 "$$" 2>/dev/null || cut=1       # the installer itself is gone (Ctrl+C in an update: this part runs in the background)
    fi
    [ "$cut" = 0 ] || break
    t1=$SECONDS
    left=$(( max - (SECONDS - t0) ))
    [ "$max" = 0 ] && left=0                  # no limit
    if [ "$max" != 0 ] && [ "$left" -le 0 ]; then rc=124
    else timeout ${fg[@]+"${fg[@]}"} "$left" docker pull "$1" >"$3" 2>&1 9>&-; rc=$?; fi      # 9 — install_lock's: not held by a download left behind
    [ "$rc" = 124 ] && echo "no answer in $max s" >>"$3"
    [ "$rc" = 0 ] || [ "$rc" -ge 124 ] && break
    grep -iE "no matching manifest|no space left|cannot connect to the docker daemon" "$3" >/dev/null && break
    # "no such image" is an answer only when it comes at once. With the connection back in the middle of a try, containerd has given up on
    # the image (30 s), asks for the same digest as a layer and gets 404 for that: "not found" (seen on a server in Russia)
    [ $(( SECONDS - t1 )) -lt "${AWGR_PULL_FAST:-10}" ] && grep -iE "manifest unknown|: not found|denied|unauthorized" "$3" >/dev/null && break
  done
  trap - INT
  kill -0 "$$" 2>/dev/null || cut=1
  [ "$cut" = 0 ] && [ "$rc" != 130 ] || return 130
  [ "$rc" = 0 ] || return 1
  # Only now does an image hold these layers, and they go with it. Docker that keeps images in containerd (29) also holds what a cut download
  # brought for eight hours, and lets go of it on a prune; the filter fits no image — others' without a name are not the panel's to remove
  if [ "$torn" = 1 ]; then
    { docker image rm -f "$1"; docker image prune -f --filter label=awg-router=none; } >/dev/null 2>&1
    rm -f "$mark"; pull_image "$1" "$2" "$3" again; return
  fi
  # an image of one CPU is pulled by digest on another too, and the container then restarts in a loop: built here instead
  want="$(docker_arch)"; got="$(docker image inspect -f '{{.Architecture}}' "$1" 2>/dev/null)"
  if [ -n "$got" ] && [ "$got" != "$want" ]; then
    echo "the ready image is for $got, this server is $want" >>"$3"; return 1
  fi
  sync                                        # see build_image: a rollback's images too — the older installer doesn't do it
  rm -f "$mark"
  [ -z "$2" ] || docker tag "$1" "$2" >>"$3" 2>&1
}

# A rollback below 1.27.0 stops the panel and moves the routing back before the older installer gets its images: if they
# don't come then (the registry is down, no room to build), the panel stays stopped and the exits blocked until someone runs
# the command again (check F, F2-05). So the older version's ready images are downloaded first, by its IMAGES, while
# the panel still runs: one that can't be downloaded now stops the rollback before anything changes. None in IMAGES (a
# branch, AWGR_BUILD=1) or none for this CPU (a release before 1.25.0 on ARM) — the older installer builds it, as before.
# A release before 1.27.0 has two (the panel's and the AmneziaWG server's), a later one — only PANEL_IMAGE.
old_images() { # $1 the panel's folder, $2 the downloaded version, $3 its folder → 1: an image can't be downloaded now
  local k ref log="$1/data/old-pull.log" n=0 rc
  mkdir -p "$1/data"
  for k in PANEL_IMAGE SERVER_IMAGE; do
    ref="$(image_ref "$k" "$3/IMAGES")"
    [ -n "$ref" ] || continue
    # an installer before 1.22.0 never makes our own container again: that image would only stay on the disk (Ч4а.07)
    if [ "$k" = SERVER_IMAGE ] && [ -n "${2:-}" ] && ! ver_ge "$2" 1.22.0; then continue; fi
    # the older release's AmneziaWG server image is needed only where its installer makes our own container again (container
    # mode, our container there — the one with $1/awg-server/data): in host mode or next to a container not made by the panel
    # nobody ever used it, and it stayed on the disk for good (stage 2.5, part 4 stand)
    if [ "$k" = SERVER_IMAGE ] && ! docker inspect -f '{{range .Mounts}}{{println .Source}}{{end}}' amnezia-awg2 2>/dev/null \
         | grep -x "$1/awg-server/data" >/dev/null; then continue; fi
    [ "$n" = 0 ] && echo "Downloading the images of AWG Router ${2:-?} …"
    n=1
    pull_image "$ref" "" "$log"; rc=$?
    [ "$rc" = 0 ] && continue
    if [ "$rc" = 130 ]; then echo "Cancelled: nothing was changed." >&2; return 1; fi
    grep -iE "no matching manifest|the ready image is for" "$log" >/dev/null && continue
    echo "Nothing was changed: the images of AWG Router ${2:-?} can't be downloaded now ($(tail -n 1 "$log" 2>/dev/null | cut -c1-200)) — try again later." >&2
    return 1
  done
  rm -f "$log"
}

# Docker that hangs (no memory left, a full disk) neither answers nor refuses: asked without a limit, an update and an uninstall stood there for
# good without a word (Я8а.12). --foreground: Ctrl+C reaches it; not every timeout knows it (busybox) — there without a limit, as before
docker_up() { # → 124: it is there and doesn't answer
  local t=()
  timeout --foreground 5 true 2>/dev/null && t=(timeout --foreground "${AWGR_DOCKER_WAIT:-10}")
  ${t[@]+"${t[@]}"} docker info >/dev/null 2>&1
}
# Docker is there but doesn't answer: its service is started and waited for. Every step that looks for containers asks this first:
# without an answer they all look gone — an uninstall took the server's keys without a word (Ч4а.01), a rollback in host mode left
# the SOCKS5 input with its open port next to a panel that knows nothing of it (Ч6.14)
start_daemon() { # → 1: it does not start (the end of its log is shown)
  local rc pan="" end late=0
  docker_up && return 0; rc=$?
  # Late isn't hanging, and a restart takes everybody's connection: asked three times, and for a minute and a half while the service is still
  # starting — right after a boot its socket already takes the question and holds it
  while [ "$rc" = 124 ] && [ "$late" -lt 8 ]; do
    [ "$late" -lt 2 ] || [ "$(systemctl is-active docker 2>/dev/null)" = activating ] || break
    late=$((late + 1))
    docker_up && return 0; rc=$?
  done
  if [ "$rc" != 124 ]; then
    echo "  Starting the Docker service…"
    systemctl reset-failed docker >/dev/null 2>&1 || true
    systemctl enable --now docker >/dev/null 2>&1 || service docker start >/dev/null 2>&1 || true
    late=0
    for _ in $(seq 1 15); do
      docker_up && return 0; rc=$?
      [ "$rc" != 124 ] || late=$((late + 1))
      [ "$late" -lt 3 ] || break
      sleep 1
    done
  fi
  # a restart of Docker that hangs takes its containers down, which went on without it, and systemd kills it only after a minute and a half:
  # said before. The panel doesn't come back by itself then ("unless-stopped" and a killed Docker, Щ1.04): started again if it was running
  if [ "$rc" = 124 ]; then
    echo "  Docker does not answer: restarting it, up to 2 minutes (clients lose the connection for a moment)…"
    pgrep -f '^python3 -m app\.main$' >/dev/null 2>&1 && pan=1
  fi
  systemctl restart docker >/dev/null 2>&1 || true
  end=$((SECONDS + 60))
  for _ in $(seq 1 30); do
    if docker_up; then
      [ -z "$pan" ] || docker start awg-router >/dev/null 2>&1
      return 0
    fi
    [ "$SECONDS" -lt "$end" ] || break
    sleep 1
  done
  journalctl -u docker -n 20 --no-pager 2>/dev/null | sed 's/^/    /'
  return 1
}

link_mine() { # 0: the link network is there and it is the panel's — by its label, not by its name (Я1б.14; app/routernet.py, link_ours)
  [ "$(docker network inspect -f '{{index .Labels "awg-router"}}' awgr-link 2>/dev/null)" = link ]
}
# Is anything of 1.27.0 here that only a 1.27.0 panel looks after? The router container, its link network, the panel's mark
# of a veth link (data/link.json), the WireGuard server's container (an input of the router) and, unless $2 is "router",
# the WireGuard server's service on the host (host mode). Every check of the installer that must take 1.27.0 away asks
# this one function: a rollback below 1.27.0 (leave_router), a move to host mode, an update whose new panel did not start
# next to an older one. Each of them had its own list once, and the move to host mode did not see the WireGuard container
# left alone — the WireGuard service of host mode could not take its port (check Ts, Ts3-02, Ts3-05). A new input of the
# router is added here, once — the SOCKS5 input (stage 2.4, part 3c) is: alone, its program still held its open port, took
# logins and had nowhere to send them. And, unless $2 is "router", the panel's mark of AmneziaWG switched off
# (data/awg-off.json, stage 2.3): the older version has no switch — the rollback switches it on again, or its clients
# would have no VPN at all (its container stopped with no restart policy, its service disabled).
# "container" — the same as "router", asked in host mode: what is left of container mode. The SOCKS5 input is a container in host mode too
# (its label says whose): taken for a leftover, it made every update there remove the WireGuard service of the host and the panel make it
# again — its clients without a connection for 16–18 s (Ч4б.05).
# And, unless $2 is given, what SOCKS5 exits have on the host in host mode (stage 3.1, part 3d): the rule with priority 19990 is there while
# such an exit is (exits_down). Alone — WireGuard and SOCKS5 off — it was nobody's, and a rollback left all of it until a reboot.
# Known by how it looks ("to a subnet of clients — the main table"), not by its number alone: the server's owner may have a rule of their own
# with the same priority, and it went with a rollback and an uninstall (Щ3.04; routernet.near_rule)
has_1270() { # $1 the panel's folder, $2 "router" — the router and its inputs only, "container" — of container mode → 0: there is
  local near='^19990:[[:space:]]+from all to ([0-9][0-9./]*) lookup main[[:space:]]*$'       # the same in exits_down
  if docker container inspect awg-router-net >/dev/null 2>&1 || link_mine \
      || [ -f "$1/data/link.json" ] || docker container inspect awg-router-wg >/dev/null 2>&1; then
    return 0
  fi
  if docker container inspect awg-router-socks >/dev/null 2>&1; then
    [ "${2:-}" = container ] \
      && [ "$(docker container inspect -f '{{index .Config.Labels "awg-router.socks-mode"}}' awg-router-socks 2>/dev/null)" = host ] || return 0
  fi
  [ "${2:-}" != router ] && [ "${2:-}" != container ] && { [ -f "${WG_UNIT_FILE:-/etc/systemd/system/awg-router-wg.service}" ] \
      || [ -f "$1/data/awg-off.json" ] || ip rule show 2>/dev/null | grep -E "$near" >/dev/null \
      || { command -v iptables >/dev/null 2>&1 && iptables -S INPUT 2>/dev/null | grep -- '--comment awgr-rexit-' >/dev/null; } \
      || { command -v nft >/dev/null 2>&1 && nft list table inet awgr_in >/dev/null 2>&1; }; }
}

# 1.27.0 moved everything that decides where clients' traffic goes (the panel's rules, exits, DNS on the server, the domain
# handler) out of the AmneziaWG container into the router container awg-router-net (app/routernet.py), joined to it by the
# link network awgr-link; the AmneziaWG container only has a guard that sends its clients to the router. An older release
# knows nothing of that, so the installer of the version being left moves everything back first: the panel is stopped (its
# next pass would make the router again), and under the panel's autostart lock the AmneziaWG container gets the rules
# "before the panel" of the old kind (exits blocked, Direct by its own NAT), its guard goes, our own container restarts, and
# the router, its volume and the link go last (app/leave.py). The older panel then puts everything up as before.
# A stopped AmneziaWG container is started by the move itself, behind the port gate and the old rules (check F, F2-03).
leave_router() { # $1 the panel's folder, $2 the version, $3 its folder → 1: nothing was moved back, the panel runs again
  local rc=0 sid=() failed="Could not take what version ${2:-} doesn't know off the host"
  command -v docker >/dev/null 2>&1 || return 0
  if ! start_daemon; then
    echo "Nothing was changed: the Docker service does not start (see the lines above). Run the same command again when it works." >&2
    return 1
  fi
  # host mode: the WireGuard server's own service on the host (1.27.0) — the older version knows nothing of it either
  has_1270 "$1" || return 0
  # a switch of the mode or a move of the server cut off midway: the older version would take the server from where it no longer is
  if [ -f "$1/data/mode-from" ] || [ -f "$1/data/host-move" ]; then
    echo "Nothing was changed: an earlier change of the mode was cut off. Finish it first: bash $1/install.sh — then run the same command again." >&2
    return 1
  fi
  old_images "$1" "${2:-}" "${3:-$1}" || return 1
  # "container": the SOCKS5 input of host mode is no router, and there is no AmneziaWG container to move anything into (Я14.24)
  if has_1270 "$1" container; then
    failed="Could not move the routing back into the AmneziaWG container"
    echo "Moving the clients' routing back into the AmneziaWG container (the panel stops for it) …"
  elif [ -f "${WG_UNIT_FILE:-/etc/systemd/system/awg-router-wg.service}" ] || [ -f "$1/data/awg-off.json" ]; then
    echo "Removing the WireGuard server and switching AmneziaWG on (the panel stops for it) …"
  else
    echo "Taking what version $2 doesn't know off the host (the panel stops for it) …"
  fi
  # From here a dropped SSH connection must not kill the installer (the same as after the last question below): the
  # panel is stopped and the routing half moved, and the older panel would never finish the move. The output goes to a
  # file, not through a pipe: a pipe to a closed terminal would end the move with it. The move runs in a session of its
  # own (setsid): Compose passes a hangup on into the container, and the move ended there, half done (check F, F2-04).
  trap '' HUP
  keep_output
  command -v setsid >/dev/null 2>&1 && sid=(setsid -w)
  mkdir -p "$1/data"
  {
    flock -w 30 8 2>/dev/null
    # cut off in the middle (a power loss), the panel 1.27.0 must come back by itself after the reboot — a container stopped
    # by a command stays down under "unless-stopped": it puts its own layout back and starts the AmneziaWG container
    # through the gate, and the same command again finishes the move (check F, F2-03)
    docker update --restart always awg-router >/dev/null 2>&1
    docker stop -t 20 awg-router >/dev/null 2>&1
    echo "--- $(date -u '+%F %T') app.leave" >>"$1/data/router.log"
    (cd "$1" && ${sid[@]+"${sid[@]}"} docker compose run --rm --no-deps -T -e "AWGR_WG_HOST_DIR=$1/awg-server/wg" -e "AWGR_SOCKS_HOST_DIR=$1/awg-server/socks" \
      awg-router python3 -m app.leave) >"$1/data/leave.out" 2>&1
    rc=$?
  } 8>>"$1/data/autostart.lock"
  # its own policy again at once: cut off later (the older installer at work), a reboot must not bring 1.27.0 back
  # next to the older version's files
  docker update --restart unless-stopped awg-router >/dev/null 2>&1
  cat "$1/data/leave.out" >>"$1/data/router.log" 2>/dev/null
  sed 's/^/  /' "$1/data/leave.out" 2>/dev/null
  rm -f "$1/data/leave.out"
  if [ "$rc" != 0 ]; then
    docker start awg-router >/dev/null 2>&1
    echo "$failed: nothing was rolled back, the panel runs again." >&2
    echo "Run the same command again." >&2
    return 1
  fi
  # the router's image tag: the older version doesn't know it. Without -f — an image our own container still uses only
  # loses this name (check F, F2-07)
  docker image rm awg-router-net >/dev/null 2>&1
  # a server moved out of an app container (move_app, 1.27.0) is in the network of the app's AmneziaDNS — its clients' configs
  # name that address. The older version makes our container again on its own image without that network (stage 2.3, part
  # 5b stand): the person is told how to join it back once the rollback is done
  local srv="${SRV_NAME:-amnezia-awg2}" n
  if docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$srv" 2>/dev/null | grep -F "$1/awg-server/data" >/dev/null; then
    for n in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$srv" 2>/dev/null); do
      case "$n" in bridge|host|none|awgr-link|zz-awgr*) continue ;; esac
      docker ps -a --filter "network=$n" --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-dns' >/dev/null \
        && echo "  ! Version $2 makes $srv again without the AmneziaDNS network $n. After the rollback: docker network connect $n $srv"
    done
  fi
  return 0
}

# A module of the panel (docker compose run … python3 -m app.…) in a session of its own: a dropped SSH connection hangs up
# the terminal's process group, and Compose (Go) takes the hangup back from "ignore" and passes it on into the container —
# the module died there before its own "ignore" was set (Python sets it only after loading), the step half done: an
# uninstall left the AmneziaWG container not made by the panel without its Docker autostart, so after a reboot it never
# came up (check F, F2-04; check Kh, Kh1-03). The rollback's own move does the same with sid= in leave_router.
own_session() {
  if command -v setsid >/dev/null 2>&1; then setsid -w "$@"; else "$@"; fi
}

# Without a terminal ("ssh server 'awg-router update'", "| tee file") the output is a pipe, and once its reader is gone — the connection dropped — the
# next line written killed the installer half done, without a word: the servers on the new image, the panel still the old one (Я8а.08). From the
# same place as the hangup trap it goes through a process that outlives the reader. Not for a file (an update from the panel writes one) and not for a
# terminal: they don't do that. cat, not a loop of reads: a question without a newline is seen at once
RELAY=""
relay_to() { trap '' HUP INT TERM PIPE; exec 9>&-; cat 2>/dev/null; cat >/dev/null; }     # the second cat: nobody reads, the installer goes on
keep_output() {
  local same=0
  if [ -p /dev/stdout ] || [ -S /dev/stdout ]; then
    [ ! /dev/stdout -ef /dev/stderr ] || same=1
    exec > >(relay_to); RELAY="$RELAY ${!:-}"
    [ "$same" = 0 ] || { exec 2>&1; return 0; }      # one pipe for both: in one order
  fi
  if [ -p /dev/stderr ] || [ -S /dev/stderr ]; then exec 2> >(relay_to >&2); RELAY="$RELAY ${!:-}"; fi
}
relay_done() { # the last lines are out before the installer ends: what the caller prints after it comes after them
  [ -n "$RELAY" ] || return 0
  exec >&- 2>&-
  # shellcheck disable=SC2086
  for _ in $(seq 1 40); do kill -0 $RELAY 2>/dev/null || break; sleep 0.05; done
}

# Host mode, and next to the server there a stopped AmneziaWG container — not the panel's. An installer before 1.27.0 starts it and, when it
# doesn't start (the host's server has its port), ends right there, with this panel already stopped for the move (the h-rb-stopped and
# h-rb-busy stands). Somebody stopped it, it stays so: for this one run `docker ps` of the older installer doesn't name it.
hide_stopped() { # $1 the panel's folder → PATH, only where it is needed
  local d="$1/data/.older" real
  [ "$(sed -n 's/^AWG_MODE=//p' "$1/.env" 2>/dev/null | tail -n 1)" = host ] || return 0
  docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?$' >/dev/null || return 0
  if docker ps --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?$' >/dev/null; then return 0; fi
  real="$(command -v docker)"
  { mkdir -p "$d" && printf '#!/bin/bash\n[ "${1:-}" = ps ] || exec %q "$@"\n%q "$@" | grep -vxE "amnezia-awg2?"\nexit "${PIPESTATUS[0]}"\n' \
      "$real" "$real" >"$d/docker" && chmod 755 "$d/docker"; } 2>/dev/null || return 0
  export PATH="$d:$PATH"
  # gone with the older installer: it is this very process (exec), so nothing is left to remove it later
  ( trap '' HUP INT; exec 9>&- </dev/null >/dev/null 2>&1; while kill -0 "$$"; do sleep 1; done; rm -rf "${d:?}" ) &
}

# The words of an automatic install (the variables above) are checked before anything is downloaded or changed: capitals and spaces don't
# matter, yes is also y, true, 1 and on, and a word that is not on the list stops here. Taken as they came, AWGR_ACCESS=SSH opened the
# panel to the whole internet, AWGR_MODE=Docker installed a panel without a server, AWGR_MOVE=true was not a "yes" — and each
# ended with "ready" (Ч4б.07)
check_words() { # $1 the words, then the variables
  local list="$1" n v; shift
  for n in "$@"; do
    [ -n "${!n:-}" ] || continue
    v="${!n//[[:space:]]/}"; v="${v,,}"
    if [ "$list" = "yes|no" ]; then case "$v" in y|true|1|on) v=yes ;; n|false|0|off) v=no ;; esac; fi
    [[ "$v" =~ ^($list)?$ ]] || { echo "$n=${!n}: ${list//|/ or } is expected. Nothing was changed." >&2; exit 1; }
    printf -v "$n" '%s' "$v"
  done
}
case " $* " in
  *" --info "*|*" --uninstall "*) ;;
  *" --install-kernel "*) check_words "yes|no" AWGR_YES ;;
  *) check_words "container|host" AWGR_MODE AWGR_INSTALL
     check_words "public|ssh" AWGR_ACCESS
     check_words "kernel|go" AWGR_ENGINE
     check_words "move|keep" AWGR_APP
     check_words "yes|no" AWGR_MOVE AWGR_REPLACE AWGR_CLIENT_DOMAIN AWGR_WEB AWGR_BUILD
     [ "${AWGR_BUILD:-}" != yes ] || AWGR_BUILD=1
     if [ "${AWGR_MOVE:-}" = yes ] && [ "${AWGR_MODE:-}" != host ]; then
       echo "AWGR_MOVE=yes moves a container's server to the host: AWGR_MODE=host is needed with it. Nothing was changed." >&2; exit 1
     fi ;;
esac

# The panel's folder (AWGR_DIR) holds nothing else: put_code writes over what has the same name there, and "remove everything" takes the
# folder whole, with whatever was in it before (Я8а.31). And its name: Docker Compose makes the project's name out of the Latin letters and
# digits of the last part — from a Cyrillic one nothing is left, and the install ended halfway (Я8а.32); the panel itself takes only a path
# like this one (selfupdate.DIR_RE), or it makes no WireGuard and no SOCKS5 server and doesn't update itself (Я14.09)
panel_here() { grep -qs awg-router "$1/docker-compose.yml"; }      # is the panel installed in folder $1 (not just somebody's project)
name_problem() { # $1 the folder → why the panel can't live there by its name, or nothing
  local n="${1%/}"
  { [[ "$1" =~ ^/[A-Za-z0-9._/-]{1,200}$ ]] && [[ "${n##*/}" =~ [A-Za-z0-9] ]]; } \
    || echo "The panel's folder can't be $1: only Latin letters, digits, dots, dashes and underscores in the path"
}
dir_problem() { # $1 the folder → why the panel can't be put there, or nothing. Asked only where no panel is installed
  local d="$1" why
  [[ "$d" == /* ]] || d="$PWD/$d"
  why="$(name_problem "$d")"
  [ -z "$why" ] || { echo "$why"; return 0; }
  [ -n "$(ls -A -I lost+found "$d" 2>/dev/null)" ] || return 0
  # something of this panel's is there: an install cut off early, or data/ and .env brought from another server
  compgen -G "$d/.new-[0-9]*" >/dev/null && return 0
  grep -qs AWG-Router "$d/README.md" && return 0
  grep -qs '"settings"' "$d/data/state.json" && return 0
  grep -qsE '^(AWGR_VERSION|PANEL_PASSWORD)=' "$d/.env" && return 0
  echo "$d is not empty, and what is in it is not the panel's: choose another folder for it (AWGR_DIR)"
}

# Started from a pipe (curl | bash) or without the rest of the files — fetch them first.
{
  _src="${BASH_SOURCE[0]:-}"
  _here=""
  [ -n "$_src" ] && [ -f "$_src" ] && _here="$(cd "$(dirname "$_src")" && pwd)"
  # install.sh saved next to a docker-compose.yml of somebody else's: that project is not the panel
  panel_here "$_here" || _here=""
  _update=0
  for a in "$@"; do [ "$a" = "--update" ] && _update=1; done
  if [ -z "$_here" ] || [ ! -f "$_here/docker-compose.yml" ] || [ "$_update" = 1 ]; then
    [ "$(id -u)" = 0 ] || { echo "Run as root: sudo -i, then the same command again" >&2; exit 1; }
    _target="${_here:-$INSTALL_DIR}"
    [ -f "$_target/docker-compose.yml" ] || _target="$INSTALL_DIR"
    # what is asked is about the panel that is here: its own installer answers, nothing is downloaded (an older release downloaded for it
    # would take this version's layout away, and neither of these three starts the panel again)
    case "$_update $* " in 0*" --info "*|0*" --install-kernel "*|0*" --uninstall "*)
      if panel_here "$_target" && [ -f "$_target/install.sh" ]; then
        [ -n "$_src" ] || [ -t 0 ] || cat >/dev/null
        exec bash "$_target/install.sh" "$@" </dev/null
      fi ;;
    esac
    if ! panel_here "$_target"; then
      _why="$(dir_problem "$_target")"
      [ -z "$_why" ] || { echo "$_why. Nothing was changed." >&2; exit 1; }
    fi
    # what a run cut off while downloading left (under the lock: another installer's folder is not ours to take)
    case " $* " in *" --info "*) ;; *) install_lock; rm -rf "${_target:?}"/.new-[0-9]* ;; esac
    for b in curl tar; do
      command -v "$b" >/dev/null || { apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq "$b" >/dev/null 2>&1; }
    done
    echo "Downloading AWG Router from github.com/$REPO into $_target …"
    _had=0; [ -f "$_target/docker-compose.yml" ] && _had=1       # a panel is installed here
    # next to the panel's files, on the same disk: they stay as they are until nothing can stop this run (put_code)
    _new="$_target/.new-$$"
    trap 'rm -rf "${_new:?}"' EXIT
    fetch_code "$_new" || exit 1
    _v="$(sed -n 's/^VERSION = "\([0-9.]*\)".*/\1/p' "$_new/app/version.py" 2>/dev/null | head -1)"
    # An earlier version over a newer one — asked for (a rollback: awg-router update with AWGR_SRC_URL) or not (the install command from the
    # README while the latest release is older than what is here): the same steps. Asked only of --update, they left the WireGuard service of
    # 1.27.0 with its own way out next to a panel that knows nothing of it: its clients past the exits (Ч4а.03)
    _left=0
    if [ "$_had" = 1 ] && [ -n "$_v" ]; then
      rollback_note "$_new"
      # a release before 1.27.0 has no router: everything goes back into the AmneziaWG container first. Cut off here (the server goes
      # down, the installer is killed), the same command again runs this installer — its files are still in place — and finishes the move;
      # the older one knows nothing of the router and would leave the clients on it under the older panel
      if ! ver_ge "$_v" 1.27.0; then leave_router "$_target" "$_v" "$_new" || exit 1; _left=1; fi
      # a release before 1.26.0 does not start the app's container itself
      if ! ver_ge "$_v" 1.26.0; then
        # the running panel leaves the policy alone while this mark is fresh (the older installer writes it again); it
        # checks the mark and turns the policy off under this lock, so a pass that looked just before the mark ends first
        mkdir -p "$_target/data" && { flock -w 30 8 2>/dev/null; date +%s > "$_target/data/installing"; } 8>>"$_target/data/autostart.lock"
        app_autostart_back "$_target"
      fi
    fi
    if ! put_code "$_new" "$_target"; then
      [ "$_left" = 0 ] || docker start awg-router >/dev/null 2>&1       # stopped for the move: it puts its own layout back
      echo "Could not put the new files into $_target: run the same command again." >&2
      exit 1
    fi
    trap - EXIT
    if [ "$_had" = 1 ] && [ -n "$_v" ] && ! ver_ge "$_v" 1.27.0; then hide_stopped "$_target"; fi
    _args=()
    for a in "$@"; do [ "$a" = "--update" ] || _args+=("$a"); done
    # curl | bash: read the rest of this script off the pipe first, or curl ends the install with
    # "curl: (23) Failure writing output to destination" (bash parsed this whole block already).
    # Not from a terminal: under bash -c "$(curl ...)" there is no pipe, and cat would wait for input
    [ -n "$_src" ] || [ -t 0 ] || cat >/dev/null
    exec bash "$_target/install.sh" ${_args[@]+"${_args[@]}"} </dev/null
  fi
}

DIR="$_here"
cd "$DIR" || exit 1
ENV_FILE="$DIR/.env"
NAME=awg-router                       # panel container and helper command
IMAGE=awg-router:latest
SRV_NAME=amnezia-awg2                 # same name as AmneziaVPN uses — the app recognises it
SRV_DATA="$DIR/awg-server/data"
WG_DATA="$DIR/awg-server/wg"          # 1.27.0: the WireGuard server's keys, port, subnet and clients (the panel makes it)
SOCKS_DATA="$DIR/awg-server/socks"    # 1.27.0: the SOCKS5 input's users, port and subnet (the panel makes it, off by default)
# Where these two are, for a module that can't ask the panel's container (stopped and removed before an uninstall; Ч1б.05)
PANEL_DIRS=(-e "AWGR_WG_HOST_DIR=$WG_DATA" -e "AWGR_SOCKS_HOST_DIR=$SOCKS_DATA")
ROUTER=awg-router-net                 # 1.27.0, container mode: the router container and its image (app/routernet.py)
LINK_NET=awgr-link                    # the link network between it and the AmneziaWG container
HOSTCONF="/etc/amnezia/amneziawg/awg0.conf"
HOST_UNIT="/etc/systemd/system/awg-quick@.service"   # written by the panel (system.UNIT_TEXT)
HOST_BIN="/usr/local/bin"                            # the panel's awg, awg-quick, amneziawg-go
WG_BIN="/usr/local/lib/awg-router"                   # 1.27.0, host mode: the panel's wg and wg-quick (bin/), its own folder
RECONF=0; INFO_ONLY=0; KERNEL_ONLY=0; UNINSTALL=0
for a in "$@"; do
  case "$a" in
    --reconfigure) RECONF=1 ;;
    --info) INFO_ONLY=1 ;;
    --install-kernel) KERNEL_ONLY=1 ;;
    --uninstall) UNINSTALL=1 ;;
  esac
done

B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; C=$'\e[36m'; N=$'\e[0m'
step() { printf '\n%s▸ %s%s\n' "$B" "$1" "$N"; }
ok()   { printf '  %s✓%s %s\n' "$G" "$N" "$1"; }
warn() { printf '  %s!%s %s\n' "$Y" "$N" "$1"; }
# the panel stopped for a change of the servers (panel_pause) runs again when the run ends here, before its own start below
die()  { printf '\n%s✗ %s%s\n' "$R" "$1" "$N"; [ "${PANEL_PAUSED:-0}" != 1 ] || docker start "$NAME" >/dev/null 2>&1; exit 1; }

# 2>/dev/null: not as root .env is unreadable (0600) — "awg-router info" then says "Run as root" without a grep error first
# -a: with zeros in it (what a power loss leaves of a line just added, by an installer before 1.27.0) the file is binary for grep, and every
# setting came back empty: the panel was set up as a new one, open to the internet (Я8а.36)
envget() { [ -f "$ENV_FILE" ] && grep -aE "^$1=" "$ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2- || true; }
SNI_PORT="$(envget SNI_PROXY_PORT)"   # where the panel's handler for domain rules listens (10443 unless set)

# Reads an answer from the terminal; without a terminal returns the default.
ask() { # $1 prompt, $2 default → REPLY
  printf '%s' "$1"
  if ! read -r REPLY 2>/dev/null </dev/tty; then REPLY=""; echo "$2"; fi
  REPLY="${REPLY:-$2}"
}

have_tty() { { : </dev/tty; } 2>/dev/null; }   # a person can answer (an update from the panel has no terminal)

choose() { # $1 question, then options; answer number in CHOICE
  local q="$1"; shift
  local n=$# i=1
  printf '\n%s%s%s\n' "$B" "$q" "$N"
  [ -n "${CHOOSE_NOTE:-}" ] && printf '%s\n' "$CHOOSE_NOTE"      # one line under the question (CHOOSE_NOTE=… choose …)
  for opt in "$@"; do printf '  %d) %s\n' "$i" "$opt"; i=$((i+1)); done
  while true; do
    ask "Enter a number [1]: " 1
    CHOICE="$REPLY"
    # 10#: "01" is 1 — the answer is compared as text, and it was taken for the last option (Я8а.23)
    [[ "$CHOICE" =~ ^[0-9]+$ ]] && [ "$CHOICE" -ge 1 ] && [ "$CHOICE" -le "$n" ] && { CHOICE=$((10#$CHOICE)); return; }
  done
}

# grep reads the whole stream: with pipefail an early exit (grep -q) would make awk die of SIGPIPE
# and hide a busy port behind a failed pipeline.
port_busy() { ss -Hltnu 2>/dev/null | awk '{print $5}' | grep -E "[:.]$1\$" >/dev/null; }
# A UDP port is in use (Н9: the AmneziaWG server's port; a web server on TCP 443 doesn't take UDP 443 — port_busy said it did,
# and a move from the host was refused "UDP port 443 is taken by another program")
udp_busy() { ss -Hltnu 2>/dev/null | awk '$1 == "udp" {print $5}' | grep -E "[:.]$1\$" >/dev/null; }
tcp_busy() { ss -Hltnu 2>/dev/null | awk '$1 == "tcp" {print $5}' | grep -E "[:.]$1\$" >/dev/null; }

# Ports that Chrome, Firefox and Safari refuse to open (ERR_UNSAFE_PORT)
UNSAFE_PORTS=" 1 7 9 11 13 15 17 19 20 21 22 23 25 37 42 43 53 69 77 79 87 95 101 102 103 104 109 110 111 113 115 117 119 123 135 137 139 143 161 179 389 427 465 512 513 514 515 526 530 531 532 540 548 554 556 563 587 601 636 989 990 993 995 1719 1720 1723 2049 3659 4045 4190 5060 5061 6000 6566 6665 6666 6667 6668 6669 6679 6697 10080 "
unsafe_port() { [[ "$UNSAFE_PORTS" == *" $1 "* ]]; }

# Ports a random AmneziaWG port never lands on: other VPNs, VoIP, STUN and local discovery — operators and DPI
# often throttle or drop them. A port typed in by hand is not checked against this list.
AWG_AVOID=" 1080 1194 1701 1723 1812 1813 1900 3478 3479 4500 5060 5061 5353 5355 "

# Why a port can't be the panel's (nothing — it can): $1 port, $2 the panel's current port, which is
# "in use" by the panel itself and stays allowed on --reconfigure (80 too, if it already is there). 443 is allowed when nothing listens
# on it over TCP (1.27.0): an AmneziaWG server on UDP 443 is no obstacle. The port of a SOCKS5 server that is switched off is its own
panel_port_problem() {
  local p="$1"
  # без ведущих нулей: «0080» для [ ] — это 80, а для сравнений строкой и в .env — не 80
  if ! [[ "$p" =~ ^[1-9][0-9]*$ ]] || [ "$p" -gt 65535 ]; then
    echo "A number from 1 to 65535 is required"
  elif [ "$p" = "${2:-}" ]; then
    :
  elif [ "$p" = 80 ]; then
    echo "Port 80 can't be the panel's: it is needed for Let's Encrypt"
  elif unsafe_port "$p"; then
    echo "Browsers refuse to open port $p, pick another"
  elif [ "$p" = "${SNI_PORT:-10443}" ]; then
    echo "Port $p is used by the panel for domain rules, pick another"
  elif [ "$p" = "$(conf_port "${SOCKS_DATA:-}/socks.conf")" ]; then
    echo "Port $p is the SOCKS5 server's, pick another"
  elif if [ "$p" = 443 ]; then tcp_busy "$p"; else port_busy "$p"; fi; then
    echo "Port $p is in use, pick another"
  fi
}

# Why a UDP port can't be the AmneziaWG server's: $1 port. 53 is where DNS on the server listens. The ports of a WireGuard server and a SOCKS5
# input kept from an earlier install are theirs, though nobody listens on them now: with the same port one of the two never started (Ч2а6.03)
awg_port_problem() {
  local p="$1"
  if ! [[ "$p" =~ ^[1-9][0-9]*$ ]] || [ "$p" -gt 65535 ]; then
    echo "A number from 1 to 65535 is required"
  elif [ "$p" = 53 ]; then
    echo "Port 53 is used by DNS on the server, pick another"
  elif [ "$p" = "$(conf_port "${WG_DATA:-}/awgw0.conf")" ]; then
    echo "Port $p is the WireGuard server's, pick another"
  elif [ "$p" = "$(conf_port "${SOCKS_DATA:-}/socks.conf")" ]; then
    echo "Port $p is the SOCKS5 server's, pick another"
  elif udp_busy "$p" && ! replaced_port "$p"; then
    echo "Port $p is in use, pick another"
  fi
}
# $1 is the port of the server the new one replaces: it runs until the new one is made (replaced_gone), then the port is free
replaced_port() {
  if [ "${REPLACE_HOST:-0}" = 1 ] && [ "$1" = "$(conf_port "$HOSTCONF")" ] && ip link show awg0 >/dev/null 2>&1; then return 0; fi
  [ -n "${BROKEN:-}" ] && [ -n "$(docker port "$BROKEN" "$1/udp" 2>/dev/null)" ]
}
awg_random_problem() { [[ "$AWG_AVOID" == *" $1 "* ]] && echo avoided || awg_port_problem "$1"; }

# A random port from $1 to $2 that the check $3 accepts (prints nothing); none — prints nothing
random_port() { # $1 min, $2 max, $3 check
  local p n=$(( $2 - $1 + 1 )) i
  for _ in $(seq 1 200); do
    p=$(( $1 + RANDOM % n ))
    [ -z "$("$3" "$p")" ] && { echo "$p"; return; }
  done
  p=$(( $1 + RANDOM % n ))
  for (( i = 0; i < n; i++ )); do          # almost everything is taken: go through the range in order
    [ -z "$("$3" "$p")" ] && { echo "$p"; return; }
    p=$(( p < $2 ? p + 1 : $1 ))
  done
}

# An address of a private network, or of a provider's own (100.64/10): in a cloud the server has only such a one, the public one is outside
private_ip() { [[ "$1" =~ ^(10|127|169\.254|192\.168|172\.(1[6-9]|2[0-9]|3[01])|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))\. ]]; }

public_ip() {
  local ip=""
  for u in https://api.ipify.org https://ifconfig.me/ip https://ipv4.icanhazip.com; do
    # the system's own address, not the panel's chosen one (command curl: past the AWGR_FROM wrapper)
    ip=$(command curl -4fsS --max-time 6 "$u" 2>/dev/null | tr -d '[:space:]') && [[ "$ip" =~ ^[0-9]+(\.[0-9]+){3}$ ]] && { echo "$ip"; return; }
  done
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'
}

# Who logs in over ssh for the tunnel command: the user behind sudo, else who opened the terminal (su -),
# else the one saved at install (an update from the panel runs without either), else root
ssh_user() {
  local u="${SUDO_USER:-}"
  [ -n "$u" ] && [ "$u" != root ] && { echo "$u"; return; }
  u="$(logname 2>/dev/null || true)"
  [ -n "$u" ] && [ "$u" != root ] && { echo "$u"; return; }
  u="$(envget SSH_USER)"
  echo "${u:-root}"
}
# The ssh server's port, if it is not 22 (empty for 22); when it can't be told now — the one saved at install
ssh_port() {
  local p
  p="$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2; exit}')"
  # the first address:port in the sshd line is the local one (with or without the Netid column)
  [ -n "$p" ] || p="$(ss -Hltnp 2>/dev/null | awk '/"sshd"/ {for (i = 1; i <= NF; i++) if ($i ~ /:[0-9]+$/) {
    n = split($i, a, ":"); print a[n]; exit}}')"
  [[ "$p" =~ ^[0-9]+$ ]] || p="$(envget SSH_PORT)"
  [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" != 22 ] && echo "$p"
  return 0
}

# What is wrong with the panel, for the first line of "awg-router info": "AWG Router is ready" stood there over a stopped panel, one that restarts
# without end because its port is taken, and a Docker that is down — and it is the command people are sent to when the panel doesn't open
# (Я8а.04, Я10.35). Nothing printed — the panel works
panel_problem() {
  local s rc=0 p who t=() said=0
  command -v docker >/dev/null || { echo "The panel is not running: there is no Docker on this server"; return 0; }
  timeout --foreground 5 true 2>/dev/null && t=(timeout --foreground "${AWGR_DOCKER_WAIT:-10}")
  for _ in $(seq 1 "${AWGR_INFO_WAIT:-30}"); do       # the panel writes its address when its port is open: a few seconds after a start
    s="$(${t[@]+"${t[@]}"} docker container inspect -f '{{.State.Status}}' "$NAME" 2>&1)"; rc=$?
    [ "$rc" = 0 ] && [ "$s" = running ] || break
    [ ! -f "$DIR/data/status.json" ] || return 0
    [ "$said" = 1 ] || echo "  Waiting for the panel…" >&2
    said=1; sleep 1
  done
  # the panel is stopped and made again by an installer at work: "start it" would be the wrong advice. The awg-router command that has
  # called us holds the same lock
  p="$(cat "$INSTALL_LOCK" 2>/dev/null)"
  if [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" != "$PPID" ] && [ "$(basename "$(readlink "/proc/$p/exe" 2>/dev/null)")" = bash ] \
     && command -v flock >/dev/null && ! flock -n "$INSTALL_LOCK" true; then
    echo "An install or an update of AWG Router is running"
  elif [[ "$s" == *"permission denied"* ]]; then echo "Run as root: sudo awg-router info"
  elif [ "$rc" != 0 ] && [[ "${s,,}" == *"no such container"* ]]; then echo "The panel's container is gone. To make it again: awg-router update"
  elif [ "$rc" = 124 ]; then echo "Docker does not answer. Look at: systemctl status docker"      # what it says when cut short is not the reason
  elif [ "$rc" != 0 ]; then echo "Docker does not answer${s:+ ($(tail -n 1 <<<"$s" | cut -c1-120))}. Look at: systemctl status docker"
  elif [ "$s" = running ]; then echo "The panel is still starting. What it is doing: awg-router logs"
  elif [ "$s" = restarting ]; then
    s="$(${t[@]+"${t[@]}"} docker logs --tail 30 "$NAME" 2>&1 | grep -v '^[[:space:]]*$' | tail -n 1 | cut -c1-160)"
    if [[ "$s" == *"Address"*"in use"* ]]; then
      p="$(envget PANEL_PORT)"
      who="$(ss -Hltnp 2>/dev/null | awk -v p=":$p" 'substr($4, length($4) - length(p) + 1) == p' | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -n 1)"
      s="port $p is taken${who:+ by $who}"
    fi
    echo "The panel does not start: ${s:-look at awg-router logs}"
  else echo "The panel is not running ($s). To start it: docker start $NAME"; fi
}

print_info() {
  local url pass access port tls_line sport lport bad="" c="$G"
  # the end of an install has just seen the panel answer
  if [ "${INFO_ONLY:-0}" = 1 ]; then bad="$(panel_problem)"; [ -z "$bad" ] || c="$Y"; fi
  pass="$(envget PANEL_PASSWORD)"
  access="$(envget PANEL_ACCESS)"
  port="$(envget PANEL_PORT)"
  url=""
  [ -f "$DIR/data/status.json" ] && url=$(python3 -c "import json;print(json.load(open('$DIR/data/status.json'))['url'])" 2>/dev/null || true)
  printf '\n%s════════════════════════════════════════════════════════%s\n' "$c" "$N"
  printf '%s  %s%s\n' "$B" "${bad:-AWG Router is ready}" "$N"
  printf '%s════════════════════════════════════════════════════════%s\n' "$c" "$N"
  # no address — a panel that isn't up yet, as the first line says: "Link: ?" told nothing
  if [ "$access" = "ssh" ]; then
    echo "  The panel is reachable only through an SSH tunnel."
    echo "  1) On your phone (Termux) or computer run:"
    sport="$(ssh_port)"
    # a port below 1024 (443) can be opened only by root on that computer, and not at all in Termux: 8443 there
    lport="$port"; [ "$port" -ge 1024 ] 2>/dev/null || { lport=$((port + 8000)); url="${url/:$port\//:$lport/}"; }
    printf '     %sssh -N -L %s:127.0.0.1:%s%s %s@%s%s\n' "$C" "$lport" "$port" "${sport:+ -p $sport}" \
      "$(ssh_user)" "$(envget PUBLIC_HOST)" "$N"
    [ -z "$url" ] || printf '  2) Keep it running and open in the browser:\n     %s%s%s\n' "$C$B" "$url" "$N"
  else
    [ -z "$url" ] || printf '  Link:     %s%s%s\n' "$C$B" "$url" "$N"
  fi
  if [ -f "$DIR/data/panel_password.json" ]; then
    echo "  Password: changed in the panel (reset: awg-router password)"
  else
    printf '  Password: %s%s%s\n' "$B" "${pass:-not in $ENV_FILE}" "$N"
  fi
  if [ -f "$DIR/data/status.json" ] && [ "$access" != "ssh" ]; then
    tls_line=$(python3 - "$DIR/data/status.json" <<'PY' 2>/dev/null
import json, sys, time
s = json.load(open(sys.argv[1])).get("tls", {})
exp = s.get("expires")
d = time.strftime("%Y-%m-%d %H:%M", time.localtime(exp)) if exp else "?"
err = s.get("error") or ""
if isinstance(err, dict):   # a message for the panel: {"$t": key, "p": params}
    p = err.get("p") or {}
    err = f"port 80 is used by {p.get('server')}" if err.get("$t") == "tls.port80" else ""
if s.get("active") == "letsencrypt":
    print(f"Let's Encrypt certificate valid until {d}, renews automatically")
elif s.get("active") == "custom":
    print(f"Own certificate valid until {d}")
elif s.get("active") == "selfsigned":
    print("Temporary self-signed certificate (the browser will warn)" + (f". Let's Encrypt: {err}"[:180] if err else ""))
PY
)
    [ -n "$tls_line" ] && printf '  %s\n' "$tls_line"
  fi
  echo "  Show this again: awg-router info"
  printf '\n'
}

# ------------------------------------------------------------------ kernel module
# The AmneziaWG kernel module (recommended) encrypts inside the kernel and uses far fewer system resources
# than amneziawg-go. A new install asks for it when the server fits (kernel_fit); `awg-router install-kernel`
# and the panel's "Install the module" button run install_kernel too. With the module the AWG server moves
# to it by itself after a restart (awg-quick prefers the kernel), and the AmneziaWG exits follow the server.
# Only a 3.x module speaks AWG 3.1 — an older one leaves the server without awg0, so it is removed again.
# Any failure leaves the server on amneziawg-go: during an install (KERNEL_SOFT=1) it is a warning, not a stop.
AWG_SYS="${AWGR_SYS:-/sys}"; OS_RELEASE="${AWGR_OS_RELEASE:-/etc/os-release}"
MODLOAD="${AWGR_MODLOAD:-/etc/modules-load.d/amneziawg.conf}"
# Written by the panel when the AWG server didn't come up on the module (it switched the server to
# amneziawg-go): without it the next `ip link add … type amneziawg` would load the module again.
MODBLOCK="${AWGR_MODBLOCK:-/etc/modprobe.d/awg-router-amneziawg.conf}"
PANIC_CONF="${AWGR_PANIC_CONF:-/etc/sysctl.d/90-awg-router-panic.conf}"
kfail() { [ "${KERNEL_SOFT:-0}" = 1 ] || die "$1"; warn "$1"; }
# Loaded at boot, before Docker starts the AWG container: otherwise the module comes only when awg-quick asks
# for it, and a server whose container starts first could quietly come up on amneziawg-go.
module_autoload() { mkdir -p "$(dirname "$MODLOAD")" && echo amneziawg > "$MODLOAD"; }
KERNEL_MIN=3
module_version() { # loaded module: /sys, or modinfo for builds without a version file
  [ -d "$AWG_SYS/module/amneziawg" ] || return 0
  cat "$AWG_SYS/module/amneziawg/version" 2>/dev/null || modinfo -F version amneziawg 2>/dev/null || true
}
module_new_enough() { local m="${1%%.*}"; [[ "$m" =~ ^[0-9]+$ ]] && [ "$m" -ge "$KERNEL_MIN" ]; }

# Can this server build and load the module? 0 — yes; otherwise KERNEL_WHY says why not.
kernel_fit() {
  local virt id ver
  KERNEL_WHY=""
  virt=$(systemd-detect-virt -c 2>/dev/null || true)
  if [ -n "$virt" ] && [ "$virt" != none ]; then
    KERNEL_WHY="This server is a container ($virt): it can't load kernel modules."; return 1
  fi
  case "$(uname -m)" in
    x86_64|aarch64) ;;
    *) KERNEL_WHY="Only x86_64 and aarch64 are supported (this is $(uname -m))."; return 1 ;;
  esac
  id=$(. "$OS_RELEASE" 2>/dev/null && echo "${ID:-}"); ver=$(. "$OS_RELEASE" 2>/dev/null && echo "${VERSION_ID:-0}")
  case "$id" in
    ubuntu) [ "${ver%%.*}" -ge 22 ] 2>/dev/null || { KERNEL_WHY="Ubuntu 22.04 or newer is needed (this is $ver)."; return 1; } ;;
    debian) [ "${ver%%.*}" -ge 12 ] 2>/dev/null || { KERNEL_WHY="Debian 12 or newer is needed (this is $ver)."; return 1; } ;;
    *) KERNEL_WHY="Only Ubuntu and Debian are supported (this is ${id:-unknown}). To build the module by hand: https://github.com/amnezia-vpn/amneziawg-linux-kernel-module"; return 1 ;;
  esac
}

# A crash in a kernel module takes the whole kernel down: with kernel.panic the server reboots by itself
# instead of hanging until someone resets it at the hosting provider. An own setting is left alone.
kernel_panic_reboot() {
  [ "$(sysctl -n kernel.panic 2>/dev/null || echo 1)" = 0 ] || return 0
  mkdir -p "$(dirname "$PANIC_CONF")" && echo "kernel.panic = 10" > "$PANIC_CONF"
  sysctl -q -w kernel.panic=10 2>/dev/null || true
}

# The Amnezia PPA on Debian: the key is the one Launchpad says signs the PPA (full fingerprint, not a
# short id), fetched from the Ubuntu keyserver and checked before apt trusts it.
amnezia_ppa_debian() {
  local fp tmp key=/usr/share/keyrings/amnezia-ppa.gpg src=https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu
  fp=$(curl -fsS --max-time 30 https://api.launchpad.net/1.0/~amnezia/+archive/ubuntu/ppa 2>/dev/null \
       | grep -o '"signing_key_fingerprint": *"[0-9A-F]*"' | grep -o '[0-9A-F]\{40\}' | head -1)
  [ -n "$fp" ] || return 1
  tmp=$(mktemp -d)
  if ! curl -fsS --max-time 30 "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x$fp" -o "$tmp/key.asc" \
     || ! gpg --batch --quiet --dearmor -o "$tmp/key.gpg" "$tmp/key.asc" \
     || ! gpg --batch --show-keys --with-colons "$tmp/key.gpg" 2>/dev/null | grep "^fpr:::::::::$fp:" >/dev/null; then
    rm -rf "$tmp"; return 1
  fi
  install -m 0644 "$tmp/key.gpg" "$key"; rm -rf "$tmp"
  # the source package is the same for every release; deb-src lets DKMS fetch what it needs
  printf 'deb [signed-by=%s] %s focal main\ndeb-src [signed-by=%s] %s focal main\n' "$key" "$src" "$key" "$src" \
    > /etc/apt/sources.list.d/amnezia-ppa.list
}

# An installation of packages cut off earlier (a power loss, a reboot by the hosting's button) stops every later one with "dpkg was interrupted",
# however many times it is repeated (Я8а.34). This finishes it; where nothing is pending — a moment and no change, where apt is busy — refused
# at once, and apt-get waits by itself. Not only when dpkg --audit says so: a half-written record it doesn't name, and apt stops on it too
dpkg_finish() {
  local log="${APT_LOG:-${DIR:-}/data/apt.log}"
  [ -d "${log%/*}" ] || log=/dev/null
  [ -z "$(dpkg --audit 2>/dev/null)" ] || echo "  Finishing an installation of packages that was cut off earlier…"
  DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold --configure -a </dev/null >>"$log" 2>&1 || true
}
# The same cut tears or empties the lists of packages apt had just downloaded. "apt-get update" compares only the release files, finds them
# unchanged and leaves the lists as they are, so every next run ended the same way, for weeks (the stand 2027-01-01). They are only a cache
lists_torn() { # $1 how apt-get ended, $2 what it said → 0: that was it, the lists are removed, and the next update downloads them anew
  # apt of Ubuntu 24.04 says nothing about a torn list: it crashes (134, 139)
  [ "$1" = 134 ] || [ "$1" = 139 ] || grep -E '^E: (The package (cache|lists) |Unable to (locate package|correct problems)|Package .* has no installation candidate)' <<<"$2" >/dev/null || return 1
  rm -rf "${AWGR_APT_LISTS:-/var/lib/apt/lists}"/*
}

# "apt-get update" fails when any source of packages on the server does not answer — an old PPA of somebody else's, a mirror that is being
# synced — and every other list is fresh all the same. Taken for "no", it left the server on amneziawg-go with all the module needs at
# hand (Ч4б.13). The packages decide: what can't be had after a failed update is asked for once more in 30 s
KERNEL_APT=""                         # what the last update said when it failed: which source it is
kernel_apt_update() {
  local out
  out="$(apt-get update -qq -o DPkg::Lock::Timeout=300 2>&1 >/dev/null)" && { KERNEL_APT=""; return 0; }
  if lists_torn "$?" "$out"; then out="$(apt-get update -qq -o DPkg::Lock::Timeout=300 2>&1 >/dev/null)" && { KERNEL_APT=""; return 0; }; fi
  printf '%s\n' "$out" >&2
  KERNEL_APT="apt-get update: $(grep -m1 '^E: ' <<<"$out" | cut -c4-123)"
}
kernel_apt() { # packages → 1
  apt-get install -y -qq "$@" -o DPkg::Lock::Timeout=300 >/dev/null && return 0
  [ -n "${KERNEL_APT:-}" ] || return 1
  sleep 30; kernel_apt_update
  apt-get install -y -qq "$@" -o DPkg::Lock::Timeout=300 >/dev/null
}
kernel_get() { apt-get install -y -qq -d "$1" -o DPkg::Lock::Timeout=300 >/dev/null; }    # downloaded only
kernel_source() { grep -rlE 'ppa\.launchpad(content)?\.net/amnezia/ppa' "${AWGR_APT_SRC:-/etc/apt/sources.list.d}" >/dev/null 2>&1; }
kernel_pkg() { # the module's package the lists have now, or nothing
  local p; for p in amneziawg-dkms amneziawg; do apt-cache show "$p" >/dev/null 2>&1 && { echo "$p"; return 0; }; done
}

# Debian keeps the headers only of its current kernels, and a server is rebooted far less often than its kernel is updated: the headers of
# the running kernel are gone, though the kernel is a stock one (the owner 2026-12-21 05:07). Two cases have a command of their own: a
# newer kernel is in /boot and waits for a reboot; or the kernel is outdated and its kind (amd64, cloud-amd64, generic, aws …) has a
# newer one. The installer updates nothing and doesn't reboot. With AWGR_WHY=1 (the panel's button) a line "why=…" before the message
# tells the panel which case it is; kernel.log keeps it, the panel hides it like "exit=".
BOOT_DIR="${AWGR_BOOT:-/boot}"
kernel_name_kind() { # the kind in a kernel's name: Debian 13 6.12.74+deb13+1-cloud-amd64, Debian 12 6.1.0-28-amd64 and 6.12.9+bpo-amd64, Ubuntu 6.8.0-45-generic
  local k
  if [[ "$1" =~ \+(deb[0-9]+|bpo)(\+[0-9]+)?-([a-z0-9.+-]+)$ ]]; then k="${BASH_REMATCH[3]}"
  elif [[ "$1" =~ ^[0-9.]+-[0-9]+-([a-z][a-z0-9.+-]*)$ ]] && [ "$(. "$OS_RELEASE" 2>/dev/null && echo "${ID:-}")" = debian ]; then
    k="${BASH_REMATCH[1]}"
  else k="${1##*-}"
  fi
  [[ "$k" =~ ^[a-z][a-z0-9.+-]*$ ]] && echo "$k"
}
# The kinds whose kernel and headers the lists have, the nearest to the running kernel first: the installed meta package that pulled it (it
# may not be the first: linux-image-generic stands next to …-generic-hwe-24.04, and Debian 12 has 6.12 next to its own 6.1), then those of
# its branch (6.12-cloud-amd64), then — not with $2 = near — the others: installed ones, the kind from its name, the newer branch of Ubuntu
kernel_kinds() { # $1 the running kernel, $2 near
  local p k d name branch="" mine=() rest=() near=() far=() seen=" "
  [[ "$1" =~ ^([0-9]+\.[0-9]+) ]] && branch="${BASH_REMATCH[1]}"
  while read -r k d; do
    k="${k#linux-image-}"
    # linux-image-6.12.74+deb13+1-amd64 is one kernel, not a kind; linux-image-6.12-amd64 is a kind
    [[ "$k" =~ ^([0-9]+\.[0-9]+-)?[a-z][a-z0-9.+-]*$ ]] || continue
    if [[ " ${d//,/ } " == *" linux-image-$1 "* ]]; then mine+=("$k"); else rest+=("$k"); fi
  done < <(dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Depends}\n' 'linux-image-*' 2>/dev/null | sed -n 's/^ii *//p')
  name="$(kernel_name_kind "$1")"
  [ -z "$name" ] || rest=("$branch-$name" ${rest[@]+"${rest[@]}"} "$name" "$name-hwe-$(. "$OS_RELEASE" 2>/dev/null && echo "${VERSION_ID:-}")")
  for p in ${mine[@]+"${mine[@]}"} - ${rest[@]+"${rest[@]}"}; do
    [ "$p" != - ] || { mine=(); continue; }
    [[ "$seen" != *" $p "* ]] || continue
    seen="$seen$p "
    apt-cache show "linux-image-$p" >/dev/null 2>&1 && apt-cache show "linux-headers-$p" >/dev/null 2>&1 || continue
    if [ ${#mine[@]} != 0 ] || [[ "$(kernel_of "$p")" == "$branch".* ]]; then near+=("$p"); else far+=("$p"); fi
  done
  [ "${2:-}" = near ] && far=()
  for p in ${near[@]+"${near[@]}"} ${far[@]+"${far[@]}"}; do echo "$p"; done
}
kernel_kind() { kernel_kinds "$1" near | head -n 1; }
kernel_newer() { [ -n "$2" ] && [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$2" ]; }    # is $2 newer than $1
kernel_of() { LC_ALL=C apt-cache depends "linux-image-$1" 2>/dev/null | sed -nE 's/^[ |]*Depends: linux-image-([0-9][^ ]*).*/\1/p' | sort -V | tail -1; }  # the kernel a kind gives now
kernel_waits() { # the newest kernel of the same kind in /boot, when it is newer than the running one
  local f v new="" kind; kind="$(kernel_name_kind "$1")"
  for f in "$BOOT_DIR"/vmlinuz-*; do
    [ -f "$f" ] || continue
    v="${f##*/vmlinuz-}"
    [ "$(kernel_name_kind "$v")" = "$kind" ] || continue
    new="$(printf '%s\n%s\n' "$new" "$v" | sort -V | tail -1)"
  done
  kernel_newer "$1" "$new" && echo "$new"
}
kernel_stale() { # → 1 when the headers are gone for one of the two known reasons (the message is said)
  local cur new k kind="" cmd; cur="$(uname -r)"
  apt-cache show "linux-headers-$cur" >/dev/null 2>&1 && return 0
  new="$(kernel_waits "$cur")"
  if [ -n "$new" ]; then
    [ "${AWGR_WHY:-0}" = 1 ] && echo "why=reboot"
    kfail "A newer kernel ($new) is installed and waits for a reboot: reboot the server, then install the module again. The AWG server keeps using amneziawg-go."
    return 1
  fi
  if [ -n "${KERNEL_APT:-}" ]; then     # the lists didn't all come: a mirror being synced may have the headers in half a minute (Ч4б.13)
    sleep 30; kernel_apt_update
    apt-cache show "linux-headers-$cur" >/dev/null 2>&1 && return 0
  fi
  # only a kernel newer than the running one: the boot loader starts the newest there is, and with an older one the reboot came back to the
  # same kernel and the same advice, every time (Щ3.01). And only what apt can install: Debian 12 has a 6.12 kernel whose headers package
  # is only a name — it asks for one that isn't in the lists (2026-12-22). None — the usual "no headers for this kernel"
  for k in $(kernel_kinds "$cur"); do
    kernel_newer "$cur" "$(kernel_of "$k")" && LC_ALL=C apt-get install -s -y "linux-image-$k" "linux-headers-$k" >/dev/null 2>&1 && { kind="$k"; break; }
  done
  [ -n "$kind" ] || return 0
  cmd="apt-get update && apt-get install -y linux-image-$kind linux-headers-$kind && reboot"
  [ "${AWGR_WHY:-0}" = 1 ] && echo "why=old $cmd"
  kfail "Kernel $cur is outdated: its headers are no longer in the repository. Update the kernel and reboot ($cmd), then install the module again. The AWG server keeps using amneziawg-go."
  return 1
}

install_kernel() {
  step "AmneziaWG kernel module"
  local v id pkg kind
  rm -f "$MODBLOCK"          # the panel switched the module off after a failure: trying again means allowing it
  v=$(module_version)
  if [ -n "$v" ] && module_new_enough "$v"; then
    ok "Already loaded: version $v"
    module_autoload; kernel_panic_reboot
    kernel_next; return 0
  fi
  kernel_fit || { kfail "$KERNEL_WHY The AWG server keeps using amneziawg-go."; return 1; }
  # Installed but not loaded (amneziawg-go was picked in the panel, or the panel switched the module off after a
  # failure): no build and no PPA needed, just load it.
  if [ -z "$v" ] && module_new_enough "$(modinfo -F version amneziawg 2>/dev/null || true)" \
     && modprobe amneziawg 2>/dev/null && v=$(module_version) && [ -n "$v" ] && module_new_enough "$v"; then
    ok "Kernel module loaded: version $v"
    module_autoload && ok "Loaded at boot too ($MODLOAD)"
    kernel_panic_reboot
    kernel_next; return 0
  fi
  v=$(module_version)
  id=$(. "$OS_RELEASE" 2>/dev/null && echo "${ID:-}")
  [ -n "$v" ] && warn "Module $v is loaded: it is older than $KERNEL_MIN.x and doesn't speak AWG 3.1 — it will be replaced."
  if command -v mokutil >/dev/null && mokutil --sb-state 2>/dev/null | grep -i enabled >/dev/null; then
    warn "Secure Boot is on: a module built here won't load unless you enroll a signing key (mokutil)."
  fi
  echo "  The module is built here for kernel $(uname -r) (a few minutes)."
  if [ "${KERNEL_SOFT:-0}" != 1 ]; then    # during an install the answer was the engine question
    ask "Continue? [y/N]: " "${AWGR_YES:-n}"
    [[ "$REPLY" =~ ^[Yy] ]] || die "Cancelled: nothing was changed."
  fi
  export DEBIAN_FRONTEND=noninteractive    # a fresh VM may run unattended-upgrades: wait for the apt lock
  dpkg_finish
  kernel_apt_update
  kernel_stale || return 1
  kernel_apt "linux-headers-$(uname -r)" dkms gnupg curl \
    || { kfail "Could not install the kernel headers for $(uname -r) (${KERNEL_APT:-a custom kernel?}). The AWG server keeps using amneziawg-go."; return 1; }
  if [ "$id" = ubuntu ]; then
    # Launchpad's API now and then cuts an answer short (IncompleteRead): three tries before giving up. add-apt-repository reads every
    # source too and fails for somebody else's: what counts is whether the Amnezia one is there
    kernel_apt software-properties-common python3-launchpadlib \
      && { add-apt-repository -y ppa:amnezia/ppa >/dev/null || kernel_source || { sleep 10; add-apt-repository -y ppa:amnezia/ppa >/dev/null; } || kernel_source \
           || { sleep 30; add-apt-repository -y ppa:amnezia/ppa >/dev/null; } || kernel_source; } \
      || { kfail "Could not add ppa:amnezia/ppa (Launchpad unreachable?). The AWG server keeps using amneziawg-go."; return 1; }
  else
    amnezia_ppa_debian \
      || { kfail "Could not add the Amnezia repository (Launchpad or the key server is unreachable). The AWG server keeps using amneziawg-go."; return 1; }
  fi
  kernel_apt_update
  # only the module: the panel brings its own awg and awg-quick, and the AWG server has its own. Downloaded first: a server of packages
  # that does not answer was called "the PPA may not support this kernel"
  pkg="$(kernel_pkg)"
  if [ -z "$pkg" ] || ! kernel_get "$pkg"; then
    sleep 30; kernel_apt_update; pkg="$(kernel_pkg)"
    [ -n "$pkg" ] && kernel_get "$pkg" \
      || { kfail "Could not download the module from the Amnezia PPA${KERNEL_APT:+ ($KERNEL_APT)}: try again later. The AWG server keeps using amneziawg-go."; return 1; }
  fi
  echo "  Building the module ($pkg) …"
  # --reinstall: a package that is there already (the module was lost with a kernel update — DKMS had no headers for the new kernel) is
  # built for the running kernel again; without it apt did nothing, the module didn't load, and the package was removed (stand 2026-12-21)
  if ! apt-get install -y -qq "$pkg" --reinstall -o DPkg::Lock::Timeout=300 >/dev/null 2>&1; then
    apt-get remove -y -qq "$pkg" -o DPkg::Lock::Timeout=300 >/dev/null 2>&1   # a failed DKMS build would retry on every kernel update
    kfail "The module did not build for kernel $(uname -r): the Amnezia PPA may not support this kernel yet (details: /var/lib/dkms/amneziawg/*/build/make.log). Nothing changed — the AWG server keeps using amneziawg-go."
    return 1
  fi
  [ -n "$v" ] && rmmod amneziawg 2>/dev/null       # the old one goes if nothing uses it
  if ! modprobe amneziawg 2>/dev/null; then
    apt-get remove -y -qq "$pkg" -o DPkg::Lock::Timeout=300 >/dev/null 2>&1
    kfail "The module was built but doesn't load (Secure Boot?) — removed again. The AWG server keeps using amneziawg-go."
    return 1
  fi
  v=$(module_version)
  if [ -z "$v" ]; then
    warn "The module is loaded, but its version can't be read."
  elif ! module_new_enough "$v"; then
    local file; file=$(modinfo -F version amneziawg 2>/dev/null || true)
    if [ -n "$file" ] && module_new_enough "$file"; then
      warn "Version $file is installed, but the old $v is still in use: reboot the server to switch to it."
    else
      rmmod amneziawg 2>/dev/null; apt-get remove -y -qq "$pkg" -o DPkg::Lock::Timeout=300 >/dev/null 2>&1
      kfail "The PPA gave module $v, which doesn't speak AWG 3.1 ($KERNEL_MIN.x is needed) — removed again so the server keeps working."
      return 1
    fi
  fi
  # kernel headers of its kind too: with them a kernel update brings the new kernel's headers, and DKMS rebuilds the module for it by itself
  # (dkms recommends only linux-headers-amd64 or -generic, and nothing where apt takes no recommends). Not having them stops nothing
  kind="$(kernel_kind "$(uname -r)")"
  [ -z "$kind" ] || dpkg-query -W -f='${db:Status-Abbrev}' "linux-headers-$kind" 2>/dev/null | grep '^ii' >/dev/null \
    || apt-get install -y -qq "linux-headers-$kind" -o DPkg::Lock::Timeout=300 >/dev/null 2>&1 || true
  ok "Kernel module loaded: version ${v:-?}"
  module_autoload && ok "Loaded at boot too ($MODLOAD)"
  kernel_panic_reboot
  kernel_next
}

kernel_next() {
  [ "${KERNEL_NEW_SERVER:-0}" = 1 ] && return 0     # the server is created after this, right on the module
  echo "  The AWG server moves to the module when it restarts (its clients drop for a few seconds)."
}

# without root .env is unreadable (0600): info would print "ready" with no link and no password
if [ "$INFO_ONLY" = 1 ] && [ "$(id -u)" != 0 ] && [ -f "$DIR/.env" ] && [ ! -r "$DIR/.env" ]; then
  die "Run as root: sudo awg-router info"
fi
if [ "$INFO_ONLY" = 1 ]; then print_info; exit 0; fi
[ "$(id -u)" = 0 ] || die "Run as root: sudo -i, then the same command again"
install_lock
if [ "$KERNEL_ONLY" = 1 ]; then install_kernel; exit $?; fi
# An installer before 1.27.0 unpacked this version right over the panel's folder and started it: a power loss in the first half a minute left empty
# files there, and every "awg-router …" command then said nothing at all (Я8а.40). put_code does it by itself
sync -f "$DIR" 2>/dev/null || sync

# ------------------------------------------------------------------ the AWG server on the host
# Its files in its folder: the config, the clients' names, the keys a move from a container brings (movehost.KEY_FILES), the panel's
# files next to them, what a move that didn't come up left. Anything else there is not the server's: a tunnel of the owner's own
# (awg1.conf) starts from that folder at every boot (Ч4б.08). One list for setting the server aside and for removing it
host_server_files() {
  local d f; d="$(dirname "$HOSTCONF")"
  for f in "$HOSTCONF" "$d"/clientsTable "$d"/wireguard_server_private_key.key "$d"/wireguard_server_public_key.key "$d"/wireguard_psk.key \
           "$d"/awgr-*.nft "$d/${HOST_STOP_MARK:-awgr-uninstall-stop}" "$d"/awg0.conf.failed-* "$d"/clientsTable.failed-* \
           "$d"/awg0.conf.before-* "$d"/clientsTable.broken-*; do      # the panel's copies of a file it was about to rewrite: keys and names in them
    [ -e "$f" ] && printf '%s\n' "$f"
  done
  return 0
}
# Set aside into $1, not deleted: the server can be put back by hand, while the installer and the panel see no server on the host
# any more. Alone in its folder — the folder itself, in one step; another config next to it — only the server's files, its config
# first (recover_cut goes by it; the same call again moves the rest)
host_server_aside() { # $1 the new folder
  local d f; d="$(dirname "$HOSTCONF")"
  if [ ! -e "$1" ] && ! compgen -G "$d/*.conf" | grep -vxF "$HOSTCONF" >/dev/null; then
    mv "$d" "$1"; return
  fi
  mkdir -p "$1" && chmod 700 "$1" || return 1
  while read -r f; do mv -f "$f" "$1/" || return 1; done < <(host_server_files)
}
# A server's service on the host stops for good: off at boot, and its interface gone within 15 s whatever systemd does. A stop that hangs,
# or that failed before ("failed": its own wg-quick down never ran, and disable --now has nothing to do), left the interface up with its
# port open and its NAT: after "Remove them too" the clients of a removed server went straight out until a reboot (Ч2а5.03). So the
# interface decides, not systemd's answer; what is left goes here, with the iptables rules of its config (system.unit_off in the panel).
# The rules go also when the interface is gone already: amneziawg-go killed (no memory left) never ran its PostDown, and every start added
# one more set of them (Ш1.08) — but not while the unit is still stopping: that is a PostDown at work.
# "stop": it stays on at boot — a move or a replacement cut off before the server's folder goes brings it back with the next boot.
# Returns 1 when systemd did not stop it
host_unit_off() { # $1 the unit, $2 its interface, $3 its config, $4 "stop" or nothing (off at boot too)
  local rc=0 hung=0 net r t=()
  command -v timeout >/dev/null && t=(timeout 15)
  if [ "${4:-}" = stop ]; then ${t[@]+"${t[@]}"} systemctl stop "$1" >/dev/null 2>&1 || rc=$?
  else ${t[@]+"${t[@]}"} systemctl disable --now "$1" >/dev/null 2>&1 || rc=$?; fi
  [ "$rc" != 124 ] || hung=1
  [ "$rc" = 0 ] || rc=1
  if ip link show "$2" >/dev/null 2>&1; then
    ip link del "$2" >/dev/null 2>&1
    # nothing is left for the stop that hangs, and while it does the service can't start again
    [ "$hung" = 0 ] || ${t[@]+"${t[@]}"} systemctl kill --signal=SIGKILL "$1" >/dev/null 2>&1
  elif [ "$rc" != 0 ] && [ "$(${t[@]+"${t[@]}"} systemctl is-active "$1" 2>/dev/null)" = deactivating ]; then
    return 1
  fi
  command -v iptables >/dev/null 2>&1 || return "$rc"
  net="$(sed -n 's/^[[:space:]]*PostUp.* POSTROUTING -s \([0-9./]*\) .*/\1/p' "$3" 2>/dev/null | head -1)"
  # shellcheck disable=SC2086
  iptables -S FORWARD 2>/dev/null | awk -v i="$2" '$1 == "-A" && ($3 == "-i" || $3 == "-o") && $4 == i && / -j ACCEPT/ {$1 = "-D"; print}' \
    | while read -r r; do iptables $r >/dev/null 2>&1; done
  # shellcheck disable=SC2086
  [ -z "$net" ] || iptables -t nat -S POSTROUTING 2>/dev/null | awk -v n="$net" '$1 == "-A" && $3 == "-s" && $4 == n && / -j MASQUERADE/ {$1 = "-D"; print}' \
    | while read -r r; do iptables -t nat $r >/dev/null 2>&1; done
  return "$rc"
}
# Stopped, set aside, and only then off at boot: cut off in between, the old server comes back with the next boot
retire_host_server() { # $1 the folder to be (its own by default)
  local bak v; bak="${1:-$(dirname "$HOSTCONF").removed-$(date +%Y%m%d-%H%M%S)}"
  # by the interface, not by systemd's answer: a stop that failed or hung left it up on the kernel module, and "stopped" was said of a
  # server whose clients went on past the panel (Ш1.12)
  host_unit_off awg-quick@awg0 awg0 "$HOSTCONF" stop
  if ! host_server_aside "$bak"; then
    systemctl start awg-quick@awg0 >/dev/null 2>&1
    die "Could not move $(dirname "$HOSTCONF") aside: the old AmneziaWG server runs again"
  fi
  systemctl disable awg-quick@awg0 >/dev/null 2>&1
  ok "The old AmneziaWG server is stopped; its config is kept in $bak"
  # an older kernel module that only it held: install_kernel, with the server still running, could not unload it
  if [ "${WANT_KERNEL:-0}" = 1 ] && v="$(module_version)" && [ -n "$v" ] && ! module_new_enough "$v"; then
    rmmod amneziawg 2>/dev/null && modprobe amneziawg 2>/dev/null
  fi
  return 0
}
# A container's server takes the place of the one on the host (move_server with REPLACE_HOST, Ч4б.11) and did not come up, or the move was
# cut off: the one set aside is back, on again if it was. Where it lies is in the third line of $MODE_FROM. With its config in place and
# not in that folder it was cut off before the folder went, or after it came back: only the service is left to do — it stayed stopped until
# a reboot, and cut off on the way back, off for good (Ш1.04). A config in both — another server is there: not touched
host_server_back() {
  local a="" on="" d f; d="$(dirname "$HOSTCONF")"
  read -r a on < <(sed -n '3s/^aside //p' "${MODE_FROM:-/nonexistent}" 2>/dev/null) || true
  [[ "$a" == "$d".removed-* ]] || return 0
  if [ -f "$a/$(basename "$HOSTCONF")" ]; then
    [ ! -f "$HOSTCONF" ] || return 0
    mkdir -p "$d"
    for f in "$a"/*; do [ "${f##*/}" = "$(basename "$HOSTCONF")" ] || mv -f "$f" "$d/" || return 0; done
    mv -f "$a/$(basename "$HOSTCONF")" "$HOSTCONF" || return 0      # last: cut off before it, the same again goes on
  fi
  [ -f "$HOSTCONF" ] || return 0
  rmdir "$a" 2>/dev/null
  [ "$on" != on ] || systemctl enable --now awg-quick@awg0 >/dev/null 2>&1
  ok "The AmneziaWG server that was on the host is back"
}
# The panel, stopped while the servers change (it leads them: it would start one again, or make a new one). Cut off now — a power
# loss — it must come back by itself with the next boot: a container stopped by a command stays down under "unless-stopped", and
# there was neither the panel nor, after a cut move to the host, a server (check F, F2-03; Ч4б.02: two moves gave it "always", the
# other stops didn't, and "unless-stopped" was back before the panel was). Every stop of the panel goes through here; its own
# policy comes back with `docker compose up --force-recreate` at the end
panel_pause() {
  docker update --restart always "$NAME" >/dev/null 2>&1
  docker compose stop awg-router >/dev/null 2>&1
  PANEL_PAUSED=1
}
# The service file and programs the panel put on the host — only if the service file is the panel's own,
# so an AmneziaWG installed some other way is left alone.
# wg and wg-quick of the WireGuard server live in the panel's own folder ($WG_BIN), not in $HOST_BIN: there they replaced
# a WireGuard the server's owner had put in /usr/local/bin, came first in PATH and were removed with the panel (check Ts,
# Ts2-03) — /usr/local/bin/wg is never the panel's.
remove_host_runtime() {
  grep -q "(AWG Router)" "$HOST_UNIT" 2>/dev/null || return 0
  rm -f "$HOST_UNIT" "$HOST_BIN/awg" "$HOST_BIN/awg-quick" "$HOST_BIN/amneziawg-go"
  rm -rf "$WG_BIN"
  systemctl daemon-reload >/dev/null 2>&1
  ok "Removed the AmneziaWG and WireGuard programs and the service file the panel had installed"
}

# ------------------------------------------------------------------ a cut move or switch, put right
# The AmneziaWG switch's record (data/awg-off.json, the panel's system.AWG_OFF; stage 2.3, part 1b): "host" — switched off on
# the host, "container:<name>" — switched off, that container, nothing — on (or no record)
awg_off_mode() {
  python3 -c 'import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
if isinstance(d, dict) and d.get("mode") == "host":
    print("host")
elif isinstance(d, dict) and d.get("mode") == "container" and isinstance(d.get("name"), str):
    print("container:" + d["name"])' "$DIR/data/awg-off.json" 2>/dev/null
}
# A server moved from the host switched off (move_host): the record names our container, the way the panel's own
# system.awg_switch_off_container writes it — with the restart policy switching on gives back ("always", ours: made with "no"
# for the move, the panel would have taken that one); a change waiting for switching on was dropped by the move
panel_awg_off() { # is AmneziaWG switched off in the panel's settings (the Server tab; app/protos.py)?
  python3 -c 'import json, sys
try:
    s = json.load(open(sys.argv[1]))["settings"]
except Exception:
    sys.exit(1)
sys.exit(0 if isinstance(s, dict) and s.get("awg_on") is False else 1)' "$DIR/data/state.json" 2>/dev/null
}
# $2 "moved": the server came here from the host — a port, subnet or masking changed while it was off waits for switching on here too, so the
# config it last ran with ("last") comes along, without the host's NAT commands (Ч2а6.04: the change was dropped without a word, and the
# configs handed out after it never connected). A new server takes nothing from an earlier record
awg_off_to_container() { # $1 container, $2 "moved" or nothing
  python3 -c 'import json, os, re, sys, time
p, n, moved = sys.argv[1:4]
rec = {"mode": "container", "name": n, "own": True, "policy": "always", "at": time.time()}
if moved:
    try:
        old = json.load(open(p))
    except Exception:
        old = None
    if isinstance(old, dict) and old.get("mode") == "host" and isinstance(old.get("last"), str):
        rec["last"] = re.sub(r"(?mi)^[ \t]*(PreUp|PostUp|PreDown|PostDown|SaveConfig)[ \t]*=.*\n?", "", old["last"])
fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(rec, f)
    f.flush()
    os.fsync(f.fileno())
os.replace(p + ".tmp", p)' "$DIR/data/awg-off.json" "$1" "${2:-}"
}
# The router and the link that a move of the host's server made (app.linkup in move_host) — when the move is put back: host
# mode has no use for them. Only these pieces: not router_down, which takes the WireGuard service of host mode away too
router_made_go() {
  docker rm -f "$ROUTER" >/dev/null 2>&1; docker volume rm awgr-router >/dev/null 2>&1
  link_mine && docker network rm "$LINK_NET" >/dev/null 2>&1
  rm -f "$DIR/data/link.json"
}
# Is the AmneziaWG server of a container up: asked of the container itself. "Runs again" was said without asking, over clients with no VPN
# at all (Я13б.02, Я8а.20). Asked twice: a config AmneziaWG refuses shows its interface for a moment. An old container not made by the
# panel calls it wg0
awg_up() { # $1 container, $2 how many times to ask, a second apart (10) → 0
  local i has='ip link show awg0 || ip link show wg0'
  for ((i = 0; i < ${2:-10}; i++)); do
    sleep 1
    docker exec "$1" sh -c "$has" >/dev/null 2>&1 && sleep 1 && docker exec "$1" sh -c "$has" >/dev/null 2>&1 && return 0
  done
  return 1
}
# The server's container goes back to work after a move that failed or was cut off — by one rule everywhere. Ours sets its own guard (start.sh).
# One not made by the panel that the panel leads ($3 "led", or the router is here) starts only behind the closed port (app.leave --start: the
# panel's first guard opens it): started plainly, as after a move to the host that failed, it led its clients by its own NAT past the exits and
# "Block" until the panel's first pass. One the panel never led — as it was before. Switched off in the panel, or stopped by hand — not started.
# Didn't start — the panel tries again at every pass, by the mark of a cut port change (system.recover_renamed): without it a container stopped
# by a docker command is one a person stopped, and it stays so
srv_back() { # $1 container, $2 its restart policy before, $3 "led" or nothing → 0 its server is up (or is switched off)
  local led="${3:-}" kind=prev st
  if [ "$(awg_off_mode)" = "container:$1" ] || [ "${AMN_STOPPED:-}" = hand ]; then docker update --restart "${2:-no}" "$1" >/dev/null 2>&1; return 0; fi
  if our_container "$1"; then
    led=led
    docker update --restart always "$1" >/dev/null 2>&1; docker start "$1" >>"$DIR/data/router.log" 2>&1
  elif [ "$led" = led ] || has_1270 "$DIR" container; then
    led=led; kind=app
    docker update --restart "${2:-no}" "$1" >/dev/null 2>&1
    docker image inspect "$IMAGE" >/dev/null 2>&1 \
      && own_session docker compose run --rm --no-deps -T awg-router python3 -m app.leave --start "$1" >>"$DIR/data/router.log" 2>&1 </dev/null
  else
    docker update --restart "${2:-always}" "$1" >/dev/null 2>&1; docker start "$1" >>"$DIR/data/router.log" 2>&1
  fi
  st="$(docker inspect -f '{{.State.Status}}' "$1" 2>/dev/null)"
  if [ "$st" = running ]; then awg_up "$1"; return; fi
  if [ "$led" = led ] && [ -n "$st" ]; then
    docker update --restart no "$1" >/dev/null 2>&1
    (umask 077; printf '{"old": "%s-%s-%s"}\n' "$1" "$kind" "$(date +%Y%m%d-%H%M%S)" >"$DIR/data/port-change.json"); sync "$DIR/data/port-change.json" 2>/dev/null
  fi
  return 1
}
BACK_DOWN="the AmneziaWG server in it does not come up, and its clients have no VPN (see $DIR/data/router.log)"
# A move of the host's AmneziaWG server into our container (move_host, below; stage 2.3, part 6b, Н5) cut off midway — a
# power loss, a killed installer — is put right before anything is decided. The host's folder still in place (the point of
# no return not reached): back to the server on the host as before the move — ours, made by that move, goes, the service on
# the host starts again (switched off in the panel — stays stopped), host mode. The folder set aside: the move is done —
# ours gets its restart policy and starts (switched off — stays stopped, the record names it), and this run takes the
# panel's rules of host mode off the host as after any move (PREV_AWG_MODE=host; the mark goes once the new panel has started).
# Where the folder goes is in the second line of the mark before it goes: with the server's config there the move is done, also
# when the host has a config again (Ч4б.01). The panel of host mode comes back with the next boot, and one before 1.27.0, installed
# straight into host mode, finds no server and makes a new, empty one on the port of that install (AWG_INIT_PORT) — taken for the
# real one, the same command removed our container with every client in it and moved the empty one. It is set aside — only an empty
# one: a server with clients there is somebody's, and which of the two stays is for the person to say (Ш1.07, Ш1.09: a mark left by an
# earlier move stopped a working server, called empty). The mark is short-lived all the same: an uninstall removes it, and so does a move
# back to the host before its first change (move_server; the first line of $MODE_FROM is "host" then, and with the server back in our
# container the panel's rules of host mode are still to be taken off the host, as after the first move).
# A switch of the mode stopped before it was done (stage 2.3, part 6c, Н8): .env names the new mode from the start of the
# switch (it is written before Docker, the images and the moves), while the servers and the panel are still in the old one —
# a cut, a power loss, or a stop that says "nothing was changed" (no image) left it so, and the next run took the switch as
# done: the same reconfigure made a new container from earlier files on the host server's busy port, an update would too.
# The mode before the switch is kept in $MODE_FROM until the switch is through; a run that finds it puts .env back and
# decides again. A move of the host's server has its own mark, which has decided already.
# Uninstall runs it too (Н10): after a cut move it found neither the container nor the server on the host — the server on
# the host stayed stopped until a reboot with the panel's rules of host mode left on the host, or ours (restart policy "no"
# until the move is done) never came back after one.
# The other way, a move of the server from its container to the host (move_server), cut off midway (audit Ch: Ч4б.03, Ч4б.04,
# Ч6.03) — recover_move. Right before its first change the move writes the container's name and restart policy into the second line
# of $MODE_FROM, and what is there now says how far it got:
#  - the container under its own name, stopped with no restart policy: the policy back, and it runs again;
#  - set aside as <name>-moved-<time>, the server on the host not in service yet (app.movehost enables its service only after the rules
#    "before the panel" are written), or it doesn't come up: the name back and the same; what the move had written on the host goes
#    aside (app.movehost undo, as after a move that failed);
#  - the server on the host in service (switched off in the panel — the switch's record names the host): the move is done but for its
#    end — host mode stays, its service runs, its port is open in ufw.
# Switched off in the panel — never started. A container not made by the panel, with the router here, starts only behind the closed
# port (app.leave --start: the panel's first guard opens it): its own NAT would lead its clients past the exits until then.
# The panel (restart policy "always" for the switch, panel_pause) does the same by itself after a boot (system.recover_renamed), as long
# as $MODE_FROM is there: the file goes only once the new panel has started.
# Before, the check stood below the uninstall and asked "docker inspect <name>", which an image of that name answers as well, so it
# never worked: the same command again made a new empty server, an update led that one and left the real one on the host to itself,
# and an uninstall deleted the server's keys without a word about them.
HOST_MOVE_MARK="$DIR/data/host-move"; HOST_MOVED=0; MODE_FROM="$DIR/data/mode-from"
recover_move() { # → 0: the server is in its container (or nothing was moved yet), 1: on the host
  local c="" pol="" moved port n
  read -r c pol < <(sed -n 2p "$MODE_FROM" 2>/dev/null) || true
  [[ "$c" =~ ^amnezia-awg2?$ ]] || { c="$SRV_NAME"; pol=""; }
  moved="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E "^$c-moved-[0-9]{8}-[0-9]{6}\$" | sort | tail -1)"
  if docker container inspect "$c" >/dev/null 2>&1; then
    [ -n "$pol" ] || return 0                 # stopped before the move began: the container is as it was
  else
    if [ -f "$HOSTCONF" ] && { [ "$(awg_off_mode)" = host ] || systemctl is-enabled --quiet awg-quick@awg0 2>/dev/null; }; then
      n=0
      if [ "$(awg_off_mode)" != host ]; then
        systemctl enable --now awg-quick@awg0 >/dev/null 2>&1
        for n in 10 9 8 7 6 5 4 3 2 1 0; do ip link show awg0 >/dev/null 2>&1 && break; sleep 1; done
        ip link show awg0 >/dev/null 2>&1 && n=0 || n=1
      fi
      if [ "$n" = 0 ]; then
        port="$(conf_port "$HOSTCONF")"
        if [ -n "$port" ] && command -v ufw >/dev/null && ufw status 2>/dev/null | grep "Status: active" >/dev/null; then
          ufw_allow "$port/udp" && ok "Firewall: UDP $port allowed"
        fi
        ok "A move of the AmneziaWG server from container $c to the host was cut off: it is finished now${moved:+ ($moved is kept stopped)}"
        return 1
      fi
    fi
    [ -n "$moved" ] || return 0
    if [ -f "$HOSTCONF" ]; then
      docker image inspect "$IMAGE" >/dev/null 2>&1 \
        && own_session docker compose run --rm --no-deps -T awg-router python3 -m app.movehost undo >>"$DIR/data/router.log" 2>&1 </dev/null
      [ ! -f "$HOSTCONF" ] || mv "$HOSTCONF" "$HOSTCONF.failed-$(date +%Y%m%d-%H%M%S)"
    fi
    docker rename "$moved" "$c" >/dev/null 2>&1 \
      || die "Could not give container $moved its name $c back: the AmneziaWG server is in it. Run the same command again"
  fi
  if [ "$(awg_off_mode)" = "container:$c" ]; then
    ok "A move of the AmneziaWG server from container $c to the host was cut off: the server is in $c again, switched off as in the panel"
  elif srv_back "$c" "$pol"; then
    ok "A move of the AmneziaWG server from container $c to the host was cut off: the server is in $c again"
  else
    warn "A move of the AmneziaWG server from container $c to the host was cut off: it is in $c again, but $BACK_DOWN"
  fi
  return 0
}
recover_cut() {
  local seen=0 from to d aside new
  if [ -f "$HOST_MOVE_MARK" ] && command -v docker >/dev/null; then
    seen=1; d="$(dirname "$HOSTCONF")"
    aside="$(sed -n 2p "$HOST_MOVE_MARK" 2>/dev/null)"
    { [[ "$aside" == "$d".moved-* ]] && [ -f "$aside/$(basename "$HOSTCONF")" ]; } || aside=""
    if [ -f "$HOSTCONF" ] && [ -z "$aside" ]; then
      our_container "$SRV_NAME" && docker rm -f "$SRV_NAME" >/dev/null 2>&1
      router_made_go
      sed -i 's/^AWG_MODE=.*/AWG_MODE=host/' "$ENV_FILE" 2>/dev/null
      [ "$(awg_off_mode)" = host ] || systemctl enable --now awg-quick@awg0 >/dev/null 2>&1
      rm -f "$HOST_MOVE_MARK"
      warn "A move of the AmneziaWG server from the host into a container was cut off: the server on the host is back"
    else
      if [ -f "$HOSTCONF" ] && grep -iE '^[[:space:]]*#?[[:space:]]*\[Peer\]' "$HOSTCONF" >/dev/null 2>&1; then
        warn "The host has an AmneziaWG server with clients ($HOSTCONF), and an earlier move of the host's server into container $SRV_NAME was cut off"
        die "Nothing was changed. To keep the server on the host: rm $HOST_MOVE_MARK; to set it aside: systemctl disable --now awg-quick@awg0 && mv $d $d.old. Then run the same command again"
      fi
      HOST_MOVED=1
      sed -i 's/^AWG_MODE=.*/AWG_MODE=container/' "$ENV_FILE" 2>/dev/null      # "host" already when a move back stopped before its first change
      if [ -f "$HOSTCONF" ]; then
        panel_pause                        # it would make one more
        host_unit_off awg-quick@awg0 awg0 "$HOSTCONF"
        new="$d.removed-$(date +%Y%m%d-%H%M%S)"
        host_server_aside "$new" || die "Could not move $d aside"
        warn "The panel had made a new, empty AmneziaWG server on the host meanwhile: it is set aside in $new"
      elif [ -n "$aside" ] && [ -n "$(host_server_files)" ]; then
        host_server_aside "$aside"         # cut off between its files (another config is in that folder)
      fi
      case "$(awg_off_mode)" in
        host) awg_off_to_container "$SRV_NAME" moved ;;
        "container:$SRV_NAME") ;;
        *) srv_back "$SRV_NAME" always || warn "The AmneziaWG server is in container $SRV_NAME now, but $BACK_DOWN" ;;
      esac
      ok "A move of the AmneziaWG server from the host into container $SRV_NAME was cut off: it is finished now"
    fi
  fi
  [ -f "$MODE_FROM" ] || return 0
  from="$(head -n 1 "$MODE_FROM" 2>/dev/null | head -c 16 | tr -cd 'a-z')"
  to="$(envget AWG_MODE)"
  if [ "$seen" = 0 ] && [ "$to" = host ] && command -v docker >/dev/null; then
    if recover_move; then host_server_back; else from=host; fi
  fi
  # host mode before the switch, but no server on the host, and ours is here: it moved into our container in an earlier run that was cut off
  # too. The panel of host mode has its rules on the host still — as after any move
  if [ "$seen" = 0 ] && [ "$from" = host ] && [ ! -f "$HOSTCONF" ] && our_container "$SRV_NAME"; then from=container; HOST_MOVED=1; fi
  if [ "$seen" = 0 ] && [ "$from" = new ]; then
    sed -i "s/^AWG_MODE=.*/AWG_MODE=/" "$ENV_FILE" 2>/dev/null     # a new install: the same command asks the same again
  elif [ "$seen" = 0 ] && { [ "$from" = host ] || [ "$from" = container ]; } && [ -n "$to" ] && [ "$to" != "$from" ]; then
    sed -i "s/^AWG_MODE=.*/AWG_MODE=$from/" "$ENV_FILE" 2>/dev/null
    warn "A switch to the $to mode was stopped before it was done: the panel stays in the $from mode (run the same command again to switch)"
  fi
  rm -f "$MODE_FROM"
}

# ------------------------------------------------------------------ uninstall
# The AWG server is asked about separately: the one this script put into a container keeps its keys and
# clients in $SRV_DATA, inside $DIR, so "delete the folder" would silently delete the server as well.
our_container() { # $1 container: was it made by this script (its config folder is $SRV_DATA)?
  docker inspect -f '{{range .Mounts}}{{println .Source}}{{end}}' "$1" 2>/dev/null | grep -x "$SRV_DATA" >/dev/null
}
# 1.27.0: the router container, its volume, the link network and the panel's mark of the link (data/link.json), and the
# WireGuard server's container (its keys and clients stay in $WG_DATA), and the SOCKS5 input's container first of all (its
# users, port and subnet stay in $SOCKS_DATA; its guard file goes — the panel writes it again before the container): with
# its program the open port goes. The panel itself takes the AmneziaWG container off
# the link and removes its guard (app.uninstall, app.leave); this is what's left when it couldn't (no panel image), and
# the same again is harmless.
# Host mode (1.27.0): the WireGuard server's own service on the host, which only the panel in host mode looks after —
# without it (an older panel, or the panel in container mode) its clients would go out by the service's own NAT, past the
# panel's rules. It goes; its keys and clients stay in $WG_DATA (the panel makes the same server from them again), the
# panel's wg and wg-quick go with it ($WG_BIN: nothing else uses them).
# systemd may not stop it (a stop that times out, systemd itself failing). Then the service file stays — the only way to
# stop it later with its PostDown — but its interface goes now (no client gets through its NAT) and so does its start at
# boot (the link "enable" made), and the person is told; → 1. Before, the file went silently and the service kept its
# clients next to the older panel, after a reboot too (check Ts, Ts3-01: a client got 76 answers of a site behind a dead exit).
# The SOCKS5 input (stage 2.4): its container goes, running or stopped — with its program goes the open port, which no
# panel would look after (its program takes logins, and without the router they lead nowhere). Its users, port and subnet
# stay in $SOCKS_DATA (a new install or going forward again makes the same input); its guard file goes — the panel writes it
# again before the container, and an older version must not find one. The shell alone: no panel image needed. In host mode
# (stage 2.4, part 3c2) the input has a cable to the host, a veth pair whose host end is awgs0, and its forwarding on the
# host (FORWARD in and out of awgs0; its subnet's MASQUERADE is left — nothing comes from that subnet without the cable): the
# cable goes with the container, the forwarding here.
socks_down() {
  local t r
  docker rm -f awg-router-socks >/dev/null 2>&1
  rm -f "${SOCKS_DATA:-$DIR/awg-server/socks}/run/guard.nft" 2>/dev/null
  ip link del awgs0 >/dev/null 2>&1
  if command -v iptables >/dev/null 2>&1; then
    while iptables -C FORWARD -i awgs0 -j ACCEPT 2>/dev/null; do iptables -D FORWARD -i awgs0 -j ACCEPT || break; done
    while iptables -C FORWARD -o awgs0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do
      iptables -D FORWARD -o awgs0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT || break
    done
  fi
  # the SOCKS5 port's firewall: the panel's INPUT rules (marked awgr-socks-<port>-…) and its table — an older version knows neither
  for t in iptables ip6tables; do
    command -v "$t" >/dev/null 2>&1 || continue
    "$t" -S INPUT 2>/dev/null | grep -- '--comment awgr-socks-' | sed 's/^-A /-D /' | while read -r r; do
      # shellcheck disable=SC2086
      "$t" $r >/dev/null 2>&1
    done
  done
  command -v nft >/dev/null 2>&1 && nft delete table inet awgr_sport >/dev/null 2>&1
  return 0
}
wg_host_down() {
  local wgd="${WG_DATA:-$DIR/awg-server/wg}" wgu="${WG_UNIT_FILE:-/etc/systemd/system/awg-router-wg.service}" rc=0
  if [ -f "$wgu" ]; then
    if host_unit_off awg-router-wg awgw0 "$wgd/awgw0.conf"; then
      rm -f "$wgu"
      systemctl daemon-reload >/dev/null 2>&1
      [ -n "${WG_BIN:-}" ] && rm -rf "$WG_BIN"
    else
      rm -f "$(dirname "$wgu")/multi-user.target.wants/awg-router-wg.service"
      warn "The WireGuard service awg-router-wg could not be stopped: its interface is taken down, and it no longer starts at boot. Stop it by hand: systemctl disable --now awg-router-wg"
      rc=1
    fi
  fi
  rm -f "$wgd"/awgr-hold-*.nft "$wgd"/awgr-hold6-*.nft 2>/dev/null
  return "$rc"
}
# SOCKS5 exits in host mode (stage 3.1): the panel's own program takes their connections on this server, so the host has a rule in INPUT that
# lets them in, "to the clients' subnets — the main table" before the exits' rules, and "everything is this server" in the exits' tables. An
# older version knows none of it. The panel takes it away itself (app.leave, app.uninstall); this is for when it couldn't. What is left in the
# exits' tables is "unreachable" — a marked packet goes nowhere. The same again is harmless.
exits_down() {
  local i n r t p ports="" near='^19990:[[:space:]]+from all to ([0-9][0-9./]*) lookup main[[:space:]]*$'       # the same in has_1270
  # own ports of incoming addresses (stage 4, app/inaddr.py): the host's table in both modes — an older version doesn't know it, and with
  # the router gone it would lead to an address the AmneziaWG container no longer has
  command -v nft >/dev/null 2>&1 && nft delete table inet awgr_in >/dev/null 2>&1
  # reverse exits (stage 3.1, part 6a): their tunnels wait on a port of the host, an older version can't read their configs — the
  # tunnels listening on those ports (host mode; container mode — only a move into the router cut off) and their INPUT rules go
  for t in iptables ip6tables; do
    command -v "$t" >/dev/null 2>&1 || continue
    ports="$ports $("$t" -S INPUT 2>/dev/null | grep -- '--comment awgr-rexit-' | grep -oE -- '--dport [0-9:]+' | cut -d' ' -f2)"
    "$t" -S INPUT 2>/dev/null | grep -- '--comment awgr-rexit-' | sed 's/^-A /-D /' | while read -r r; do
      # shellcheck disable=SC2086
      "$t" $r >/dev/null 2>&1
    done
  done
  if [ -n "${ports// /}" ]; then
    for t in awg wg "${WG_BIN:-/usr/local/lib/awg-router}/bin/wg"; do
      command -v "$t" >/dev/null 2>&1 || [ -x "$t" ] || continue
      "$t" show all listen-port 2>/dev/null | while read -r i p; do
        [[ "$i" =~ ^awgr[0-9]+$ ]] || continue
        for r in $ports; do
          { [ "$p" = "$r" ] || { [[ "$r" == *:* ]] && [ "$p" -ge "${r%:*}" ] && [ "$p" -le "${r#*:}" ]; }; } && ip link del "$i" 2>/dev/null
        done
      done
    done
  fi
  if command -v iptables >/dev/null 2>&1; then
    for i in awg0 awgw0 awgs0; do
      while iptables -C INPUT -i "$i" -m mark --mark 0x2000/0xffffff00 -m addrtype ! --dst-type LOCAL -j ACCEPT 2>/dev/null; do
        iptables -D INPUT -i "$i" -m mark --mark 0x2000/0xffffff00 -m addrtype ! --dst-type LOCAL -j ACCEPT || break
      done
    done
    # DNS on the server and the domain rule handler at WireGuard and SOCKS5 (sox.own_input_drop): an older version knows neither
    # interface, and the lines stayed until a reboot
    for i in awgw0 awgs0; do
      for r in "udp 53" "tcp 53" "tcp ${SNI_PORT:-10443}"; do
        while iptables -C INPUT -i "$i" -p "${r% *}" --dport "${r#* }" -j ACCEPT 2>/dev/null; do
          iptables -D INPUT -i "$i" -p "${r% *}" --dport "${r#* }" -j ACCEPT || break
        done
      done
    done
  fi
  ip rule show 2>/dev/null | sed -nE "s/$near/\\1/p" | while read -r r; do ip rule del priority 19990 to "$r" lookup main 2>/dev/null; done
  for n in $(ip rule show 2>/dev/null | sed -nE 's/^20[0-9]{3}:.* lookup (2[0-9]{3})( .*)?$/\1/p'); do
    ip route del local default dev lo table "$n" 2>/dev/null
  done
  return 0
}
router_down() {
  local c
  local wgd="${WG_DATA:-$DIR/awg-server/wg}"
  socks_down
  exits_down
  # the WireGuard input first: without the router its clients have nowhere to go, and an older version knows nothing of it
  docker rm -f awg-router-wg >/dev/null 2>&1
  rm -f "$wgd"/awgr-guard-*.nft "$wgd"/awgr-guard6-*.nft 2>/dev/null
  # host mode: its service on the host the same; its keys and clients stay in $wgd
  wg_host_down
  docker rm -f awg-router-net >/dev/null 2>&1
  # the image tag too (without -f: an image our own container still uses only loses this name; check F, F2-07)
  docker image rm awg-router-net >/dev/null 2>&1
  docker volume rm awgr-router >/dev/null 2>&1
  # stopped containers too (-a): Docker lists only running ones in the network itself, and a stopped container left joined
  # to the removed network never starts again — "network … not found" (check F, F2-02)
  # A network of the same name that isn't the panel's stays, with its containers: it was removed too, and the person's container was left
  # without any network (Я1б.14)
  if link_mine; then
    for c in $(docker ps -aq --filter network=awgr-link 2>/dev/null); do
      docker network disconnect -f awgr-link "$c" >/dev/null 2>&1
    done
    docker network rm awgr-link >/dev/null 2>&1
  fi
  rm -f "$DIR/data/link.json"
  # the host's table of the router (no client's own address out of its networks, app/routernet.py): no router — no use
  command -v nft >/dev/null 2>&1 && nft delete table inet awgr_out >/dev/null 2>&1
  # the closed port of an AmneziaWG container not made by the panel (its gate has no deadline since 1.27.0: the panel opens it
  # after its rules): normally open again by now — left closed, its clients would have no VPN until a reboot
  command -v nft >/dev/null 2>&1 && nft delete table inet awgr_gate >/dev/null 2>&1
  return 0
}

# The guard of 1.27.0 off the AmneziaWG container without the new panel (Щ3.05): an update whose new panel didn't start and whose
# app.leave failed twice — a broken image fails every time. Left, the guard led the clients to a router nobody looks after: no connection
# through the exits, and the older panel said they all work. Until the older panel's first pass (seconds) its clients are refused — the same
# table "awgr" it replaces with its own (engine.server.closed_ruleset, a test compares) — and never go past the exits by the container's own
# NAT. Our own container: files next to its config, start.sh puts them up before the server; GUARD_OWN — restart it once the router is gone. One not
# made by the panel: in its network, with nft and ip of the previous panel's image, the one that is started next.
GUARD_OWN=""
closed_table() { # $1 the clients' interface
  printf 'table ip awgr\ndelete table ip awgr\ntable ip awgr {\n\tchain c_forward {\n\t\ttype filter hook forward priority filter; policy accept;\n\t\tiifname "%s" reject with icmp type admin-prohibited\n\t}\n}\n' "$1"
}
closed_table6() {
  printf 'table ip6 awgr6\nflush table ip6 awgr6\ntable ip6 awgr6 {\n\tchain forward {\n\t\ttype filter hook forward priority filter - 1; policy accept;\n\t\tiifname "%s" reject with icmpv6 type admin-prohibited\n\t}\n}\n' "$1"
}
guard_down() { # $1 the previous panel's image → 1: the guard is still there, the router must stay
  local c="${AMN:-}"
  GUARD_OWN=""
  [ "${AWG_MODE:-}" = container ] && [ -n "$c" ] || return 0
  if our_container "$c"; then
    (umask 077; closed_table awg0 >"$SRV_DATA/awgr-hold-awg0.nft.tmp" && mv -f "$SRV_DATA/awgr-hold-awg0.nft.tmp" "$SRV_DATA/awgr-hold-awg0.nft" \
      && closed_table6 awg0 >"$SRV_DATA/awgr-hold6-awg0.nft") || return 1
    rm -f "$SRV_DATA"/awgr-guard-*.nft "$SRV_DATA"/awgr-guard6-*.nft || return 1
    # switched off in the new panel: an older one has no switch (as a rollback, app/leave.py)
    if [ -f "$DIR/data/awg-off.json" ]; then docker update --restart always "$c" >/dev/null 2>&1; rm -f "$DIR/data/awg-off.json"; fi
    GUARD_OWN="$c"
    return 0
  fi
  [ "$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null)" = running ] || return 0     # its network is gone, the guard with it
  # the connections made under the guard keep its "no NAT" (routernet.guard_off): they go before its tables do — ctflush of the
  # previous image is asked for every address of the clients' subnet as for a client whose way has changed
  docker run --rm --network "container:$c" --cap-add NET_ADMIN --log-driver none -e "T4=$(closed_table @IF@)" -e "T6=$(closed_table6 @IF@)" --entrypoint sh "$1" -c '
    i=$(nft list table ip awgr_guard 2>/dev/null | sed -n "s/^[[:space:]]*iifname \"\([a-z0-9]*\)\" reject with icmp.*/\1/p" | head -n 1)
    [ -n "$i" ] || exit 0
    printf "%s\n" "$T4" | sed "s/@IF@/$i/" | nft -f - || exit 1
    printf "%s\n" "$T6" | sed "s/@IF@/$i/" | nft -f -         # no IPv6 in the kernel — nothing to close
    net=$(ip rule show 2>/dev/null | sed -n "s/^7000:[[:space:]]*from \([0-9.]*\/[0-9]*\) .*/\1/p" | head -n 1)
    p=7000; while [ "$p" -gt 6991 ]; do ip rule del pref "$p" 2>/dev/null; p=$((p - 1)); done
    ip route flush table 7000 2>/dev/null
    ip link del awlink0 2>/dev/null
    [ -z "$net" ] || [ ! -f app/ctflush.py ] || python3 -c "import ipaddress, json, sys
way = lambda d: {\"rules\": [], \"default\": d}
print(json.dumps({\"clients\": {str(a): {\"old\": way(\"a\"), \"new\": way(\"b\")} for a in ipaddress.ip_network(sys.argv[1], False)}}))" "$net" | python3 app/ctflush.py
    nft delete table ip6 awgr_guard6 2>/dev/null
    nft delete table ip awgr_guard' >>"$DIR/data/router.log" 2>&1
}

# ------------------------------------------------------------------ "Remove them too" removes everything (stage 2.4, part 6b)
# The owner 2026-12-12 11:45: "if the choice is to remove everything, let everything really be removed" (variant "A"). With "Remove
# them too" for the AmneziaWG server, its copies set aside along the way go too (spares_gone; before, they stayed — a copy of the
# keys and clients no one removed); with "Remove them too" for everything asked (the server and the panel's settings, or the
# settings when there is no server of the panel's), what the installer put into the system goes as well (system_gone): its ufw
# rules, the kernel module with the Amnezia source and its boot files. Never Docker (other containers use it); TCP 80 only while
# nothing listens there (a site); the module, its source and boot files only when no other AmneziaWG is left on the server (a
# container not made by the panel may run on the module).
# Every path removed below is built from a non-empty variable (${…:?}): an empty one stops the shell instead of removing.
UFW_MARK=awg-router                   # the comment on every ufw rule the installer and the panel add (1.27.0)
HOST_STOP_MARK=awgr-uninstall-stop    # app/uninstall.py STOP_MARK: an uninstall stopped the server on the host to remove it (Н21)
APT_SRC_DIR="${AWGR_APT_SRC:-/etc/apt/sources.list.d}"
APT_KEY_DIRS="${AWGR_APT_KEYS:-/etc/apt/trusted.gpg.d /usr/share/keyrings}"
APT_LISTS="${AWGR_APT_LISTS:-/var/lib/apt/lists}"
AMN_PPA='ppa\.launchpad(content)?\.net/amnezia/ppa'
# ufw allow with the mark (an ufw without comments, older than 0.35, — without it). A rule of the same port that was there gets
# the mark too: ufw updates the comment of a rule it already has
ufw_allow() { ufw allow "$1" comment "$UFW_MARK" >/dev/null 2>&1 || ufw allow "$1" >/dev/null 2>&1; }
# TCP 80 (Let's Encrypt) and 443 (the panel may be there) — a site's ports as well: a rule that is there already, without our mark, is not ours
# and stays so (Ч6.31: it got the mark, and "remove everything" closed the site that happened to be stopped at that minute)
ufw_allow_web() { # $1 80 or 443
  ufw show added 2>/dev/null | grep -E "^ufw allow $1/tcp( comment .*)?\$" >/dev/null || ufw_allow "$1/tcp"
}
conf_port() { sed -n 's/^[[:space:]]*ListenPort[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$1" 2>/dev/null | head -1; }
# The folder of the host's AmneziaWG when nothing is left in it, and /etc/amnezia with it: an empty one that the programs'
# package made before the panel (was_before module) stays. Returns 1 when other files are there.
hostdir_gone() {
  local d; d="$(dirname "$HOSTCONF")"
  if [ -d "$d" ]; then
    [ -z "$(ls -A "$d" 2>/dev/null)" ] || return 1
    was_before module || rmdir "$d" 2>/dev/null
  fi
  [ -d "$d" ] || rmdir "$(dirname "$d")" 2>/dev/null
  return 0
}
# The server on the host with "Remove them too": it goes for good (before — set aside as .removed-<time>). Stopped first — by
# the panel already, before its rules went (Н21; the same again is harmless); systemd refusing — its interface goes and its
# start at boot (as wg_host_down). Its config with the keys and clients, its key files and client names (a move from a container
# brings them: movehost.KEY_FILES, clientsTable) and the panel's files next to it go; another config in that folder (a tunnel of
# the server's owner) stays, and so does the folder then.
remove_host_server() {
  local d f up=0; d="$(dirname "$HOSTCONF")"
  ip link show awg0 >/dev/null 2>&1 && up=1
  if ! host_unit_off awg-quick@awg0 awg0 "$HOSTCONF"; then
    rm -f "$(dirname "${HOST_UNIT:-/etc/systemd/system/awg-quick@.service}")/multi-user.target.wants/awg-quick@awg0.service"
    [ "$up" = 0 ] || warn "The AmneziaWG service awg-quick@awg0 could not be stopped: its interface is taken down, and it no longer starts at boot"
  fi
  while read -r f; do rm -f "${f:?}"; done < <(host_server_files)
  if hostdir_gone; then
    ok "The AmneziaWG server on the host is removed with its keys and clients ($d)"
  else
    ok "The AmneziaWG server on the host is removed with its keys and clients; other files in $d stay"
  fi
}
# An image by its Id, every name of it (-f: a ready image has names in several repositories — the tags and the digest — and
# without -f Docker keeps it), only when no container uses it, running or stopped (since 1.27.0 one image is the panel's, the
# router's and our own AmneziaWG container's: -f by Id would take the names of a container that stays too)
image_gone() { # $1 the image's Id
  [ -n "${1:-}" ] || return 0
  [ -z "$(docker ps -aq --filter "ancestor=$1" 2>/dev/null)" ] || return 0
  docker image rm -f "$1" >/dev/null 2>&1
  return 0
}
# The server's copies set aside along the way — its keys and clients, with "Remove them too" for it: the host's folder set aside
# by a move to a container or a new server (<folder>.moved-<time>, .removed-<time>), our container's files before a move into it
# ($SRV_DATA.old-<time>), the containers a move, an update, a change of the port or a new server in place of one that doesn't start
# renamed and kept stopped (<name>-moved-, -app-, -prev-, -next-, -old-, -empty-<time>) and their images when no container uses them any
# more. Only the names the installer and the panel give. One of them left was "another AmneziaWG" for other_awg: the kernel module and
# its source stayed with it (Ш1.06).
spares_gone() {
  local d c img n=0 imgs=()
  d="$(dirname "$HOSTCONF")"
  for c in "${d:?}".removed-* "${d:?}".moved-*; do
    [[ "$c" =~ \.(removed|moved)-[0-9]{8}-[0-9]{6}$ ]] && [ -d "$c" ] || continue
    rm -rf "${c:?}" && n=$((n + 1))
  done
  for c in "${d:?}"/awg0.conf.failed-* "${d:?}"/clientsTable.failed-*; do      # of a move to the host that didn't come up (movehost undo)
    [[ "$c" =~ \.failed-[0-9]{8}-[0-9]{6}$ ]] && [ -f "$c" ] || continue
    rm -f "${c:?}" && n=$((n + 1)) && hostdir_gone
  done
  if [ -n "$DIR" ] && [ "$DIR" != / ] && [ -f "$DIR/docker-compose.yml" ]; then
    for c in "${SRV_DATA:?}".old-*; do
      [[ "$c" =~ \.old-[0-9]{8}-[0-9]{6}$ ]] && [ -d "$c" ] || continue
      rm -rf "${c:?}" && n=$((n + 1))
    done
  fi
  for c in $(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?-(moved|app|old|prev|empty|next)-[0-9]{8}-[0-9]{6}$'); do
    img="$(docker inspect -f '{{.Image}}' "$c" 2>/dev/null)"
    docker rm -f "$c" >/dev/null 2>&1 || continue
    n=$((n + 1)); [ -n "$img" ] && imgs+=("$img")
  done
  for img in ${imgs[@]+"${imgs[@]}"}; do
    image_gone "$img"                  # only when no container uses it (another AmneziaWG may)
  done
  hostdir_gone
  [ "$n" -gt 0 ] && ok "Removed $n copies of the AmneziaWG server set aside earlier (their keys and clients)"
  return 0
}
# ufw: the rules of the panel's ports — the marked ones (every rule the installer and the panel add carries $UFW_MARK since
# 1.27.0: the ports a port change left behind go too) and, unmarked from before, the ports of now: the panel's TCP, the
# AmneziaWG and WireGuard UDP; TCP 80 (Let's Encrypt) and 443 (a panel there) only with the mark (without it the rule was there before the
# panel, or the panel before 1.27.0 made it — it can't be told, Ч6.31) and while nothing listens there. ufw deletes a rule by what it
# allows, with its comment or without, IPv4 and IPv6 together.
ufw_gone() { # $1 the panel's TCP port, then the UDP ports of the servers removed
  command -v ufw >/dev/null 2>&1 || return 0
  local added r p n=0 kept=() left=() want=() web=(80)
  added="$(ufw show added 2>/dev/null)"
  mapfile -t want < <(printf '%s\n' "$added" | sed -n "s/^ufw \(allow [0-9][0-9]*\/[a-z]*\) comment '$UFW_MARK'\$/\1/p")
  case "${1:-}" in ""|80) ;; 443) web+=(443) ;; *) want+=("allow $1/tcp") ;; esac
  [ "$#" -gt 0 ] && shift
  for p in "$@"; do [ -n "$p" ] && want+=("allow $p/udp"); done
  for p in "${web[@]}"; do printf '%s\n' "$added" | grep -x "ufw allow $p/tcp" >/dev/null && left+=("$p"); done
  while read -r r; do
    [ -n "$r" ] || continue
    printf '%s\n' "$added" | grep -E "^ufw $r( comment .*)?\$" >/dev/null || continue
    case "$r" in "allow 80/tcp"|"allow 443/tcp") p="${r//[!0-9]/}"; if tcp_busy "$p"; then kept+=("$p"); continue; fi ;; esac
    # shellcheck disable=SC2086
    ufw delete $r >/dev/null 2>&1 && n=$((n + 1))
  done < <(printf '%s\n' "${want[@]}" | sort -u)
  [ "$n" -gt 0 ] && ok "Removed $n ufw rules of the panel's ports"
  for p in ${kept[@]+"${kept[@]}"}; do ok "TCP $p stays open in ufw: a program on this server listens there"; done
  for p in ${left[@]+"${left[@]}"}; do
    ok "TCP $p stays open in ufw: the rule is not marked as the panel's (if nothing needs it: ufw delete allow $p/tcp)"
  done
  return 0
}
# Another AmneziaWG on this server that the removal doesn't touch: a container not made by the panel, another config next to the
# host's server, an AmneziaWG interface up (a tunnel of some other program)
other_awg() {
  docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg' >/dev/null && return 0
  compgen -G "$(dirname "$HOSTCONF")/*.conf" >/dev/null && return 0
  ip -o link show type amneziawg 2>/dev/null | grep . >/dev/null && return 0
  return 1
}
module_there() {
  [ -d "${AWG_SYS:-/sys}/module/amneziawg" ] || [ -f "${MODLOAD:-}" ] || [ -f "${PANIC_CONF:-}" ] || dpkg -s amneziawg-dkms >/dev/null 2>&1 \
    || grep -rlE "$AMN_PPA" "$APT_SRC_DIR" >/dev/null 2>&1
}
# What "remove everything" must leave: the kernel module and the Amnezia source that were on the server before the panel (the owner
# 2026-12-16, answer "E"; before, they went with it). A new install writes it down before it touches them — once: the file
# outlives an uninstall that keeps the settings and the installs over it. The traces of an earlier panel ($MODLOAD, which every
# install of the module by it leaves) — not "before the panel". No file (a panel from before 1.27.0) — everything goes, as before.
# kernel.panic needs no record: it is set only where it was 0, by a file of the panel's own (kernel_panic_reboot)
BEFORE="$DIR/data/before-panel"
before_panel() {
  local p l=()
  [ ! -f "$BEFORE" ] || [ ! -f "$ENV_FILE" ] || return 0       # without .env an earlier run stopped before it touched anything
  if [ ! -f "${MODLOAD:-}" ]; then
    for p in amneziawg-dkms amneziawg; do dpkg -s "$p" 2>/dev/null | grep '^Status: .* installed$' >/dev/null && l=(module); done
    modinfo amneziawg >/dev/null 2>&1 && l=(module)
    grep -rlE "$AMN_PPA" "$APT_SRC_DIR" >/dev/null 2>&1 && l+=(source)
  fi
  mkdir -p "$DIR/data" && printf '%s\n' "${l[@]-}" >"$BEFORE" && sync "$BEFORE" 2>/dev/null      # empty after a power loss, it would say "nothing was there"
}
was_before() { grep -x "$1" "${BEFORE:-/nonexistent}" >/dev/null 2>&1; }   # $1 module | source
# The Amnezia source of packages (PPA): its lists of sources (add-apt-repository's on Ubuntu, amnezia-ppa.list on Debian), its key
# and what apt downloaded from it
ppa_gone() {
  local f k n=0
  if was_before source; then ok "The Amnezia source of packages (PPA) stays: it was on the server before the panel"; return 0; fi
  for f in "${APT_SRC_DIR:?}"/*; do
    [ -f "$f" ] && grep -E "$AMN_PPA" "$f" >/dev/null 2>&1 || continue
    rm -f "${f:?}" && n=$((n + 1))
  done
  for k in $APT_KEY_DIRS; do rm -f "${k:?}"/amnezia*ppa*.gpg "${k:?}"/amnezia*ppa*.gpg~; done
  rm -f "${APT_LISTS:?}"/*_amnezia_ppa_* 2>/dev/null
  [ "$n" -gt 0 ] && ok "Removed the Amnezia source of packages (PPA)"
  return 0
}
# The kernel module: unloaded (still in use — it goes at the next reboot), its packages (its tools only when apt put them in for
# it), its boot file, the reboot after a kernel panic the installer set for it (kernel_panic_reboot: only where it was 0), its source
module_gone() {
  local p pk=()
  dpkg_finish
  if was_before module; then
    ok "The AmneziaWG kernel module stays: it was on the server before the panel"
  else
    if [ -d "${AWG_SYS:-/sys}/module/amneziawg" ] && ! rmmod amneziawg >/dev/null 2>&1; then
      warn "The AmneziaWG kernel module is still in use: it unloads at the next reboot"
    fi
    for p in amneziawg amneziawg-dkms; do dpkg -s "$p" >/dev/null 2>&1 && pk+=("$p"); done
    dpkg -s amneziawg-tools >/dev/null 2>&1 && apt-mark showauto 2>/dev/null | grep -x amneziawg-tools >/dev/null && pk+=(amneziawg-tools)
  fi
  if [ ${#pk[@]} -gt 0 ]; then
    if DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq -o DPkg::Lock::Timeout=300 "${pk[@]}" >/dev/null 2>&1; then
      ok "Removed the AmneziaWG kernel module (${pk[*]})"
    else
      warn "Could not remove the AmneziaWG kernel module: apt-get remove ${pk[*]}"
    fi
  fi
  [ -n "${MODLOAD:-}" ] && rm -f "$MODLOAD"
  if [ -n "${PANIC_CONF:-}" ] && [ -f "$PANIC_CONF" ]; then
    rm -f "$PANIC_CONF"
    [ "$(sysctl -n kernel.panic 2>/dev/null)" = 10 ] && sysctl -q -w kernel.panic=0 >/dev/null 2>&1
    ok "Removed the reboot after a kernel panic the installer had set ($PANIC_CONF)"
  fi
  ppa_gone
}
# Everything the installer put into the system — when "Remove them too" was the answer to all that was asked
system_gone() { # $1 the panel's TCP port, then the UDP ports of the servers removed
  ufw_gone "$@"
  # the programs and the service file the panel installed for a server on the host — also when the server went back to a
  # container since (a switch to container mode leaves them); never while an AmneziaWG config is left on the host
  compgen -G "$(dirname "$HOSTCONF")/*.conf" >/dev/null || remove_host_runtime
  [ -n "${MODBLOCK:-}" ] && rm -f "$MODBLOCK"        # the panel's own block of the module after a failure: no panel — no reason for it
  if module_there && ! other_awg; then module_gone; fi
  ok "Docker stays"
}

ensure_daemon() { # $1 what to say besides "does not start"
  start_daemon || die "The Docker service does not start (see the lines above; full log: journalctl -u docker)${1:+. $1}"
}

uninstall() {
  local amn srv="" A
  # Docker first: the servers are looked for through it. While it didn't answer, no server was found, nothing was asked about
  # AmneziaWG, "Remove them too" deleted its keys with the panel's folder, and once Docker worked again every container came back
  # up, the panel too (Ч4а.01). No Docker at all — nothing of the panel runs, the removal goes on
  if command -v docker >/dev/null 2>&1; then ensure_daemon "Nothing was changed: run the same command again when it works"; fi
  recover_cut              # a cut move or switch first: the server and the mode as they really are (Н10)
  amn="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?$' | sort -r | head -1)"
  if [ -n "$amn" ] && our_container "$amn"; then srv=container
  elif [ "$(envget AWG_MODE)" = host ] && [ -f "$HOSTCONF" ]; then srv=host
  fi
  # The WireGuard server of 1.27.0 works only with the panel (its clients go only through the panel's router): its container
  # goes in any case, its keys and clients (awg-server/wg) go with the AmneziaWG server when that is removed, else they follow
  # the panel's folder — a new install picks the same WireGuard server up (С21). The SOCKS5 input of 1.27.0 (stage 2.4) the
  # same way: its container goes in any case (router_down), its users, port and subnet (awg-server/socks) go with the
  # servers or follow the panel's folder
  local wg=0 wgd="${WG_DATA:-$DIR/awg-server/wg}" socks=0 sd="${SOCKS_DATA:-$DIR/awg-server/socks}"
  [ -d "$wgd" ] && wg=1
  [ -d "$sd" ] && socks=1
  ask "Remove AWG Router? Type yes: " ""
  [ "${REPLY,,}" = yes ] || die "Cancelled: nothing was changed."      # a phone's keyboard writes "Yes" (Я8а.22)
  local drop=0
  if [ -n "$srv" ]; then
    if [ "$srv" = container ]; then where="container $amn"; else where="the host ($HOSTCONF)"; fi
    if [ "$wg" = 1 ] || [ "$socks" = 1 ]; then
      local others="the WireGuard server" kept="WireGuard keeps its keys and clients"
      if [ "$wg" = 1 ] && [ "$socks" = 1 ]; then
        others="the WireGuard server and the SOCKS5 users" kept="WireGuard and SOCKS5 keep their keys, users and ports"
      elif [ "$socks" = 1 ]; then
        others="the SOCKS5 users" kept="SOCKS5 keeps its users and port"
      fi
      choose "The AmneziaWG server in $where and $others — what should happen to them?" \
             "Keep them: AmneziaWG clients stay connected, $kept for a new install (recommended)" \
             "Remove them too: all their clients lose the connection"
    else
      choose "The AmneziaWG server in $where — what should happen to it?" \
             "Keep it: clients stay connected (recommended)" \
             "Remove it too: all its clients lose the connection"
    fi
    [ "$CHOICE" = 2 ] && drop=1
  elif [ -n "$amn" ]; then
    ok "AmneziaWG container $amn was not made by the panel and stays"
  elif command -v docker >/dev/null 2>&1; then
    # a move of a container not made by the panel into ours (move_app) or a change of the port cut off before ours was made: that
    # server lies stopped under another name, and without a word "Done" left its clients with no VPN for good
    amn="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?-(app|prev|moved|old)-[0-9]{8}-[0-9]{6}$' | sort -t- -k4 | tail -1)"
    [ -n "$amn" ] && ok "An AmneziaWG container is kept stopped: $amn. To run it: docker rename $amn $SRV_NAME && docker update --restart always $SRV_NAME && docker start $SRV_NAME"
    amn=""
  fi
  # The panel's folder: its settings (.env, data/) and, for the server in our own container, that server's keys
  # (awg-server/data). A kept server of ours still needs it, so then it isn't even offered.
  local purge=0 what="clients, exits, rules, lists, access to the panel"
  [ "$wg" = 1 ] && [ "$drop" = 0 ] && what="$what, the WireGuard server's keys and clients"
  [ "$socks" = 1 ] && [ "$drop" = 0 ] && what="$what, the SOCKS5 users"
  # our own container is not there (removed by hand), its keys are: they go with the folder (Ч4а.01)
  if [ "$srv" != container ] && [ "$drop" = 0 ] && [ -f "$SRV_DATA/awg0.conf" ]; then
    if [ "$srv" = host ]; then what="$what, a copy of the AmneziaWG keys from before the move to the host"
    else what="$what, the AmneziaWG server's keys and clients kept in $SRV_DATA"; fi
  fi
  if [ "$srv" = container ] && [ "$drop" = 0 ]; then
    :
  else
    choose "Panel settings in $DIR ($what) — what should happen to them?" \
           "Keep them: a new install picks them up as they are" \
           "Remove them too: a new install starts from scratch"
    [ "$CHOICE" = 2 ] && purge=1
  fi
  # "Remove them too" for all that was asked (stage 2.4, part 6b): what the installer put into the system goes too. The ports of
  # its ufw rules — read now, before the servers' files go
  local all=0 ports=()
  if [ "$purge" = 1 ] && { [ "$drop" = 1 ] || [ -z "$srv" ]; }; then
    all=1
    ports=("$(envget PANEL_PORT)")
    if [ "$drop" = 1 ] && [ "$srv" = host ]; then ports+=("$(conf_port "$HOSTCONF")")
    elif [ "$drop" = 1 ]; then ports+=("$(conf_port "$SRV_DATA/awg0.conf")")
    fi
    ports+=("$(conf_port "$wgd/awgw0.conf")")
  fi
  # From here a dropped SSH connection must not end the removal half done (the same as after the last question of an
  # install): the panel goes first, and an AmneziaWG container not made by the panel then had no Docker autostart and no
  # panel to start it — after a reboot its clients had no VPN at all (check Kh, Kh1-03). The panel's module writes into a
  # file, not to a terminal that may be gone.
  trap '' HUP
  keep_output
  cd "$DIR" || exit 1
  docker compose down >/dev/null 2>&1
  # The panel takes its rules off the AWG server itself. Without its image (an earlier uninstall removed it, after this
  # same step) compose would build the whole panel here just for that. AWGR_DROP: the server goes too — a kept one gets the
  # DNS of its clients without the panel (DNS on the server: their configs name only the server's address; 1.27.0).
  # AWGR_PURGE: the panel's folder goes. The module may die (no memory left: 1 GB servers) — only it takes the panel's rules off the
  # host and writes that DNS, and without its exit code "Done" was said over clients left on the rules of a removed panel, with
  # no way to repeat it (Ч4а.09, Ч5.10). So: once more at once (the panel is stopped, its memory is free); again — stop here, before
  # the router, the image, the command and the folder go: the same command again finishes the removal. If the module fails then
  # too, the removal goes on without it and says what is left
  local rc=0 try failed="$DIR/data/uninstall-failed" down=""
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    mkdir -p "$DIR/data"
    # a cut move of the host's server into our container, finished by recover_cut above: what the panel of host mode had put on the
    # host (its rules, the exits' tunnels) is still there, and app.uninstall of container mode doesn't look at it
    if [ "${HOST_MOVED:-0}" = 1 ]; then
      own_session docker compose run --rm --no-deps -T ${PANEL_DIRS[@]+"${PANEL_DIRS[@]}"} awg-router python3 -m app.leave --host </dev/null >>"$DIR/data/router.log" 2>&1 \
        || warn "The panel's rules of host mode may be left on the host until a reboot"
    fi
    for try in 1 2; do
      own_session docker compose run --rm --no-deps -T -e AWGR_DROP="$drop" -e AWGR_PURGE="$purge" ${PANEL_DIRS[@]+"${PANEL_DIRS[@]}"} awg-router python3 -m app.uninstall </dev/null \
        >"$DIR/data/uninstall.out" 2>&1; rc=$?
      cat "$DIR/data/uninstall.out" 2>/dev/null
      rm -f "$DIR/data/uninstall.out"
      [ "$rc" = 0 ] && break
    done
    if [ "$rc" != 0 ] && [ ! -f "$failed" ]; then
      : >"$failed"
      app_autostart_back "$DIR" keep          # until then a reboot must not leave its clients without VPN
      die "The panel's rules could not be taken off the server (code $rc, see above): the removal is not finished. Run the same command again"
    elif [ "$rc" != 0 ]; then
      warn "The panel's rules could not be taken off again (code $rc): the removal goes on, what is left of them goes at the next reboot"
      [ "$drop" = 1 ] || warn "Clients whose configs name this server as DNS may get no names: give them configs with another DNS server"
    fi
    rm -f "$failed"
  else
    warn "There is no panel image: if any of the panel's rules are left on the server, they go at the next reboot"
  fi
  # the mark of a cut move (finished above) goes with the panel: the folder may stay, and the next install, months later, took a server the
  # person had put on the host meanwhile for one to set aside (Ш1.07)
  rm -f "${HOST_MOVE_MARK:-}"
  app_autostart_back "$DIR"                 # the app's container starts on its own again (the panel did it, 1.26.0)
  # rules the AWG server applies at start until the panel takes over — without the panel they would stay; the guard of
  # 1.27.0 too: without the router it would leave the clients of our own container nowhere to go
  local guarded=0
  [ -f "$SRV_DATA/awgr-guard-awg0.nft" ] && guarded=1     # the panel couldn't take it off (no panel image)
  rm -f "$SRV_DATA"/awgr-hold-*.nft "$SRV_DATA"/awgr-hold6-*.nft "$SRV_DATA"/awgr-guard-*.nft "$SRV_DATA"/awgr-guard6-*.nft \
    "$(dirname "$HOSTCONF")"/awgr-hold-*.nft "$(dirname "$HOSTCONF")"/awgr-hold6-*.nft /run/awgr-rules 2>/dev/null
  router_down
  # our own container kept, still with its guard: its own NAT again only after a restart. A stopped one stays stopped
  # (uninstall never starts it; check F, F2-02) — its guard file is gone, so it starts the old way whenever it starts
  [ "$srv" = container ] && [ "$drop" = 0 ] && [ "$guarded" = 1 ] \
    && [ "$(docker inspect -f '{{.State.Status}}' "$amn" 2>/dev/null)" = running ] && docker restart -t 3 "$amn" >/dev/null 2>&1
  # the same for a container not made by the panel whose guard the module could not take off
  [ "$rc" != 0 ] && [ -n "$amn" ] && [ "$srv" != container ] \
    && [ "$(docker inspect -f '{{.State.Status}}' "$amn" 2>/dev/null)" = running ] && docker restart -t 3 "$amn" >/dev/null 2>&1
  # an earlier uninstall to remove the server on the host was cut off after the panel had stopped it (Н21; its mark): kept now —
  # it runs again, as "keep" says. Only then the mark goes: it did not start, and "keeps running" was said over a server that is stopped,
  # with nothing left to tell the same command that it has to be started (Я13б.01). The unit itself is asked: "enable --now" answers 0
  # for one that failed to start as well
  if [ "$srv" = host ] && [ "$drop" = 0 ] && [ -f "$(dirname "$HOSTCONF")/$HOST_STOP_MARK" ]; then
    systemctl enable --now awg-quick@awg0 >/dev/null 2>&1
    if systemctl is-active --quiet awg-quick@awg0 2>/dev/null; then
      rm -f "$(dirname "${HOSTCONF:?}")/${HOST_STOP_MARK:?}"
      ok "The AmneziaWG server on the host runs again (an uninstall cut off earlier had stopped it to remove it)"
    else
      down=" An uninstall cut off earlier had stopped it."
    fi
  fi
  if [ "$drop" = 1 ] && [ "$srv" = container ]; then
    local img; img="$(docker inspect -f '{{.Image}}' "$amn" 2>/dev/null)"
    docker rm -f "$amn" >/dev/null 2>&1 && ok "Container $amn removed"
    # its image — since 1.27.0 the panel image (one image for everything) — when nothing else uses it (a copy set aside may:
    # spares_gone takes it and then its image). Only our own container gets here (srv=container), never the AmneziaVPN app's
    image_gone "$img"
    # its keys and clients (stage 2.4, part 6b: before, they stayed in the panel's folder "kept" with the settings). Only our own
    # folder — under the panel's one with its compose file
    if [ -n "$DIR" ] && [ "$DIR" != / ] && [ -f "$DIR/docker-compose.yml" ] && [ -d "$SRV_DATA" ]; then
      rm -rf "${SRV_DATA:?}" && ok "The AmneziaWG server's keys and clients removed ($SRV_DATA)"
    fi
  elif [ "$drop" = 1 ]; then
    remove_host_server
    remove_host_runtime
    # our own container's files from before a move to the host (the move leaves them; a switch back sets them aside as stale):
    # a copy of the server's keys and clients. Only our own folder — under the panel's one with its compose file
    if [ -n "$DIR" ] && [ "$DIR" != / ] && [ -f "$DIR/docker-compose.yml" ] && [ -d "$SRV_DATA" ]; then
      rm -rf "${SRV_DATA:?}" && ok "The AmneziaWG server's keys and clients from before the move to the host removed ($SRV_DATA)"
    fi
  fi
  [ "$drop" = 1 ] && spares_gone
  # the WireGuard server's keys and clients: removed together with the AmneziaWG server (its container is gone already,
  # router_down). Only our own folder — under the panel's one with its compose file
  if [ "$drop" = 1 ] && [ "$wg" = 1 ] && [ -n "$DIR" ] && [ "$DIR" != / ] && [ -f "$DIR/docker-compose.yml" ]; then
    rm -rf "$wgd" && ok "The WireGuard server's keys and clients removed ($wgd)"
  fi
  # the SOCKS5 users (their logins and passwords): the same way, only our own folder
  if [ "$drop" = 1 ] && [ "$socks" = 1 ] && [ -n "$DIR" ] && [ "$DIR" != / ] && [ -f "$DIR/docker-compose.yml" ]; then
    rm -rf "$sd" && ok "The SOCKS5 users removed ($sd)"
  fi
  panel_image_gone
  listed_images_gone        # images a cut-off update left behind (data/old-images)
  [ "$all" = 1 ] && system_gone ${ports[@]+"${ports[@]}"}
  if [ "$srv" = container ] && [ "$drop" = 0 ]; then
    case "$(docker inspect -f '{{.State.Status}}' "$amn" 2>/dev/null)" in       # one stopped by hand is not started by the removal
      exited|created|dead) where="stays stopped (to start it: docker start $amn)" ;;
      *) where="keeps running" ;;
    esac
    echo "Done. The AmneziaWG server $where; its keys and clients are in $SRV_DATA — keep $DIR while it is in use."
  elif [ "$srv" = host ] && [ "$drop" = 0 ]; then
    if systemctl is-active --quiet awg-quick@awg0 2>/dev/null || ip link show awg0 >/dev/null 2>&1; then
      echo "Done. The AmneziaWG server keeps running on the host ($(dirname "$HOSTCONF"))."
    else
      warn "The AmneziaWG server stays on the host ($(dirname "$HOSTCONF")), but it does not run, and its clients have no VPN.$down"
      echo "    To start it: systemctl enable --now awg-quick@awg0 (why it does not: journalctl -u awg-quick@awg0)"
      echo "Done."
    fi
  else
    echo "Done."
  fi
  if [ "$purge" = 0 ] && { [ "$srv" != container ] || [ "$drop" = 1 ]; }; then
    echo "Panel settings are kept in $DIR."
  fi
  if [ "$wg" = 1 ] && [ "$drop" = 0 ] && [ "$purge" = 0 ]; then
    echo "The WireGuard server stopped (it works only with the panel); its keys and clients are kept in $wgd."
  fi
  if [ "$socks" = 1 ] && [ "$drop" = 0 ] && [ "$purge" = 0 ]; then
    echo "The SOCKS5 input stopped (it works only with the panel); its users and port are kept in $sd."
  fi
  leftovers                               # reads the panel's port from .env: before the folder goes
  if [ "$purge" = 1 ]; then
    # only our own folder: the one with the panel's compose file, never / or an empty path
    if [ -n "$DIR" ] && [ "$DIR" != / ] && [ -f "$DIR/docker-compose.yml" ]; then
      cd / && rm -rf "$DIR" && ok "Panel settings removed ($DIR)"
    fi
  fi
  # last of all: cut off before (taking the kernel module away is the longest step), the same command again finishes the removal; without
  # the command the folder with the password stayed, and there was nothing to finish it with (Я8а.33)
  rm -f /usr/local/bin/awg-router /usr/local/bin/awg-router.new
}
# The panel image on uninstall. Since 1.27.0 it is also the image of our own AmneziaWG container (one image for everything):
# kept, the container keeps it under its own name amnezia-awg2 — only the panel's name goes (the router's went with
# router_down; by name, without -f, Docker only takes the name off while others are left). The image itself only when no
# container uses it (image_gone): -f by Id before took the panel image whole — now it would take the kept container's name
# and, stopped, its image too.
panel_image_gone() {
  local i; i="$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null)"
  docker image rm "$IMAGE" >/dev/null 2>&1
  image_gone "$i"
}
# The images the panel's containers ran on before a run — the panel's, the router's, the inputs', our own AmneziaWG
# container's — written down in data/old-images before anything changes (old_images_mark). They go at the end of the run
# (old_image_gone), and after a run cut off (power, a killed installer) at the end of the next one or at an uninstall: the
# same command again saw only the new image under the panel's name, and the previous one stayed on the disk for good (stage
# 2.5, part 4 stand: ~120 MB after an update cut off once the names had moved; "Remove them too" left it as well). Only an
# image no container uses and not the one under the panel's name, by its Id and without -f (an image still named elsewhere
# stays); never the image of a container not made by the panel — it is never written down.
old_images_mark() {
  local ids
  ids="$( { [ -n "$OLD_IMAGE_ID" ] && echo "$OLD_IMAGE_ID"
            for c in "$NAME" "$ROUTER" awg-router-wg awg-router-socks; do docker container inspect -f '{{.Image}}' "$c" 2>/dev/null; done
            our_container "$SRV_NAME" && docker container inspect -f '{{.Image}}' "$SRV_NAME" 2>/dev/null
            cat "$DIR/data/old-images" 2>/dev/null
          } | grep -E '^sha256:[0-9a-f]{64}$' | sort -u )" || true
  [ -n "$ids" ] || return 0
  mkdir -p "$DIR/data" && printf '%s\n' "$ids" >"$DIR/data/old-images.tmp" && mv -f "$DIR/data/old-images.tmp" "$DIR/data/old-images"
}
listed_images_gone() {
  local id n cur; cur="$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null)"
  for id in $(cat "$DIR/data/old-images" 2>/dev/null); do
    [ "$id" = "$cur" ] && continue
    [ -z "$(docker ps -aq --filter "ancestor=$id" 2>/dev/null)" ] || continue
    # our own names on it first: after a move to the host nobody takes $SRV_NAME off it, and an image named elsewhere stays (Ш1.11: 126 MB)
    for n in "$SRV_NAME" "$ROUTER"; do
      [ "$(docker image inspect -f '{{.Id}}' "$n" 2>/dev/null)" != "$id" ] || docker image rm "$n" >/dev/null 2>&1
    done
    docker image rm "$id" >/dev/null 2>&1
  done
  rm -f "$DIR/data/old-images"
}
# What the panel put on the host and uninstall leaves (the AWG server or other programs may still need it)
leftovers() {
  local l=() p
  [ -f "$MODBLOCK" ] && l+=("the AmneziaWG kernel module is blocked by $MODBLOCK — a module installed by hand won't load until: rm -f $MODBLOCK")
  ! was_before module && dpkg -s amneziawg-dkms >/dev/null 2>&1 && l+=("the AmneziaWG kernel module: apt remove amneziawg-dkms && rm -f $MODLOAD")
  [ -f "${PANIC_CONF:-}" ] && l+=("reboot 10 s after a kernel panic (set by the installer): rm -f $PANIC_CONF")
  ! was_before source && ls /etc/apt/sources.list.d/ 2>/dev/null | grep -i amnezia >/dev/null && l+=("the Amnezia PPA: rm -f /etc/apt/sources.list.d/*amnezia* && apt update")
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep "Status: active" >/dev/null; then
    p="$(envget PANEL_PORT)"
    case "$p" in 80|443) ufw show added 2>/dev/null | grep -x "ufw allow $p/tcp comment '${UFW_MARK:-}'" >/dev/null || p="" ;; esac   # a site's rule isn't ours
    [ -n "$p" ] && ufw status 2>/dev/null | grep -E "^$p/tcp" >/dev/null && l+=("ufw rule for the panel: ufw delete allow $p/tcp (and 80/tcp if nothing else needs it)")
  fi
  [ ${#l[@]} -gt 0 ] || return 0
  echo "Left on the server:"
  printf '  - %s\n' "${l[@]}"
}
if [ "$UNINSTALL" = 1 ]; then trap relay_done EXIT; uninstall; exit $?; fi

# ------------------------------------------------------------------ system
step "Checking the system"
# unpacked by hand (git clone, the archive): the same rule for the folder's name, while the panel has never run there
if [ ! -f "$DIR/data/state.json" ]; then why="$(name_problem "$DIR")"; [ -z "$why" ] || die "$why. Nothing was changed."; fi
mkdir -p "$DIR/data"; chmod 700 "$DIR/data"
rm -rf "${DIR:?}"/.new-[0-9]*           # left by a run cut off while it downloaded a version
# While this runs, an open panel page says "Updating…" instead of "No connection" when the panel is replaced
date +%s > "$DIR/data/installing"; trap 'rm -f "$DIR/data/installing"; relay_done' EXIT
rm -f "$DIR/data/uninstall-failed"      # an uninstall stopped halfway once: the next one starts over, with its own first stop
APT_LOG="$DIR/data/apt.log"
APT_UPDATED=0
apt_update() {
  command -v apt-get >/dev/null || return 1
  # a fresh VM often runs unattended-upgrades for a few minutes: wait for the lock instead of failing
  [ "$APT_UPDATED" = 1 ] || {
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 update -qq >>"$APT_LOG" 2>&1; APT_UPDATED=1; }
}
apt_install() {
  local at
  apt_update || return 1
  at="$(stat -c %s "$APT_LOG" 2>/dev/null || echo 0)"
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq "$@" >>"$APT_LOG" 2>&1 && return 0
  lists_torn "$?" "$(tail -c "+$((at + 1))" "$APT_LOG" 2>/dev/null)" || return 1
  APT_UPDATED=0; apt_update
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq "$@" >>"$APT_LOG" 2>&1
}
# The answer is read whole, not through "| grep -q": apt-cache writes it in several pieces, grep -q left after the
# Candidate line, apt-cache died of SIGPIPE on the next one and with pipefail the answer was "no" almost every time —
# ifb and the distro's Compose were never installed (1.19.0–1.25.0).
apt_has() { # $1 package, $2 start of the version (any by default) → the package has an install candidate
  [[ "$(LC_ALL=C apt-cache policy "$1" 2>/dev/null)" == *"Candidate: "${2:-[0-9]}* ]]
}
dpkg_finish
osr() { ( . /etc/os-release 2>/dev/null; eval "echo \"\${$1:-}\"" ); }       # a field of /etc/os-release

OS_ID="$(osr ID)"; OS_VER="$(osr VERSION_ID)"; OS_LIKE="$(osr ID_LIKE)"; OS_NAME="$(osr PRETTY_NAME)"
OS_NAME="${OS_NAME:-$(uname -s)}"
case "$OS_ID" in
  debian) { [ -z "$OS_VER" ] || ver_ge "$OS_VER" 11; } && ok "$OS_NAME" \
            || warn "$OS_NAME: Debian 11 or newer is supported, trying anyway" ;;
  ubuntu) ver_ge "${OS_VER:-0}" 20.04 && ok "$OS_NAME" \
            || warn "$OS_NAME: Ubuntu 20.04 or newer is supported, trying anyway" ;;
  *) if command -v apt-get >/dev/null; then warn "$OS_NAME is not tested (Debian or Ubuntu is), trying anyway"
     elif command -v docker >/dev/null; then warn "$OS_NAME: no apt, using the installed Docker as is"
     else die "Debian/Ubuntu (apt) or a preinstalled Docker is required"; fi ;;
esac

for b in curl openssl ss python3; do
  command -v "$b" >/dev/null || case "$b" in
    ss) apt_install iproute2 ;; *) apt_install "$b" ;;
  esac
done

# Speed limits shape incoming traffic (client upload, download from an exit) through an ifb device.
# Cloud kernels (aws, azure, gcp, oracle…) often ship ifb only in linux-modules-extra: install it for
# the running kernel and, through the flavour's meta package, for the kernels that come later.
# Without ifb the panel says so and still limits download to clients and upload to exits.
ifb_ok() { modprobe -nq ifb 2>/dev/null || modinfo ifb >/dev/null 2>&1 || [ -d "${SYS_MODULE:-/sys/module}/ifb" ]; }
ensure_ifb() {
  ifb_ok && return 0
  local kr flavour pkgs=()
  kr="$(uname -r)"; flavour="${kr##*-}"
  apt_update || return 1
  apt_has "linux-modules-extra-$kr" && pkgs+=("linux-modules-extra-$kr")
  [ "$flavour" != "$kr" ] && apt_has "linux-modules-extra-$flavour" && pkgs+=("linux-modules-extra-$flavour")
  [ "${#pkgs[@]}" -gt 0 ] && apt_install "${pkgs[@]}" && ifb_ok
}
if ensure_ifb; then ok "Kernel module ifb (speed limits)"
else warn "Kernel module ifb is not available: client upload and exit download speed limits will not work"; fi

# Binaries from GitHub releases: the names differ between buildx and compose
case "$(uname -m)" in
  x86_64|amd64)  BX_ARCH=amd64;   DC_ARCH=x86_64 ;;
  aarch64|arm64) BX_ARCH=arm64;   DC_ARCH=aarch64 ;;
  armv7l|armhf)  BX_ARCH=arm-v7;  DC_ARCH=armv7 ;;
  armv6l)        BX_ARCH=arm-v6;  DC_ARCH=armv6 ;;
  ppc64le)       BX_ARCH=ppc64le; DC_ARCH=ppc64le ;;
  riscv64)       BX_ARCH=riscv64; DC_ARCH=riscv64 ;;
  s390x)         BX_ARCH=s390x;   DC_ARCH=s390x ;;
  *)             BX_ARCH="";      DC_ARCH="" ;;
esac
PLUGINS=/usr/local/lib/docker/cli-plugins     # searched before the distro's /usr/lib and /usr/libexec

# Docker Compose and buildx are pinned like the code in the images (by digest or commit): a version and the sha256 of
# its file for every CPU. A replaced release on GitHub can't put another program here, run as root on every update;
# newer versions are found by the weekly tools/upstream.py (it reads these two lines).
COMPOSE_VERSION=v5.8.1
BUILDX_VERSION=v0.39.1
plugin_sum() { # $1 asset → its pinned sha256
  case "$1" in
    docker-compose-linux-x86_64)  echo cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359 ;;
    docker-compose-linux-aarch64) echo e169103deb35aa6633a78eca0a2a0658275d573dd689a33c839c71badfa00cce ;;
    docker-compose-linux-armv7)   echo 33e4ffe998e3aee4bedeac7d1a4546c8937ecf9d87aa377860efd1591c19245f ;;
    docker-compose-linux-armv6)   echo bcd23bb30aa1743fd88600b9536dd042395ec148aa19abb6752f91e93894a4a0 ;;
    docker-compose-linux-ppc64le) echo fc16a478948229883ef48c46347dd34ccf5d27475744c42d39f3e08182dece8c ;;
    docker-compose-linux-riscv64) echo 6b1021a5d4676ec4bc039926c1bfb4489fa986b74f385cf7d0baf76f71b5d2e2 ;;
    docker-compose-linux-s390x)   echo 79ae688c1275925fa8931a58912b7bd7c25953c0b7d0b2382b219f8e40d7b62e ;;
    buildx-v0.39.1.linux-amd64)   echo 903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4 ;;
    buildx-v0.39.1.linux-arm64)   echo 05c88e0f9152825e609a1cdb391faf14d5f94d23d071eaecb87bae69d98da8b8 ;;
    buildx-v0.39.1.linux-arm-v7)  echo e6c51234507ef11ea661a8f714412a5eb9abeba586da73dca82ad89410f03b13 ;;
    buildx-v0.39.1.linux-arm-v6)  echo 3675402568ec1a5b96792d6bde9ebdafb9d29e9681b7ff747e97d54c2198a735 ;;
    buildx-v0.39.1.linux-ppc64le) echo 69713727c669ca87660c2197a5b97389cbad189120ee405f801986e8459ef83b ;;
    buildx-v0.39.1.linux-riscv64) echo b0af9b8cf5e8e244ea4049b4ca897c77a0b8b0d78c1b1cd7b8324d451de71ed8 ;;
    buildx-v0.39.1.linux-s390x)   echo f611aa33cd5290ad1e2ca6d5357a06123541643698d729392d05a20d527e526e ;;
  esac
}

gh_plugin() { # $1 owner/repo, $2 tag, $3 asset, $4 plugin file, $5 pinned sha256 — download, check, install
  local tmp base="https://github.com/$1/releases/download/$2"
  GH_WHY=""                                             # why it failed, for the warning (#57)
  [[ "${5:-}" =~ ^[0-9a-f]{64}$ ]] || { GH_WHY="no pinned sha256 for $3"; return 1; }   # nothing is installed
  tmp=$(mktemp -d) || return 1
  if ! curl -fsSL --retry 3 --max-time 600 -o "$tmp/bin" "$base/$3" 2>"$tmp/err"; then
    GH_WHY="$(tail -n 1 "$tmp/err")"
  elif ! echo "$5  $tmp/bin" | sha256sum -c --status 2>/dev/null; then
    GH_WHY="the file does not match its pinned sha256"
  else
    install -D -m 0755 "$tmp/bin" "$PLUGINS/$4"; rm -rf "$tmp"; return 0
  fi
  rm -rf "$tmp"; return 1
}

buildx_ver() { docker buildx version 2>/dev/null | awk '{v=$2; sub(/^v/, "", v); sub(/[+-].*/, "", v); print v; exit}'; }

# The panel itself always runs in a container, so Docker is needed in both modes.
# It is installed after the questions; if it is already here, it must be running to find an Amnezia container.
# Not everything called docker will do. podman under that name (podman-docker) has no networks like Docker's: the panel said "ready", and its
# servers couldn't be switched on (Я8а.24). Docker from snap sees neither /opt nor the plugins installed below: "read-only file system"
# in the middle of the install (Я8а.21); a panel that already runs on it somehow is left alone
docker_kind() {
  case "$(docker --version 2>/dev/null)" in
    podman*) die "The docker command here is podman, and the panel needs Docker itself: apt remove podman-docker, then run the same command again" ;;
  esac
  local at; at="$(command -v docker)"
  case "$at $(readlink -f "$at")" in
    */snap/bin/docker\ *|*\ /snap/*|*/bin/snap|*/snapd) [ -f "$DIR/data/state.json" ] \
      || die "Docker from snap can't see the panel's folder. If nothing else runs in it: snap remove docker (its containers go too), then run the same command again" ;;
  esac
}
HAVE_DOCKER=0
if command -v docker >/dev/null; then
  docker_kind
  HAVE_DOCKER=1; ensure_daemon
else
  ok "Docker will be installed after a few questions"
fi

# ------------------------------------------------------------------ AmneziaWG server
# A move or a switch of the mode cut off midway — put right before anything is decided (recover_cut, above)
recover_cut
AWG_MODE="$(envget AWG_MODE)"; ACCESS="$(envget PANEL_ACCESS)"
PREV_AWG_MODE="$AWG_MODE"             # the mode before this run: host → container (--reconfigure) moves the host's server
[ "$HOST_MOVED" = 1 ] && PREV_AWG_MODE=host    # a cut move finished above: its .env says container already
AWG_INIT_PORT=""; INSTALL_AWG=""; AWG_PORT=""; HOST_MOVE=0
AMN_STOPPED=""                        # 1.27.0: the AmneziaWG container is left stopped — "off" (the panel's switch) or "hand"
# A new install — the panel has no settings here yet (stage 2.5, part 3b; the owner 2026-12-13): every protocol starts
# switched off, no port open until it is switched on in the panel (new_install_off below). An update changes no switch
NEW_INSTALL=0; [ -f "$DIR/data/state.json" ] || NEW_INSTALL=1

# 1.27.0, stage 2.3: AmneziaWG switched off in the panel (data/awg-off.json, mode container) — the name of its container.
# Its stopped container is the server, not a broken one: an update must not start it (the panel's switch would not hold
# until its next pass, and the old way below made a second container next to it).
awg_off_name() {
  python3 -c 'import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
if isinstance(d, dict) and d.get("mode") == "container" and isinstance(d.get("name"), str):
    print(d["name"])' "$DIR/data/awg-off.json" 2>/dev/null
}

find_amnezia() { [ "$HAVE_DOCKER" = 1 ] && docker ps --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?$' | sort -r | head -1; }
amn_status() { docker inspect -f '{{.State.Status}}' "$1" 2>/dev/null; }
# A container this installer didn't make (the AmneziaVPN app's) is never set aside without a "yes": its clients' configs
# hold its keys, and a new server cuts every one of them off. AWGR_REPLACE=yes answers it ahead.
FOREIGN_YES=""                        # the container already answered about
foreign_yes() { # $1 container, $2 what is wrong with it
  our_container "$1" && return 0
  [[ "${AWGR_REPLACE:-}" =~ ^[Yy] ]] && return 0
  [ "$FOREIGN_YES" != "$1" ] || return 0
  choose "AmneziaWG container $1 (not made by this installer) $2. What should happen?" \
         "Nothing: change nothing and exit" \
         "Stop it, keep it under another name and install a new AmneziaWG server: new keys, its clients need new configs"
  [ "$CHOICE" = 2 ] || die "Container $1 $2: nothing was changed (to replace it with a new server: AWGR_REPLACE=yes)"
  FOREIGN_YES="$1"
}
# The server is on the host and stays there: a container next to it is not the panel's, and this run has no question about one. An update
# used to start it when a person had stopped it (its port open again, its clients past the panel), and one that didn't start
# stopped every update (Ч6.15). AWGR_MOVE=yes asks nothing new either: the server is on the host. With a second container on the server the
# same command again set the server it had just moved aside and moved the other one in its place (Ш1.02)
AMN=""; _look=1; ON_HOST="The AmneziaWG server is on the host already: nothing to move (a container's server in its place: awg-router reconfigure)"
if [ "$AWG_MODE" = host ] && [ -f "$HOSTCONF" ] && [ "$RECONF" = 0 ] && [ "${AWGR_MODE:-host}" = host ]; then
  _look=0
  ! [[ "${AWGR_MOVE:-}" =~ ^[Yy] ]] || ok "$ON_HOST"
fi
[ "$_look" = 0 ] || AMN="$(find_amnezia)"
BROKEN=""
if [ "$_look" = 1 ] && [ -z "$AMN" ] && [ "$HAVE_DOCKER" = 1 ]; then   # the container exists but is stopped — start it
  STOPPED="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?$' | sort -r | head -1)"
  if [ -n "$STOPPED" ] && [ "$STOPPED" = "$(awg_off_name)" ]; then
    AMN="$STOPPED"; AMN_STOPPED=off
    ok "AmneziaWG is switched off in the panel: container $AMN stays stopped"
  elif [ -n "$STOPPED" ] && has_1270 "$DIR" router; then
    # the panel of 1.27.0 leads it: it starts the container itself after its own rules (one not made by the panel — behind
    # the closed port), and leaves one stopped by a docker command as it is. Started here, a container not made by the panel
    # led its clients by its own NAT past the router until the panel's next pass
    AMN="$STOPPED"; AMN_STOPPED=hand
    warn "AmneziaWG container $AMN is stopped and stays so (to start it: docker start $AMN)"
  elif [ -n "$STOPPED" ]; then
    docker start "$STOPPED" >/dev/null 2>&1
    for _try in 1 2 3 4 5; do sleep 3; [ "$(amn_status "$STOPPED")" = running ] && break; done
    AMN="$(find_amnezia)"
    if [ -n "$AMN" ]; then ok "Container $AMN was stopped — started it"
    else   # doesn't come up (or keeps restarting): a server of this installer is made again from $SRV_DATA below
      foreign_yes "$STOPPED" "does not start (status: $(amn_status "$STOPPED"); docker logs $STOPPED)"
    fi
  fi
fi
# A container without a config is no server: its folder was deleted (the server installed by this script
# keeps its config in $SRV_DATA, so removing $DIR removes it). It still holds the UDP port and the name, so
# it is stopped and kept under another name, and a new server is offered below. A container left stopped (AMN_STOPPED) can't
# be looked into — the panel of 1.27.0 that leads it has its config.
if [ -n "$AMN" ] && [ -z "${AMN_STOPPED:-}" ]; then
  # "No config" is only the answer of the search itself (exit 3): docker exec says 1 for its own errors as well — a
  # container paused or restarting at this very second ("is paused", "is restarting") was taken for one without a
  # config, and an update replaced the app's server with a new one, new keys (1.26.0). 125-127: exec itself failed.
  # Anything but "found" or "not there": wait until the container runs and ask again; still not — stop, change nothing.
  _rc=""
  for _try in 1 2 3 4 5; do
    _st="$(amn_status "$AMN")"
    if [ "$_st" = running ]; then
      docker exec "$AMN" sh -c 'ls /opt/amnezia/awg/*.conf >/dev/null 2>&1 || exit 3' >/dev/null 2>&1; _rc=$?
      { [ "$_rc" = 0 ] || [ "$_rc" = 3 ]; } && break
    fi
    sleep 3
  done
  if [ "$_rc" = 3 ]; then
    warn "Container $AMN has no AmneziaWG config in /opt/amnezia/awg (its folder was deleted?): there is no server to manage"
    foreign_yes "$AMN" "has no AmneziaWG config"
    BROKEN="$AMN"; AMN=""
  elif [ -z "$_rc" ]; then     # never ran (paused, restarting): only this installer's own server is made again
    foreign_yes "$AMN" "is not running (status: ${_st:-?})"
    BROKEN="$AMN"; AMN=""
  elif [ "$_rc" != 0 ]; then
    die "Could not look into container $AMN (docker exec failed: $_rc): nothing was changed, run the same command again"
  fi
fi
retire_broken() { # stop the empty container and keep it under another name: frees the port and the name (replaced_gone)
  [ -n "$BROKEN" ] || return 0
  local old; old="$BROKEN-empty-$(date +%Y%m%d-%H%M%S)"
  docker update --restart no "$BROKEN" >/dev/null 2>&1
  docker stop "$BROKEN" >/dev/null 2>&1
  docker rename "$BROKEN" "$old" >/dev/null 2>&1 || die "Could not rename the empty container $BROKEN"
  ok "The empty container is stopped and kept as $old (remove: docker rm $old)"
  BROKEN=""
}
MOVE_FROM=""

# UDP port for the AmneziaWG server → AWG_PORT. 1.27.0 (Р24): not asked — a random free one, like WireGuard's (the panel
# picks it); both change in the panel (Server → AmneziaWG / WireGuard). AWGR_AWG_PORT still sets it for an automatic install.
ask_port() {
  local p why
  p="${AWGR_AWG_PORT:-}"
  if [ -n "$p" ]; then
    why="$(awg_port_problem "$p")"
    [ -z "$why" ] || die "AWGR_AWG_PORT=$p: $why"
  else
    p="$(random_port 1000 9999 awg_random_problem)"
    [ -n "$p" ] || die "No free UDP port from 1000 to 9999 for AmneziaWG"
  fi
  AWG_PORT="$p"
}

saved_port() { # UDP port of the own container's config kept in $SRV_DATA (it survives re-creating the container)
  sed -n 's/^[[:space:]]*ListenPort[[:space:]]*=[[:space:]]*\([1-9][0-9]*\)[[:space:]]*\(#.*\)\{0,1\}$/\1/p' "$SRV_DATA/awg0.conf" 2>/dev/null | head -1
}

ask_install() { # AmneziaWG not found: offer to install it
  # AWGR_MODE answers the question too: with AWGR_MODE=host alone the answer without a terminal was "in Docker containers"
  local how="${AWGR_INSTALL:-${AWGR_MODE:-}}"
  if [ -z "$how" ]; then
    # 1.27.0 (Р24): the panel runs two servers, AmneziaWG and WireGuard (the panel makes WireGuard itself at its first start,
    # С21), and both go to the same place — the question is where the tunnels run
    if [ "${REPLACE_HOST:-0}" = 1 ]; then    # nothing is changed until the answer
      CHOOSE_NOTE="For AmneziaWG and WireGuard both." \
      choose "Where should the new tunnels run?" \
             "In Docker containers (recommended)" \
             "Directly on the host — systemd services" \
             "Cancel: keep the old server and exit"
    else
      CHOOSE_NOTE="For AmneziaWG and WireGuard both." \
      choose "AmneziaWG was not found on this server. Where should the tunnels run?" \
             "In Docker containers (recommended)" \
             "Directly on the host — systemd services" \
             "No, exit"
    fi
    case "$CHOICE" in 1) how=container ;; 2) how=host ;; *) exit 0 ;; esac
  fi
  # the new container takes the name $SRV_NAME: one not made by this installer that has it now — and may serve its clients — is
  # stopped and renamed below, never without a "yes" (Ч4б.06)
  if [ "$how" = container ] && [ "$HAVE_DOCKER" = 1 ] && docker ps -a --format '{{.Names}}' 2>/dev/null | grep -x "$SRV_NAME" >/dev/null; then
    foreign_yes "$SRV_NAME" "has the name the new one needs"
  fi
  # what the new server replaces (REPLACE_HOST, BROKEN) keeps running until the new one is made (replaced_gone, below)
  local keep=""
  [ "$how" = container ] && keep="$(saved_port)"
  # after host mode $SRV_DATA holds the files of the container from before it (a move to the host leaves them): a server of
  # that day — the port and clients of then, a client removed since connecting again (Н5). Set aside, a new server here
  if [ "$how" = container ] && [ "${PREV_AWG_MODE:-}" = host ]; then keep=""; SRV_FRESH=1; fi
  if [ -n "$keep" ]; then
    # the container is re-created with the config kept here (app.initserver doesn't overwrite it): with another
    # port Docker would publish a port nobody listens on, and every client would lose the connection
    AWG_PORT="$keep"
    ok "The server's config is kept in $SRV_DATA (same keys and clients): UDP port $keep"
  else
    ask_port
  fi
  INSTALL_AWG="$how"; AWG_MODE="$how"
  [ "$how" = host ] && AWG_INIT_PORT="$AWG_PORT"
}

[ -n "${AWGR_MODE:-}" ] && AWG_MODE="$AWGR_MODE"
[ -n "${AWGR_ACCESS:-}" ] && ACCESS="$AWGR_ACCESS"
# A running AmneziaWG container not made by the panel: its server can move into the panel's own container with the same keys
# (move_app; stage 2.3, part 5a). Offered on a new install, with --reconfigure and on an update (the owner 2026-12-05: "at
# install and update, move by default"); a "no" is kept in .env (AWG_APP=keep) and not asked on the next updates —
# reconfigure asks again. An update without a terminal (the panel's button) moves nothing unasked: AWGR_APP=move|keep.
APP_MOVE=0; AWG_APP="$(envget AWG_APP)"
app_movable() { [ -n "$AMN" ] && [ -z "${AMN_STOPPED:-}" ] && ! our_container "$AMN"; }
APP_OPT="Move its server into the panel's own container: same keys, port and clients, client configs keep working; this container is stopped and kept (recommended)"
APP_KEEP="This container as it is"
# host mode → container mode: the AmneziaWG server on the host stops (the owner 2026-12-09, "always stop it"; the block
# "The same switch, the AmneziaWG server on the host" below) — said where it is chosen
HOST_STOPS=""; [ "${PREV_AWG_MODE:-}" = host ] && HOST_STOPS="; the AmneziaWG server on the host stops, its keys and clients stay"
# A container's server moves to the host, and one is there already (reconfigure after "This container" keeps its folder): its place is
# taken only when that was said — its folder holds the keys of other clients. AWGR_MOVE=yes alone was skipped without a word: the panel took
# the one on the host, and the container's clients went straight out (Ч4б.11)
TO_HOST="Move container $AMN's server to the host: client configs keep working; the server there now is stopped, its config kept"
# the host's server chosen while a container serves clients: nothing of the panel reaches them any more
HOST_LEAVES=""
[ -n "${AMN_STOPPED:-}" ] || HOST_LEAVES="; container $AMN goes on without the panel: its clients go straight out, past exits and rules"
# AWGR_REPLACE=yes about the server on the host — on a new install and with --reconfigure, never on an update. A new install that stopped
# halfway is still new (no settings of the panel yet), though its .env names the mode already
replace_said() { [[ "${AWGR_REPLACE:-}" =~ ^[Yy] ]] && { [ "$RECONF" = 1 ] || [ -z "${PREV_AWG_MODE:-}" ] || [ "${NEW_INSTALL:-0}" = 1 ]; }; }
# Asked again only when there is somebody to answer. Without a terminal every question took its first answer: a container left "as it is" moved
# into the panel's own, the module was built in place of amneziawg-go, a panel hidden behind SSH opened to the internet (Я8а.01, Я5.23).
# The same below, for the access and the engine. What AWGR_… names is done all the same, as on an update
if { [ "$RECONF" = 1 ] && [ -z "${AWGR_MODE:-}" ] && have_tty; } || [ -z "$AWG_MODE" ]; then
  if [ -n "$AMN" ] && [ -f "$HOSTCONF" ] && app_movable && [ -z "${AWGR_APP:-}" ]; then
    choose "Found an AmneziaWG server in the Docker container $AMN and one on the host. What should the panel manage?" \
           "$APP_OPT$HOST_STOPS" \
           "$APP_KEEP$HOST_STOPS" \
           "The AmneziaWG server on the host ($HOSTCONF)$HOST_LEAVES" \
           "$TO_HOST"
    case "$CHOICE" in
      1) AWG_MODE=container; APP_MOVE=1; AWG_APP="" ;;
      2) AWG_MODE=container; AWG_APP=keep ;;
      3) AWG_MODE=host; LEFT_SAID=1 ;;
      *) AWG_MODE=host; MOVE_FROM="$AMN"; REPLACE_HOST=1 ;;
    esac
  elif [ -n "$AMN" ] && [ -f "$HOSTCONF" ]; then
    choose "Found an AmneziaWG server in the Docker container $AMN. What should the panel manage?" \
           "This container (recommended)$HOST_STOPS" \
           "The AmneziaWG server on the host ($HOSTCONF)$HOST_LEAVES" \
           "$TO_HOST"
    case "$CHOICE" in
      1) AWG_MODE=container ;;
      2) AWG_MODE=host; LEFT_SAID=1 ;;
      *) AWG_MODE=host; MOVE_FROM="$AMN"; REPLACE_HOST=1 ;;
    esac
    [ "$AWG_MODE" = container ] && [[ "${AWGR_APP:-}" =~ ^move$ ]] && app_movable && APP_MOVE=1
  elif [ -n "$AMN" ] && app_movable && [ -z "${AWGR_APP:-}" ]; then
    choose "Found an AmneziaWG server in the Docker container $AMN (not made by the panel). What should the panel manage?" \
           "$APP_OPT" \
           "$APP_KEEP" \
           "Move this server to the host: client configs keep working; the container is stopped and kept" \
           "A new AmneziaWG server on the host: clients need new configs"
    case "$CHOICE" in
      1) AWG_MODE=container; APP_MOVE=1; AWG_APP="" ;;
      2) AWG_MODE=container; AWG_APP=keep ;;
      3) AWG_MODE=host; MOVE_FROM="$AMN" ;;
      *) AWG_MODE=host; AWGR_INSTALL=host ask_install ;;
    esac
  elif [ -n "$AMN" ]; then
    choose "Found an AmneziaWG server in the Docker container $AMN. What should the panel manage?" \
           "This container (recommended)" \
           "Move this server to the host: client configs keep working; the container is stopped and kept" \
           "A new AmneziaWG server on the host: clients need new configs"
    case "$CHOICE" in
      1) AWG_MODE=container ;;
      2) AWG_MODE=host; MOVE_FROM="$AMN" ;;
      *) AWG_MODE=host; AWGR_INSTALL=host ask_install ;;
    esac
    [ "$AWG_MODE" = container ] && [[ "${AWGR_APP:-}" =~ ^move$ ]] && app_movable && APP_MOVE=1
  elif [ -f "$HOSTCONF" ]; then
    if [[ "${AWGR_REPLACE:-}" =~ ^[Yy] ]]; then
      CHOICE=3
    else
      # 2 (stage 2.3, part 6b, Н5; the owner 2026-12-09, variant C): host → container moves this very server (move_host)
      choose "Found an AmneziaWG server on the host ($HOSTCONF). What should the panel manage?" \
             "This server (recommended)" \
             "Move this server into the panel's own container: client configs keep working; the service on the host is stopped, its files kept" \
             "A new AmneziaWG server instead: new keys, so clients need new configs; the old one is stopped and its config kept"
    fi
    case "$CHOICE" in
      1) AWG_MODE=host ;;
      2) AWG_MODE=container; HOST_MOVE=1 ;;
      *) REPLACE_HOST=1; ask_install ;;
    esac
  else
    ask_install
  fi
elif [ "$AWG_MODE" = container ] && [ -z "$AMN" ] && [ "${PREV_AWG_MODE:-}" = host ] && [ -f "$HOSTCONF" ] \
     && ! [[ "${AWGR_REPLACE:-}" =~ ^[Yy] ]]; then
  # host mode → container mode without a container to take (AWGR_MODE=container): the host's server moves into our own
  # container (move_host; Н5, variant C) — before, a new container came up with the files of an earlier one or new keys
  HOST_MOVE=1
elif [ "$AWG_MODE" = container ] && [ -z "$AMN" ]; then
  # AWGR_REPLACE=yes with the mode named: the server on the host is the one to replace — it went on next to the new one, past the panel, and
  # nothing was said of it (Ш1.01). After host mode it stops in any case ("The same switch" below)
  if [ -f "$HOSTCONF" ] && [ "${PREV_AWG_MODE:-}" != host ] && replace_said; then REPLACE_HOST=1
  elif [ -z "$BROKEN" ]; then warn "The AmneziaWG container was not found"; fi
  ask_install
elif [ "$AWG_MODE" = host ] && [ -f "$HOSTCONF" ] && [ -n "$AMN" ] && [[ "${AWGR_MOVE:-}" =~ ^[Yy] ]] && [ "${PREV_AWG_MODE:-}" = host ] \
     && docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?-moved-[0-9]{8}-[0-9]{6}$' >/dev/null; then
  ok "$ON_HOST"        # the same command with --reconfigure: the one on the host came from a container already
elif [ "$AWG_MODE" = host ] && [ -n "$AMN" ] && [[ "${AWGR_MOVE:-}" =~ ^[Yy] ]]; then
  if [ -f "$HOSTCONF" ]; then
    [[ "${AWGR_REPLACE:-}" =~ ^[Yy] ]] \
      || die "AWGR_MOVE=yes: the host has an AmneziaWG server already ($HOSTCONF). Nothing was changed: AWGR_REPLACE=yes sets it aside, its config kept, and moves the one in $AMN"
    REPLACE_HOST=1
  fi
  MOVE_FROM="$AMN"
elif [ "$AWG_MODE" = host ] && [ -f "$HOSTCONF" ] && ! [[ "${AWGR_MOVE:-}" =~ ^[Yy] ]] && replace_said; then
  # AWGR_MODE=host named with it was taken as the whole answer, and the server stayed. Not with AWGR_MOVE: the same command again after
  # the move would replace the server it had just moved. Without a terminal and with no other place named the new one is on the host too
  REPLACE_HOST=1; have_tty || AWGR_INSTALL="${AWGR_INSTALL:-host}"; ask_install
elif [ "$AWG_MODE" = host ] && [ ! -f "$HOSTCONF" ] && [ -n "$AMN" ] && [ "${AWGR_MODE:-}" = host ] && [ "${AWGR_INSTALL:-}" != host ]; then
  # host mode is asked for, and the server is in a container. Taken for "not found", a new one was made — in a container again — and the one
  # that served everybody was stopped and renamed without a question (Ч4б.06)
  have_tty || die "AWGR_MODE=host: the AmneziaWG server is in container $AMN. Nothing was changed: AWGR_MOVE=yes moves it to the host (same keys and clients), AWGR_INSTALL=host makes a new one"
  choose "The AmneziaWG server is in the Docker container $AMN, not on the host. What should happen?" \
         "Move it to the host: client configs keep working; the container is stopped and kept (recommended)" \
         "A new AmneziaWG server on the host: clients need new configs$HOST_LEAVES" \
         "Nothing: change nothing and exit"
  case "$CHOICE" in
    1) MOVE_FROM="$AMN" ;;
    2) AWGR_INSTALL=host ask_install ;;
    *) die "Cancelled: nothing was changed." ;;
  esac
elif [ "$AWG_MODE" = host ] && [ ! -f "$HOSTCONF" ] && [ -n "$AMN" ] && [ -z "${AWGR_MODE:-}" ] && [ -z "${AWGR_INSTALL:-}" ] && our_container "$AMN"; then
  # host mode by .env, its server gone from the host, and ours is here with its clients: the panel leads it, no new one
  warn "The AmneziaWG server on the host was not found: the panel takes the one in container $AMN"
  AWG_MODE=container
elif [ "$AWG_MODE" = host ] && [ ! -f "$HOSTCONF" ] && [ -z "$AMN" ] && [[ "${AWGR_MOVE:-}" =~ ^[Yy] ]] \
     && { [ -f "$SRV_DATA/awg0.conf" ] || { [ -n "${PREV_AWG_MODE:-}" ] && [ "${AWGR_INSTALL:-}" != host ]; }; }; then
  # the server is asked to move — the same keys and clients — and its container is not there ("docker system prune" takes a stopped one, an
  # update cut off renames it). A new empty server was made on the host, and nothing was said of the keys (Ш1.03). On a server where the panel
  # never was there is nothing to lose: a new one, as without the word
  if [ -f "$SRV_DATA/awg0.conf" ] && [ "${PREV_AWG_MODE:-}" != host ]; then
    die "AWGR_MOVE=yes: the AmneziaWG container is not there. Nothing was changed: its keys and clients are in $SRV_DATA. Make it again: bash $DIR/install.sh — then run the same command again"
  fi
  _kept="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?-(app|prev|moved|old)-[0-9]{8}-[0-9]{6}$' | sort -t- -k4 | tail -1)"
  [ -z "$_kept" ] || warn "An AmneziaWG container is kept stopped: $_kept. To run it: docker rename $_kept ${_kept%-*-*-*} && docker start ${_kept%-*-*-*}"
  die "AWGR_MOVE=yes: there is no AmneziaWG container to move. Nothing was changed (a new server on the host: AWGR_INSTALL=host without AWGR_MOVE)"
elif [ "$AWG_MODE" = host ] && [ ! -f "$HOSTCONF" ]; then
  warn "The AmneziaWG server on the host was not found"
  ask_install
elif [ "$AWG_MODE" = container ] && app_movable; then
  # an update: asked until a "no" (kept in .env), and only of a person
  case "${AWGR_APP:-}" in
    move) APP_MOVE=1 ;;
    keep) AWG_APP=keep ;;
    *) if [ "${AWG_APP:-}" != keep ] && have_tty; then
         choose "The AmneziaWG server runs in container $AMN, not made by the panel. Move it into the panel's own container?" \
                "Yes: client configs keep working; $AMN is stopped and kept (recommended)" \
                "No, keep it as it is (not asked again; awg-router reconfigure asks)"
         if [ "$CHOICE" = 1 ]; then APP_MOVE=1; else AWG_APP=keep; fi
       fi ;;
  esac
fi
[ "${APP_MOVE:-0}" = 1 ] && AWG_APP=""
# host mode, and the container the panel led stays as it is (its clients see no difference, the panel no longer sees them)
if [ "$AWG_MODE" = host ] && [ "${PREV_AWG_MODE:-}" = container ] && [ -n "$AMN" ] && [ -z "$AMN_STOPPED" ] && [ -z "$MOVE_FROM" ] && [ -z "${LEFT_SAID:-}" ]; then
  warn "Container $AMN goes on without the panel: its clients go straight out, past exits and rules"
fi

# A server on the host puts the panel's rules in by itself when it starts, before the panel does (ExecStartPre
# of the awg-quick@ service the panel writes): after a reboot clients then don't go past the exits until the panel
# is up. That needs the nft program on the host; without it the server waits for the panel. Only the program: if the package brought its own service enabled,
# it is disabled (not stopped — stopping it flushes all rules, Docker's too), so it never flushes rules at boot.
ensure_nft() {
  command -v nft >/dev/null && return 0
  apt_install nftables || return 1
  systemctl is-enabled --quiet nftables 2>/dev/null && systemctl disable nftables >/dev/null 2>&1
  command -v nft >/dev/null
}
if [ "$AWG_MODE" = host ]; then
  if ensure_nft; then ok "nft for the server's rules before the panel starts"
  else warn "nft is not available: after a reboot the AmneziaWG server starts only after the panel"; fi
fi

# A new install (stage 2.5, part 3b; the owner 2026-12-13): a server this run makes new — new keys, no clients — starts
# switched off, as the panel's switch keeps one (data/awg-off.json; in host mode the panel makes it so). One kept with its keys
# and clients goes on working: a config kept in $SRV_DATA, a server on the host, a container not made by the panel. A run
# that finds the record of such a new container (an install cut off after it) keeps it off too
AWG_OFF_NEW=0
if [ "${NEW_INSTALL:-0}" = 1 ] && [ -n "$INSTALL_AWG" ]; then
  if [ "$INSTALL_AWG" = host ] || [ "${SRV_FRESH:-0}" = 1 ] || [ ! -f "$SRV_DATA/awg0.conf" ] \
     || [ "$(awg_off_mode)" = "container:$SRV_NAME" ]; then
    AWG_OFF_NEW=1
  fi
# AmneziaWG switched off in the panel and its container gone ("docker system prune" removes a stopped one; audit Ch, Ч2а2.01): made
# again switched off — started here, the running panel stopped it at once, and this run ended with "did not start"
elif [ "$INSTALL_AWG" = container ] && panel_awg_off; then
  AWG_OFF_NEW=1
fi
_awg_new_port=", UDP port $AWG_PORT"; [ "$AWG_OFF_NEW" = 1 ] && _awg_new_port=", switched off"
case "$INSTALL_AWG" in
  container) ok "AmneziaWG will be installed into container $SRV_NAME$_awg_new_port" ;;
  host)      ok "AmneziaWG will be installed on the host$_awg_new_port" ;;
  *) if [ -n "$MOVE_FROM" ]; then ok "The AmneziaWG server will move from container $MOVE_FROM to the host"
     elif [ "${APP_MOVE:-0}" = 1 ]; then ok "The AmneziaWG server will move from container $AMN into the panel's container $SRV_NAME"
     elif [ "${HOST_MOVE:-0}" = 1 ]; then ok "The AmneziaWG server will move from the host into the panel's container $SRV_NAME"
     elif [ "$AWG_MODE" = host ]; then ok "AmneziaWG server on the host: $HOSTCONF"
     elif [ -n "${AMN_STOPPED:-}" ]; then ok "AmneziaWG server in container: $AMN (stopped)"
     else ok "AmneziaWG server in container: $AMN${AWG_PORT:+ (UDP port $AWG_PORT)}"; fi ;;
esac
WG_HAD=0; [ -f "$WG_DATA/awgw0.conf" ] && WG_HAD=1
# The WireGuard server (1.27.0, Р24): the panel makes it at its first start, next to AmneziaWG — in container mode its own
# container, in host mode a service on the host (С21); its port is a random free one, said at the end (wg_summary)
WG_WHERE="its own container awg-router-wg"; [ "$AWG_MODE" = host ] && WG_WHERE="a service on the host (awg-router-wg)"
if [ ! -f "$WG_DATA/awgw0.conf" ] && [ "${NEW_INSTALL:-0}" != 1 ]; then
  ok "WireGuard will be set up next to it by the panel: $WG_WHERE"
fi
# The switches the panel's first settings take (app/store.py, NEW_INSTALL): AmneziaWG made new here, WireGuard without a
# config kept from an earlier install (its keys and clients — "Keep" at an uninstall — go on working), SOCKS5 always. Only
# where the panel has no settings yet; the panel takes the file once and removes it
new_install_off() {
  local off=()
  [ "${NEW_INSTALL:-0}" = 1 ] || return 0
  [ "${AWG_OFF_NEW:-0}" = 1 ] && off+=('"awg"')
  [ -f "$WG_DATA/awgw0.conf" ] || off+=('"wg"')
  off+=('"socks"')
  mkdir -p "$DIR/data"
  (IFS=,; umask 077; printf '{"off": [%s]}\n' "${off[*]}" >"$DIR/data/new-install.json.tmp") \
    && mv -f "$DIR/data/new-install.json.tmp" "$DIR/data/new-install.json"
}
new_install_off
[ "${NEW_INSTALL:-0}" = 1 ] && before_panel

# ------------------------------------------------------------------ panel access
ASK_DOMAIN=0
if { [ "$RECONF" = 1 ] && [ -z "${AWGR_ACCESS:-}" ] && have_tty; } || [ -z "$ACCESS" ]; then
  choose "How will you open the panel?" \
         "In a browser over HTTPS with a Let's Encrypt certificate (recommended)" \
         "Only through an SSH tunnel — the panel is hidden from the internet"
  [ "$CHOICE" = 1 ] && ACCESS=public || ACCESS=ssh
  ASK_DOMAIN=1
fi
[ -z "$(envget PANEL_ACCESS)" ] && ASK_DOMAIN=1    # a new install

# ------------------------------------------------------------------ AmneziaWG engine
# A new install or reconfigure (never an update) on a server that can take the module: the kernel module is
# recommended. AWGR_ENGINE=kernel|go answers without the question; without a terminal a new install takes the module, and
# reconfigure leaves the engine as it is.
WANT_KERNEL=0
if [ "$RECONF" = 1 ] || [ -z "$(envget PANEL_ACCESS)" ]; then
  KV=$(module_version)
  if [ -n "$KV" ] && module_new_enough "$KV"; then
    :                                               # already on the module
  elif [ "${AWGR_ENGINE:-}" = go ]; then
    :
  elif [ "${AWGR_ENGINE:-}" = kernel ]; then
    WANT_KERNEL=1
  elif { [ -z "$(envget PANEL_ACCESS)" ] || have_tty; } && kernel_fit; then
    choose "Which AmneziaWG engine should the server use?" \
           "The Linux kernel module (recommended)" \
           "amneziawg-go, a regular program"
    [ "$CHOICE" = 1 ] && WANT_KERNEL=1
  fi
fi

# ------------------------------------------------------------------ settings
step "Preparing settings"
# PUBLIC_HOST is the server's address, the server's IP or a domain: the panel opens at it, and client configs use
# it until the panel's own "Server incoming address" differs (since 1.25.0 the panel keeps that address itself).
# SERVER_IP is always the IP: the domain check compares DNS answers with it.
is_ipv4() { [[ "$1" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; }
PUBLIC_HOST="$(envget PUBLIC_HOST)"
OLD_PUBLIC_HOST="$PUBLIC_HOST"
if [ -n "$PUBLIC_HOST" ] && is_ipv4 "$PUBLIC_HOST" && [ "$RECONF" = 0 ]; then
  SERVER_IP="$PUBLIC_HOST"
else
  SERVER_IP="$(public_ip)"
  [ -n "$SERVER_IP" ] || die "Could not detect the server's public IP"
  # the sites that tell it didn't answer, and the one on the network card is a cloud's inner one: the public one known before is better
  if private_ip "$SERVER_IP" && is_ipv4 "$PUBLIC_HOST" && ! private_ip "$PUBLIC_HOST"; then SERVER_IP="$PUBLIC_HOST"; fi
fi
{ [ -z "$PUBLIC_HOST" ] || is_ipv4 "$PUBLIC_HOST"; } && PUBLIC_HOST="$SERVER_IP"
# The panel keeps the address in client configs itself (Server → Server incoming address, 1.25.0) and the panel
# address it was given (System → Panel address); both live in data/state.json.
st_get() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["settings"].get(sys.argv[2]) or "")' \
  "$DIR/data/state.json" "$1" 2>/dev/null || true; }
CLIENT_HOST_SET="$(st_get client_host)"
PANEL_HOST_SET="$(st_get public_host)"
if ! private_ip "$SERVER_IP"; then ok "Public address: $SERVER_IP"
elif [ "${CLIENT_HOST_SET:-$PUBLIC_HOST}" = "$SERVER_IP" ]; then      # with the green tick every config handed out led nowhere (Я8а.11)
  warn "The public address is not known: $SERVER_IP is an inner one, clients can't reach it from outside. Open the panel by the public address and set it there: Server incoming address"
fi

PANEL_PORT="$(envget PANEL_PORT)"
CUR_PORT="$PANEL_PORT"
# the first version listened on 8080 — move to a random 4-digit port
# browsers block some ports (6697 etc.) — pick another one
if [ -z "$PANEL_PORT" ] || [ -z "$(envget AWGR_VERSION)" ] || [ "$PANEL_PORT" = 8080 ] || unsafe_port "$PANEL_PORT"; then
  PANEL_PORT="$(random_port 1000 9999 panel_port_problem)"
  [ -n "$PANEL_PORT" ] || die "No free port from 1000 to 9999 for the panel"
fi
# Asked on a new install and with --reconfigure (Enter — the random one above, or the current one);
# an update keeps the port. Without a terminal: AWGR_PORT, or the default.
if [ -z "$CUR_PORT" ] || [ "$RECONF" = 1 ]; then
  if [ -n "${AWGR_PORT:-}" ]; then
    why="$(panel_port_problem "$AWGR_PORT" "$CUR_PORT")"
    [ -z "$why" ] || die "AWGR_PORT=$AWGR_PORT: $why"
    PANEL_PORT="$AWGR_PORT"
  else
    def="$PANEL_PORT"
    while true; do
      ask "Panel port [$def]: " "$def"
      why="$(panel_port_problem "$REPLY" "$CUR_PORT")"
      [ -z "$why" ] && break
      echo "  $why"
    done
    PANEL_PORT="$REPLY"
  fi
fi
TLS_DOMAIN="$(envget TLS_DOMAIN)"; ACME_EMAIL="$(envget ACME_EMAIL)"
PANEL_PASSWORD="$(envget PANEL_PASSWORD)"
[ -n "$PANEL_PASSWORD" ] || PANEL_PASSWORD="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 16)"
PANEL_BASE_PATH="$(envget PANEL_BASE_PATH)"
[ -n "$PANEL_BASE_PATH" ] || PANEL_BASE_PATH="/$(openssl rand -hex 6)"

if [ "$ACCESS" = ssh ]; then PANEL_HOST=127.0.0.1; TLS_MODE=off; else PANEL_HOST=0.0.0.0; TLS_MODE=letsencrypt; fi
# Values set by hand in .env stay while the access method does: another listen address, selfsigned, or
# TLS off behind a reverse proxy. An .env of the first version (no AWGR_VERSION) is migrated as before.
if [ "$ACCESS" = public ] && [ "$(envget PANEL_ACCESS)" = public ] && [ -n "$(envget AWGR_VERSION)" ]; then
  old="$(envget TLS_MODE)"; [[ "$old" =~ ^(selfsigned|off)$ ]] && TLS_MODE="$old"
  old="$(envget PANEL_HOST)"; [ -n "$old" ] && [[ "$old" != 127.* ]] && PANEL_HOST="$old"
fi
RECONCILE_INTERVAL="$(envget RECONCILE_INTERVAL)"
[[ "$RECONCILE_INTERVAL" =~ ^[0-9]+$ ]] && [ "$RECONCILE_INTERVAL" -ge 1 ] || RECONCILE_INTERVAL=10
ok "Panel port: $PANEL_PORT"

# Panel domain: asked on a new install and with --reconfigure; Enter — the panel opens by IP.
# Kept by the panel in data/tls.json (System → Panel address changes it too).
cur_domain() {
  local d=""
  [ -f "$DIR/data/tls.json" ] && d=$(sed -n 's/.*"domain": *"\([^"]*\)".*/\1/p' "$DIR/data/tls.json" | head -1)
  [ -f "$DIR/data/tls.json" ] && grep -q '"domain"' "$DIR/data/tls.json" || d="$TLS_DOMAIN"
  echo "$d"
}
valid_domain() { [[ "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$ ]]; }
# a domain in another alphabet (Cyrillic, Chinese…) is refused too: say how to write it
DOMAIN_EG="a domain in another alphabet — in its punycode form, xn--…"
PANEL_DOMAIN="$(cur_domain)"; SET_DOMAIN=0
if [ "$ACCESS" = public ] && [ -n "${AWGR_DOMAIN+x}" ]; then
  PANEL_DOMAIN="$(echo "$AWGR_DOMAIN" | tr 'A-Z' 'a-z')"; PANEL_DOMAIN="${PANEL_DOMAIN%.}"; SET_DOMAIN=1
  [ -z "$PANEL_DOMAIN" ] || valid_domain "$PANEL_DOMAIN" || die "AWGR_DOMAIN=$AWGR_DOMAIN is not a domain name ($DOMAIN_EG)"
elif [ "$ACCESS" = public ] && [ "$ASK_DOMAIN" = 1 ]; then
  printf '\n%sPanel domain%s — only one that points to this server (an A record).\n' "$B" "$N"
  while true; do
    if [ -n "$PANEL_DOMAIN" ]; then
      ask "Domain (Enter — keep $PANEL_DOMAIN, type ip — open by IP $SERVER_IP): " "$PANEL_DOMAIN"
    else
      ask "Domain (Enter — open the panel by IP $SERVER_IP): " ""
    fi
    d="$(echo "$REPLY" | tr 'A-Z' 'a-z' | tr -d '[:space:]')"; d="${d%.}"
    [ "$d" = ip ] && d=""
    if [ -z "$d" ] || valid_domain "$d"; then PANEL_DOMAIN="$d"; break; fi
    echo "  Not a domain name, try again ($DOMAIN_EG)"
  done
  SET_DOMAIN=1
fi
DNS_OK=0
if [ "$ACCESS" = public ] && [ -n "$PANEL_DOMAIN" ]; then
  dns=$(getent ahostsv4 "$PANEL_DOMAIN" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ')
  if [ -z "$dns" ]; then
    warn "$PANEL_DOMAIN is not found in DNS yet — the panel uses a temporary certificate until it is"
  elif [[ " $dns" != *" $SERVER_IP "* ]] && ! private_ip "$SERVER_IP"; then      # an inner address says nothing about the domain
    warn "$PANEL_DOMAIN points to ${dns% }, this server is $SERVER_IP — Let's Encrypt fails until DNS is fixed"
  else
    DNS_OK=1
  fi
  ok "Panel domain: $PANEL_DOMAIN"
fi

# Client configs: the panel domain instead of the IP keeps them working when the IP changes.
OLD_DOMAIN="$(cur_domain)"
if [ -n "$OLD_DOMAIN" ] && [ "$PUBLIC_HOST" = "$OLD_DOMAIN" ] && [ "$PANEL_DOMAIN" != "$OLD_DOMAIN" ]; then
  PUBLIC_HOST="$SERVER_IP"    # configs used the old panel domain — ask again below
fi
# Asked whenever the domain is (re)entered, also when configs already use it: AWGR_CLIENT_DOMAIN=no
# and the second answer must be able to return them to the IP.
if [ "$ACCESS" = public ] && [ -n "$PANEL_DOMAIN" ] \
   && { [ "$SET_DOMAIN" = 1 ] || [ -n "${AWGR_CLIENT_DOMAIN:-}" ]; }; then
  ip_host="$PUBLIC_HOST"; [ "$PUBLIC_HOST" = "$PANEL_DOMAIN" ] && ip_host="$SERVER_IP"
  ans="${AWGR_CLIENT_DOMAIN:-}"
  if [ -z "$ans" ]; then
    q="Which address should client configs use?"
    use_domain="$PANEL_DOMAIN — configs keep working if the IP changes"
    if [ "$PUBLIC_HOST" = "$PANEL_DOMAIN" ]; then
      choose "$q" "$use_domain (current)" "$ip_host"
      [ "$CHOICE" = 1 ] && ans=yes || ans=no
    elif [ "$DNS_OK" = 1 ]; then
      choose "$q" "$use_domain (recommended)" "$ip_host"
      [ "$CHOICE" = 1 ] && ans=yes || ans=no
    else
      choose "$q" "$ip_host (recommended)" \
             "$use_domain; it must lead straight to this server, without a proxy such as Cloudflare"
      [ "$CHOICE" = 2 ] && ans=yes || ans=no
    fi
  fi
  if [[ "$ans" =~ ^[Yy] ]]; then PUBLIC_HOST="$PANEL_DOMAIN"; else PUBLIC_HOST="$ip_host"; fi
fi
if [ -f "$DIR/data/state.json" ] && [ -n "$OLD_PUBLIC_HOST" ] && [ "$PUBLIC_HOST" != "$OLD_PUBLIC_HOST" ]; then
  # the address changed here (new IP, the domain question): configs that used the old one follow it, as before
  # 1.25.0. The panel applies it on start, only if configs still use the old address
  printf '%s\n%s\n' "$OLD_PUBLIC_HOST" "$PUBLIC_HOST" > "$DIR/data/client-host"
  [ "$CLIENT_HOST_SET" = "$OLD_PUBLIC_HOST" ] && CLIENT_HOST_SET="$PUBLIC_HOST"
fi
if [ -n "$CLIENT_HOST_SET" ] && [ "$CLIENT_HOST_SET" != "$PUBLIC_HOST" ]; then
  ok "Address in client configs: $CLIENT_HOST_SET (chosen in the panel)"
elif ! private_ip "$PUBLIC_HOST"; then
  ok "Address in client configs: $PUBLIC_HOST"
fi
if [ -n "$PANEL_HOST_SET" ] && [ "$PANEL_HOST_SET" != "$PUBLIC_HOST" ] && [ -z "$PANEL_DOMAIN" ]; then
  warn "The panel address set in the panel is $PANEL_HOST_SET, not $PUBLIC_HOST"
fi
TLS_HOST="${PANEL_DOMAIN:-$PUBLIC_HOST}"

# Nothing is asked from here on (the web server question reads /dev/tty and has a default). A dropped SSH connection
# must not kill the installer halfway through replacing the AmneziaWG container or the panel: the VPN would stay down
# for everyone until the next update. Output to a closed terminal is just lost.
trap '' HUP
keep_output

# ------------------------------------------------------------------ firewall
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep "Status: active" >/dev/null; then
  if [ "$ACCESS" = public ]; then      # marked: "remove everything" finds them
    case "$PANEL_PORT" in 80) ;; 443) ufw_allow_web 443 ;; *) ufw_allow "$PANEL_PORT/tcp" ;; esac
    ufw_allow_web 80
  fi
  [ -n "$AWG_PORT" ] && ufw_allow "$AWG_PORT/udp"
  ok "ufw rules added"
fi

# ------------------------------------------------------------------ .env
# A switch of the mode (Н8): the mode before it is kept until the switch is through (recover_cut puts it back if not)
# — and for any move of the server to the host (recover_move; "new" — a new install, there was no mode before)
if [ -n "${MOVE_FROM:-}" ] \
   || { [ -n "${PREV_AWG_MODE:-}" ] && [ -n "$AWG_MODE" ] && [ "$PREV_AWG_MODE" != "$AWG_MODE" ]; }; then
  # on the disk before .env names the new mode: a power loss in the next half a minute left the note empty and .env new — the next run made
  # a second, empty server and left the one with the clients without a panel (Ш1.10)
  mkdir -p "$DIR/data"; (umask 077; printf '%s\n' "${PREV_AWG_MODE:-new}" >"$MODE_FROM"); sync "$MODE_FROM" 2>/dev/null
fi
# Written beside, and takes its place only whole and on the disk. Written over, it was lost on a full disk — the lines added by hand, or the
# password, with "ready" at the end (Я8а.09) —, and after a power loss its last lines came back as zeros (Я8а.36; envget)
ENV_NEW="$ENV_FILE.new"; env_ok=1
SSH_USER="$(ssh_user 2>/dev/null)"   # for the ssh tunnel command in --info, which may run without sudo later,
SSH_PORT="$(ssh_port 2>/dev/null)"   # and in the Telegram bot (the panel can't see who logs in over ssh)
umask 077
cat > "$ENV_NEW" <<EOF || env_ok=0
# Generated by install.sh $(date '+%Y-%m-%d %H:%M')
AWGR_VERSION=2
PANEL_PASSWORD=$PANEL_PASSWORD
PANEL_PORT=$PANEL_PORT
PANEL_HOST=$PANEL_HOST
PANEL_BASE_PATH=$PANEL_BASE_PATH
PANEL_ACCESS=$ACCESS
PUBLIC_HOST=$PUBLIC_HOST
TLS_MODE=$TLS_MODE
TLS_DOMAIN=$TLS_DOMAIN
ACME_EMAIL=$ACME_EMAIL
AWG_MODE=$AWG_MODE
AWG_INIT_PORT=$AWG_INIT_PORT
RECONCILE_INTERVAL=$RECONCILE_INTERVAL
SSH_USER=$SSH_USER
SSH_PORT=$SSH_PORT
EOF
# Only with a value: 1.26.0 doesn't know this line and, on a rollback, added it to its own .env in a second step — the very zeros after a power loss
[ -z "${AWG_APP:-}" ] || printf 'AWG_APP=%s\n' "$AWG_APP" >>"$ENV_NEW" || env_ok=0
# Everything else the previous .env had (EXIT_ENGINE, AWG_CONTAINER, SNI_PROXY_PORT, ACME_HTTP_PORT …) is
# carried over: this file is rewritten on every update, and settings added by hand must not vanish with it.
# From the last line to the first: for a name written twice the last one wins, as it does for Docker. Read by the shell itself: tac ran a last
# line without a newline together with the one before it ("ACME_HTTP_PORT=8080SSH_PORT="), and through a pipe it needs room in /tmp. Never from
# .env.bak: left from an earlier run (the .env was deleted on purpose), it must not bring old settings back.
keep_env() { # $1 previous .env, $2 new .env → 1: not written
  local line k known i lines=()
  [ -f "$1" ] || return 0
  mapfile -t lines <"$1" || return 1
  known=" $(grep -oE '^[A-Za-z_][A-Za-z0-9_]*=' "$2" | tr -d '=' | tr '\n' ' ')"
  for (( i = ${#lines[@]} - 1; i >= 0; i-- )); do
    line="${lines[i]}"
    [[ "$line" == *=* ]] || continue
    k="${line%%=*}"
    [[ "$k" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    [[ "$known" == *" $k "* ]] && continue
    [ "$k" = UPSTREAM_BACKEND ] && continue     # written by installers before 1.20.0, never did anything
    [ "$k" = AWG_APP ] && continue              # this run's answer is above; none — the earlier "keep" is over
    printf '%s\n' "$line" >> "$2" || return 1
    known="$known$k "
  done
  return 0
}
[ "$env_ok" = 1 ] && keep_env "$ENV_FILE" "$ENV_NEW" && { sync "$ENV_NEW" 2>/dev/null || sync; } || env_ok=0
if [ "$env_ok" = 1 ] && [ -f "$ENV_FILE" ]; then
  ln -f "$ENV_FILE" "$ENV_FILE.bak" 2>/dev/null || cp "$ENV_FILE" "$ENV_FILE.bak" || rm -f "$ENV_FILE.bak"
fi
if [ "$env_ok" = 0 ] || ! mv -f "$ENV_NEW" "$ENV_FILE"; then
  rm -f "$ENV_NEW"
  rm -f "${MODE_FROM:-}"                      # nothing has moved yet
  die "Could not write the settings to $ENV_FILE (is the disk full?): they stay as they were. Free some space and run the same command again"
fi
umask 022
[ ! -f "$ENV_FILE.bak" ] || chmod 600 "$ENV_FILE.bak"      # the panel password: an old 0644 too
sync -f "$ENV_FILE" 2>/dev/null || sync

# ------------------------------------------------------------------ Docker
step "Docker"
if ! command -v docker >/dev/null; then
  echo "  Installing Docker…"
  if ! apt_install docker.io; then
    tail -n 15 "$APT_LOG" 2>/dev/null
    [ "$OS_ID ${OS_VER%%.*}" != "debian 11" ] \
      || die "Failed to install Docker: Debian 11 is no longer supported and its packages are gone. Update the system to Debian 12 or newer, then run the same command again"
    die "Failed to install Docker, see $APT_LOG"
  fi
  # Debian 13 keeps the docker command in a package of its own, docker-cli, and docker.io only recommends it. Cut off between the two (or with
  # recommended packages switched off) the service runs and the command isn't there, and for docker.io apt has nothing left to do: every
  # next run said "the Docker service does not start" under the lines of a service that had started (the stand 2027-01-01, Я8а.34)
  command -v docker >/dev/null || apt_install docker-cli \
    || { tail -n 15 "$APT_LOG" 2>/dev/null; die "Failed to install Docker, see $APT_LOG"; }
  HAVE_DOCKER=1
fi
ensure_daemon

# Compose and buildx are brought up to the pinned versions (COMPOSE_VERSION, BUILDX_VERSION) on every install and
# update, into $PLUGINS. Distro packages are only a fallback when GitHub is unreachable:
# Debian 11/12 have only Compose v1, Debian 13 ships buildx 0.13 while Compose 2.40.2+ needs 0.17+.
plugin_pinned() { # $1 label, $2 owner/repo, $3 tag, $4 asset, $5 plugin file, $6 installed version
  local cur="$6"
  { [ -n "$cur" ] && ver_ge "$cur" "${3#v}"; } && return 0
  echo "  Installing $1 ${3#v}${cur:+ (installed: $cur)}…"
  gh_plugin "$2" "$3" "$4" "$5" "$(plugin_sum "$4")" && return 0
  warn "Could not download $1 ${3#v} from GitHub${GH_WHY:+ ($GH_WHY)}"
  return 1
}
dc_ver() { docker compose version --short 2>/dev/null | sed 's/^v//; s/[+-].*//'; }

[ -n "$DC_ARCH" ] && plugin_pinned "Docker Compose" docker/compose "$COMPOSE_VERSION" \
  "docker-compose-linux-$DC_ARCH" docker-compose "$(dc_ver)"
if ! docker compose version >/dev/null 2>&1; then
  # Ubuntu: docker-compose-v2; Docker's own repo: docker-compose-plugin; Debian 13: docker-compose 2.x
  dc_pkg=""
  for p in docker-compose-v2 docker-compose-plugin; do
    apt_has "$p" && dc_pkg="$p" && apt_install "$p" && docker compose version >/dev/null 2>&1 && break
  done
  if ! docker compose version >/dev/null 2>&1 \
     && apt_has docker-compose 2.; then
    dc_pkg=docker-compose; apt_install docker-compose || true
  fi
  if ! docker compose version >/dev/null 2>&1; then          # say why: the issue alone can't tell (#57)
    [ -n "$dc_pkg" ] || die "Failed to install Docker Compose: the system's repositories have no Compose v2 package"
    tail -n 15 "$APT_LOG" 2>/dev/null
    die "Failed to install Docker Compose (package $dc_pkg), see $APT_LOG"
  fi
fi

BX_MIN=0.17.0
[ -n "$BX_ARCH" ] && plugin_pinned "Docker buildx" docker/buildx "$BUILDX_VERSION" \
  "buildx-$BUILDX_VERSION.linux-$BX_ARCH" docker-buildx "$(buildx_ver)"
[ -n "$(buildx_ver)" ] || apt_install docker-buildx || apt_install docker-buildx-plugin || true
bx="$(buildx_ver)"
if [ -z "$bx" ]; then warn "Docker buildx is not available — the panel is built with the classic builder"
elif ! ver_ge "$bx" "$BX_MIN"; then
  warn "Docker buildx $bx is old (an older copy in ~/.docker/cli-plugins?)"
fi
ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null), Compose $(dc_ver)${bx:+, buildx $bx}"

# ------------------------------------------------------------------ build
# Images are built by "docker build" rather than "docker compose build": it does not depend on
# the Compose/buildx version pairing. If BuildKit fails (very old engine), the classic builder is tried.
# The classic one keeps its steps not in the cache but as images without a name, and the base images it pulled next to them: "builder
# prune" doesn't see them, and a build that failed left ~1.4 GB on the disk for good (Ч4а.06). What this build brought goes: only images
# without a name whose Id was not there before (the previous panel image has just given its name to the new one — it was), by Id and
# without -f — what something uses, or the new image is made of, stays.
image_ids() { docker image ls -aq --no-trunc 2>/dev/null | sort -u; }
nameless_images() { docker image ls -a --no-trunc --format '{{.ID}} {{.Tag}}' 2>/dev/null | sed -n 's/^\(sha256:[0-9a-f]*\) <none>$/\1/p' | sort -u; }
build_leftovers() { # $1 the Ids of every image before the build (not known — don't call it: other people's would look new)
  local i ids
  for i in 1 2 3; do                          # the steps first, then what they stood on
    ids="$(comm -13 <(printf '%s\n' "$1") <(nameless_images))"
    [ -n "$ids" ] || return 0
    # shellcheck disable=SC2086
    docker image rm $ids >/dev/null 2>&1
  done
}
build_image() { # $1 tag, $2 context dir, $3 log (the classic attempt goes to $3.classic)
  local free rc was known=0 force=() need=3072     # MB: a build here takes 1.5–2 GB (base images, Go, the build cache)
  free="$(df -Pm "$(docker info -f '{{.DockerRootDir}}' 2>/dev/null || echo /var/lib/docker)" 2>/dev/null \
          | awk 'NR == 2 {print $4}')"
  if [[ "$free" =~ ^[0-9]+$ ]] && [ "$free" -lt "$need" ]; then
    echo "Not enough disk space to build here: $free MB free, about $need MB needed. Free some space (docker system df shows what Docker keeps) and run it again" >"$3"
    return 1
  fi
  was="$(image_ids)" && known=1
  # --force-rm, the classic builder's: the step that failed leaves its container otherwise, and that keeps every image under it on the disk
  [ -n "$(buildx_ver)" ] || force=(--force-rm)
  docker build ${force[@]+"${force[@]}"} -t "$1" "$2" >"$3" 2>&1; rc=$?
  if [ "$rc" != 0 ] && [ "${#force[@]}" = 0 ]; then   # not when it already was the classic builder
    DOCKER_BUILDKIT=0 docker build --force-rm -t "$1" "$2" >"$3.classic" 2>&1; rc=$?
  fi
  [ "$known" = 0 ] || build_leftovers "$was"
  # the build cache would stay on the disk for good; after the images: a piece of it an image still shares is not pruned
  docker builder prune -f >/dev/null 2>&1
  # On the disk before anything goes by it: Docker writes an image's files without waiting for them, and after a power loss in the next seconds
  # its name was there and the files were empty. Every later run took it for the right one — "The panel did not start", however many times
  # the command was repeated (Я8а.39). All of the disk: Docker 29 keeps images not only in /var/lib/docker
  [ "$rc" != 0 ] || sync
  return "$rc"
}

# Why the image is built here although nobody asked (AWGR_BUILD=1 is asking): the build needs
# dl-cdn.alpinelinux.org and git over HTTPS to github.com, so it is said aloud, not left to a silent wait
no_ready_image() { # $1 what (the panel)
  [ "${AWGR_BUILD:-}" = 1 ] && return 0
  warn "This download has no ready image of $1 — building it here (needs dl-cdn.alpinelinux.org and github.com)"
}

# Last line of a log, for a one-line reason
last_line() { tail -n 1 "$1" 2>/dev/null | cut -c1-200; }

# Runs "$@" in the background; a spinner only on a terminal (an update from the panel writes to a log)
with_spinner() {
  "$@" &
  local pid=$! spin='|/-\' i=0
  if [ -t 1 ]; then
    while kill -0 "$pid" 2>/dev/null; do printf '\r  %s ' "${spin:i++%4:1}"; sleep 0.5; done
    printf '\r    \r'
  fi
  wait "$pid"
}

# The image — the panel's, and since 1.27.0 the only one (one image for everything, stage 2.5): the router and every input run
# on it too (server_image below). Downloaded by IMAGES, else built here; neither — the installer stops with nothing changed
# (the panel and every container run on as they were).
panel_image() {
  local ref; ref="$(image_ref PANEL_IMAGE)"
  if [ -n "$ref" ]; then
    step "Downloading the panel"
    if with_spinner pull_image "$ref" "$IMAGE" "$DIR/data/pull.log"; then
      ok "Done"; return 0
    fi
    warn "Could not download the ready image ($(last_line "$DIR/data/pull.log")) — building it here"
  fi
  step "Building the panel (first time takes 3–10 minutes)"
  [ -f "$DIR/IMAGES" ] || no_ready_image "the panel"
  with_spinner build_image "$IMAGE" "$DIR" "$LOG" || { tail -n 25 "$LOG"; die "Build failed, see $LOG"; }
  ok "Done"
}
OLD_IMAGE_ID="$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null || true)"
old_images_mark
LOG="$DIR/data/build.log"
panel_image

# ------------------------------------------------------------------ kernel module
# Before the AWG server is created, so a new server comes up right on the module. A failure is only a warning:
# the server runs on amneziawg-go, and the panel offers the module again.
if [ "${WANT_KERNEL:-0}" = 1 ]; then
  [ -n "$INSTALL_AWG" ] && KERNEL_NEW_SERVER=1
  KERNEL_SOFT=1 install_kernel || warn "Going on with amneziawg-go."
fi

# ------------------------------------------------------------------ the router (container mode, 1.27.0)
# Everything that decides where clients' traffic goes runs in the router container $ROUTER (app/routernet.py); the
# AmneziaWG container is its input. One image for everything (1.27.0, stage 2.5): the router, the WireGuard input and our
# own AmneziaWG container run on the panel image, each with its own entrypoint (routernet.router_body, wginput.create_body,
# run_server_container below), under names of their own — $ROUTER for the router and the WireGuard input, $SRV_NAME for our
# own container (given when it is made) — never under the name amnezia-awg2 alone: the AmneziaVPN app names its own image
# that too and makes its container again from that name, it would get ours. One Id under every name: the checks "a new
# image — made again" compare by name, and nothing is made again for nothing. The image is here by now — downloaded or
# built above, or the installer stopped there with nothing changed: no second download, no router or container left on
# the old image because the second one did not come (before 1.27.0 a server image of its own: KEEP_SRV_IMAGE).
server_image() { # the panel image under the router's name $ROUTER
  docker tag "$IMAGE" "$ROUTER" >/dev/null 2>&1 || die "Could not tag the image as $ROUTER: nothing was changed"
}
# The link network and the router container (app/linkup.py), the AmneziaWG container joined to the link: --refresh (an
# update: a router on the old image is made again; its rules "before the panel" stay in its volume), --input NAME, --guard
# (the guard file next to the config of our own new container, before its first start). The rest is the panel's first pass.
router_up() {
  local x v=() a=()
  for x in "$@"; do
    if [ "$x" = --guard ]; then v=(-v "$SRV_DATA:/awgsrv"); a+=(--guard-dir /awgsrv); else a+=("$x"); fi
  done
  echo "--- $(date -u '+%F %T') app.linkup ${a[*]}" >>"$DIR/data/router.log"
  own_session docker compose run --rm --no-deps -T ${PANEL_DIRS[@]+"${PANEL_DIRS[@]}"} ${v[@]+"${v[@]}"} awg-router python3 -m app.linkup "${a[@]}" >>"$DIR/data/router.log" 2>&1
}
# Does the previous panel image (OLD_IMAGE_ID, an update) know the router — 1.27.0 or later, app/routernet.py in it? yes, no,
# or nothing when it can't be told (then nothing is taken away)
old_panel_router() {
  docker run --rm --network none --log-driver none "$OLD_IMAGE_ID" python3 -c \
    'import os, sys; sys.exit(0 if os.path.isfile("app/routernet.py") else 3)' >/dev/null 2>&1
  case "$?" in 0) echo yes ;; 3) echo no ;; esac
}
# a move to the host gets it too: if the move fails, the server stays in its container behind the router
if [ "$AWG_MODE" = container ] || [ -n "$MOVE_FROM" ]; then server_image; fi

# ------------------------------------------------------------------ AmneziaWG in a container
# The AmneziaWG input's address in the link network: the network's own address + 3 (app/routernet.py, layout). Nothing —
# there is no link network (a veth pair, which the panel lays itself, or the link isn't set up).
link_input_ip() {
  local s n
  s="$(docker network inspect -f '{{index .Labels "awg-router"}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' "$LINK_NET" 2>/dev/null)"
  [[ "$s" =~ ^link\ ([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)/[0-9]+\  ]] || return 1
  n=$(( (BASH_REMATCH[1] << 24) + (BASH_REMATCH[2] << 16) + (BASH_REMATCH[3] << 8) + BASH_REMATCH[4] + 3 ))
  echo "$(( n >> 24 & 255 )).$(( n >> 16 & 255 )).$(( n >> 8 & 255 )).$(( n & 255 ))"
}
# The networks of the given containers that hold an AmneziaDNS container (amnezia-dns…, the app's DNS: the app writes its
# address into its clients' configs). A server moved out of an app container (move_app) is in them, and every later making of
# our own container keeps them — an update made it again without them, and the moved clients' names stopped resolving (stage
# 2.3, part 5b stand: the first update after the move; Docker keeps them only on a restart).
dns_nets_of() {
  local c n
  for c in "$@"; do
    for n in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$c" 2>/dev/null); do
      case "$n" in bridge|host|none|"$LINK_NET"|zz-awgr*) continue ;; esac
      docker ps -a --filter "network=$n" --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-dns' >/dev/null && echo "$n"
    done
  done | sort -u
}
# the container a move left behind, kept stopped until the person removes it: <name>-app-<time> into ours (move_app), <name>-moved-<time> to the
# host (move_server) — from there into ours again nothing was asked of it, and its clients found no sites by name (Я8б.09). The name of before is
# amnezia-awg as well (Я14.08)
app_left() { docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg2?-(app|moved)-[0-9]{8}-[0-9]{6}$'; }
# Every network of AmneziaDNS our container is to be in: of the given containers, of those left behind, and of data/dns-nets — the installer
# itself says "when everything works: docker rm …", and with that container gone nothing else knew them
dns_nets_all() { # containers
  local n
  { dns_nets_of "$@" $(app_left)
    while read -r n; do
      [ -n "$n" ] && docker ps -a --filter "network=$n" --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-dns' >/dev/null && echo "$n"
    done < <(cat "$DIR/data/dns-nets" 2>/dev/null); } | sort -u
}
dns_nets_note() { # containers: what is known now is written down
  local all; all="$(dns_nets_all "$@")"
  [ -z "$all" ] || printf '%s\n' "$all" >"$DIR/data/dns-nets"
}
# Why our own container's server did not come up → data/awg-new.log: the container's state and what awg-quick said (start.sh keeps it
# in the container: Docker keeps no log of it, and the file used to say only "running exit=0"; Ч4б.10)
own_log() {
  local q="$DIR/data/awg-quick.log"
  docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}} {{.State.Error}}' "$SRV_NAME" >"$DIR/data/awg-new.log" 2>&1
  docker cp "$SRV_NAME:/tmp/awg-quick.log" "$q" >/dev/null 2>&1 && cat "$q" >>"$DIR/data/awg-new.log" 2>/dev/null
  rm -f "$q"
}
own_why() { # the reason in it, one line: what the last command of awg-quick that said anything said — not its clean-up, not its notes, not
  # what it got over on the way ("Unknown device type" without the kernel module), not the box amneziawg-go draws
  local w; w="$(sed 1d "$DIR/data/awg-new.log" 2>/dev/null | awk '/^\[#\] ip link del/ {exit}
    /^\[!\]/ {w = c = ""; next}
    /^\[#\]/ {if (c != "") w = c; c = ""; next}
    /│|^┌|^└|^[[:space:]]*$/ {next}
    {c = c (c == "" ? "" : " ") $0}
    END {if (c != "") w = c; print substr(w, 1, 200)}')"
  # nothing from it: the container itself did not start — Docker's reason is at the end, after the name and the 64 digits of an endpoint
  echo "${w:-$(head -n 1 "$DIR/data/awg-new.log" 2>/dev/null | sed -E 's/.* on endpoint [^ ]+ \([0-9a-f]+\): //; s/ *$//' | cut -c1-200)}"
}
run_server_container() { # our own AmneziaWG container from the image $SRV_NAME, port $AWG_PORT; --guard: a new server
  local ip v6=() name="${SRV_AS:-$SRV_NAME}"        # SRV_AS — made beside the one that has the name (refresh_off_server)
  # a new server: the link, the router and the real guard file before the container is even made (app.linkup); a
  # failure leaves the closed placeholder guard — clients wait for the panel, never past the router
  if [ "${1:-}" = --guard ]; then
    router_up --guard || echo "The link to the router is not set up yet ($(last_line "$DIR/data/router.log")): the panel sets it up"
  fi
  # without --privileged: amneziawg-go listens to the internet, and a privileged container is one step from root on the host.
  # rp_filter=2 (1.27.0): replies to clients come in from the link while the container's own way out is its network — with
  # the strict check Direct before the panel stops after every restart of the container (router_e2e.py sees it)
  # a server another script made on the host may have IPv6 addresses, its own or its clients': Docker before 26 switches IPv6 off in a
  # container, awg-quick failed there on the address, and the move was put back (Ч4б.10). Only for such a server, and only where the
  # kernel has IPv6 at all — without it Docker refuses the setting and the container
  grep -E '^[[:space:]]*(Address|AllowedIPs)[[:space:]]*=.*:' "$SRV_DATA/awg0.conf" >/dev/null 2>&1 && [ -d "${AWGR_SYS_IPV6:-/proc/sys/net/ipv6}" ] \
    && v6=(--sysctl net.ipv6.conf.all.disable_ipv6=0)
  # SRV_POLICY / SRV_START (move_host): "no" until its move is done, not started while switched off in the panel.
  # One image for everything (1.27.0, stage 2.5): the image is the panel's — no entrypoint of its own (its command is the
  # panel), so the server's start script is named here, and no health check (the panel's is in docker-compose.yml; this
  # second layer keeps one out even if an image had it): without them the container would run the panel, not the server
  docker create --name "$name" --restart "${SRV_POLICY:-always}" --log-driver none \
      --entrypoint dumb-init --no-healthcheck \
      --cap-add=NET_ADMIN --cap-add=SYS_MODULE --device /dev/net/tun \
      -p "$AWG_PORT:$AWG_PORT/udp" -v /lib/modules:/lib/modules \
      -v "$SRV_DATA:/opt/amnezia/awg" \
      --sysctl net.ipv4.conf.all.src_valid_mark=1 --sysctl net.ipv4.conf.all.rp_filter=2 ${v6[@]+"${v6[@]}"} \
      "$SRV_NAME" /opt/amnezia/start.sh || return 1
  # joined to the router's link before its first start, by one Docker command and right away: start.sh finds its guard's
  # way at once, and an installer cut off here leaves a container "created, not started" for a moment, not for the
  # seconds of a Compose run — the panel doesn't touch it while the installer's mark is fresh (check F, F2-09). Where
  # the kernel has no macvlan the panel lays the link itself, and the guard stays closed until then
  if ip="$(link_input_ip)"; then
    docker network connect --ip "$ip" "$LINK_NET" "$name" \
      || echo "Could not join $name to the link $LINK_NET: the panel does it"
  fi
  # a server moved out of a container not made by the panel (move_app): the networks of its DNS service (AmneziaDNS) too —
  # its clients' configs name that address, and the router is not in that network
  local n
  for n in ${EXTRA_NETS[@]+"${EXTRA_NETS[@]}"}; do
    docker network connect "$n" "$name" || echo "Could not join $name to the network $n"
  done
  [ "${SRV_START:-1}" = 1 ] || return 0
  docker start "$name"
}
# What the new server takes the place of — the server on the host ("a new server instead"), an empty container — goes only now: no
# question about it is left, and the image and the module are there. It went right after the answer before: a cancel at the next question,
# a dropped SSH connection or an image that didn't come left every client with no VPN, and the same command took the empty server the
# panel had made meanwhile for the real one (Ч4б.09). A new server on the host is made by the panel at its first pass — there the old one
# goes right before the panel starts, below
replaced_gone() {
  [ -n "$BROKEN" ] || [ "${REPLACE_HOST:-0}" = 1 ] || return 0
  panel_pause
  retire_broken
  if [ "${REPLACE_HOST:-0}" = 1 ]; then retire_host_server; REPLACE_HOST=0; fi
}
# What the subnet of a new server must not touch — it was always 10.8.1.0/24, and a WireGuard server kept on it stayed stopped for good
# (Ч6.13): the subnets of a kept WireGuard server and SOCKS5 input, Docker's networks, this server's own addresses (not those of the
# panel's interfaces). app.initserver takes the first free one; a new server on the host gets its subnet from the panel the same way
taken_nets() {
  local f
  for f in "$WG_DATA/awgw0.conf" "$SOCKS_DATA/socks.conf"; do
    sed -n 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*\([0-9./]*\).*/\1/p' "$f" 2>/dev/null | head -1
  done
  docker network ls -q 2>/dev/null | xargs -r docker network inspect -f '{{range .IPAM.Config}}{{println .Subnet}}{{end}}' 2>/dev/null \
    | grep -E '^[0-9.]+/[0-9]+$'
  ip -o -4 addr show 2>/dev/null | awk '$2 !~ /^(awg0|awgw0|awgs0|awlink0|awgr[0-9]+)$/ {split($4, a, "/"); print a[1] "/32"}'
  return 0
}
[ "$INSTALL_AWG" = host ] || [ -n "$MOVE_FROM" ] || replaced_gone       # a move to the host sets it aside itself (move_server)
if [ "$INSTALL_AWG" = container ]; then
  step "Installing AmneziaWG into container $SRV_NAME"
  if [ "${SRV_FRESH:-0}" = 1 ] && [ -n "$(ls -A "$SRV_DATA" 2>/dev/null)" ]; then   # ask_install: files of before host mode
    _bak="$SRV_DATA.old-$(date +%Y%m%d-%H%M%S)"
    mv "$SRV_DATA" "$_bak" || die "Could not set $SRV_DATA aside"
    ok "The files of an earlier AmneziaWG container are set aside in $_bak"
  fi
  mkdir -p "$SRV_DATA"; chmod 700 "$DIR/awg-server" "$SRV_DATA"
  # a new install (AWG_OFF_NEW): made switched off, the way the panel's switch keeps it (stage 2.5, part 3b) — the record
  # first, before even the server's config (part 4b, Н34): a run again tells "a new server" from "a kept one" by that config,
  # and a cut between the config and the record made the same command again switch the new server on; from here on a cut
  # leaves it off (the next run and the panel find it so). Restart policy "no", not started, its guard closed
  # (system.CLOSED_GUARD: started by hand, it takes no client); switching on in the panel gives it "always" and starts it.
  # The panel closes its port with the gate at its first pass
  if [ "${AWG_OFF_NEW:-0}" = 1 ]; then
    awg_off_to_container "$SRV_NAME"
    SRV_POLICY=no; SRV_START=0
  fi
  mapfile -t _busy < <(taken_nets)
  docker run --rm --network none -v "$SRV_DATA:/out" "$IMAGE" \
      python3 -m app.initserver --out /out --port "$AWG_PORT" ${_busy[@]+"${_busy[@]/#/--busy=}"} >"$DIR/data/awg-init.log" 2>&1 \
    || { cat "$DIR/data/awg-init.log"; die "Failed to create the server config"; }
  docker tag "$ROUTER" "$SRV_NAME" >/dev/null 2>&1 || die "Failed to tag the AmneziaWG image"
  if docker ps -a --format '{{.Names}}' | grep -x "$SRV_NAME" >/dev/null; then
    # an old container that would not start may still hold client configs — keep it, just rename
    OLD="$SRV_NAME-old-$(date +%Y%m%d-%H%M%S)"
    docker stop "$SRV_NAME" >/dev/null 2>&1 || true
    docker update --restart no "$SRV_NAME" >/dev/null 2>&1 || true
    docker rename "$SRV_NAME" "$OLD" >/dev/null 2>&1 || die "Could not rename the old container $SRV_NAME"
    warn "The old container was kept as $OLD (stopped)"
  fi
  # the guard closed until the router answers (start.sh: no link — the clients wait): a kept config has clients, and they
  # must not go their own way past the router if the link isn't set up yet; app.linkup writes the real one
  [ -f "$SRV_DATA/awgr-guard-awg0.nft" ] || (umask 077; printf '# awgr-guard iface=awg0\n' >"$SRV_DATA/awgr-guard-awg0.nft")
  # a move out of an app container cut off after its rename (move_app) leaves it as $SRV_NAME-app-<time> and its server here
  # in $SRV_DATA — the same clients, who ask its AmneziaDNS (stage 2.3, part 5b stand: the same command again made ours
  # without that network)
  mapfile -t EXTRA_NETS < <(dns_nets_all)
  run_server_container --guard >"$DIR/data/awg-run.log" 2>&1 \
    || { cat "$DIR/data/awg-run.log"; die "Failed to start the AmneziaWG container"; }
  EXTRA_NETS=(); SRV_POLICY=always; SRV_START=1
  if [ "${AWG_OFF_NEW:-0}" = 1 ]; then
    docker container inspect "$SRV_NAME" >/dev/null 2>&1 \
      || { cat "$DIR/data/awg-run.log"; die "Failed to make the AmneziaWG container"; }
    (umask 077; printf '# awgr-guard iface=awg0 off=1\n' >"$SRV_DATA/awgr-guard-awg0.nft")   # app.linkup wrote the real one
    ok "AmneziaWG: container $SRV_NAME, switched off"
  else
    sleep 3
    docker ps --format '{{.Names}}' | grep -x "$SRV_NAME" >/dev/null \
      || { docker logs --tail 20 "$SRV_NAME" 2>&1; die "The AmneziaWG container did not start"; }
    if awg_up "$SRV_NAME"; then
      ok "AmneziaWG is running: container $SRV_NAME, UDP port $AWG_PORT"
    else
      own_log; warn "Container $SRV_NAME runs, but the AmneziaWG server in it did not come up: $(own_why)"
    fi
  fi
fi

# The server of an AmneziaWG container not made by the panel moves into the panel's own container (stage 2.3, part 5a; the
# owner 2026-12-05, "variant A"): the same key, port, masking, subnet and clients — client configs keep working, nothing new to
# hand out. Its files are copied out (docker cp), checked and written into $SRV_DATA by the panel's module (app.movehost own:
# awg0.conf without its hooks, the names, the key files); the old container is stopped, taken off the router's link (its
# address there is the input's) and kept under another name with no restart policy; ours is made the way a new one is —
# the guard file before its first start, the link, and the networks of its DNS service (AmneziaDNS: the clients' configs
# name that address; the panel then lets those queries out of our container itself). Up within 10 s — done; the old one's
# line in app-autostart.json goes (its name is ours now). Not up, or anything failing on the way: ours goes, $SRV_DATA comes
# back as it was, the old container gets its name and restart policy back and starts behind the closed port (app.leave
# --start: the panel's first guard opens it — started here plainly, it led its clients by its own NAT past the router until
# then). The panel is stopped for the move (it leads the container). What the app does with the moved server later is not
# checked here (the owner's notes, "not checked").
# A server moves without the commands of its config (PreUp, PostUp, PreDown, PostDown): where it goes, the panel brings its own NAT. Commands
# of the person's own there — a port forwarded to a computer at home, say — are named by app.movehost, and it is said where they stay (Ч6.30)
hooks_note() { # $1 the module's output, $2 where the old config is
  printf '%s\n' "$1" | grep -x 'own hooks' >/dev/null || return 0
  warn "Your own PostUp/PostDown commands didn't move: they stay in $2"
}
move_app() { # $1 container → 0 moved (AMN is $SRV_NAME), 1 nothing changed (the container runs as before)
  local c="$1" tmp out port pub pol="" old bak="" nets=() mark="$DIR/data/port-change.json" why=""
  # another container has the name of ours (a stopped one next to an old "amnezia-awg"): ours could not be made, and putting everything back
  # removed that one, with the keys inside it
  if [ "$c" != "$SRV_NAME" ] && docker container inspect "$SRV_NAME" >/dev/null 2>&1; then
    warn "A container named $SRV_NAME is there already: container $c stays as it is"; return 1
  fi
  tmp="$(mktemp -d)"; chmod 700 "$tmp"
  if ! docker cp "$c:/opt/amnezia/awg/." "$tmp/" >/dev/null 2>&1; then
    rm -rf "$tmp"; warn "Could not copy the server files out of $c: it stays as it is"; return 1
  fi
  # "own": a server on the host doesn't stand in the way (next to it, host → container stops it) — the check of a move to the
  # host refused here, and the app's container stayed as it was although the person chose to move it
  if ! out="$(own_session docker compose run --rm --no-deps -T -v "$tmp:/move:ro" awg-router python3 -m app.movehost check /move own 2>&1)"; then
    rm -rf "$tmp"; warn "$(echo "$out" | tail -n 1): container $c stays as it is"; return 1
  fi
  port="$(echo "$out" | sed -n 's/^port=\([0-9]*\).*/\1/p' | tail -1)"
  pub="$(docker port "$c" "$port/udp" 2>/dev/null | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p' | head -1)"
  if [ -z "$port" ] || [ "$pub" != "$port" ]; then
    rm -rf "$tmp"
    warn "Container $c publishes the server's UDP port $port as ${pub:-nothing}: the move keeps one port for both — it stays as it is"
    return 1
  fi
  mapfile -t nets < <(dns_nets_of "$c")
  # the running panel leads the container: stopped for the move; cut off in the middle, it comes back with the next boot and starts the
  # app's container again behind the gate (system.recover_renamed)
  panel_pause
  if [ -n "$(ls -A "$SRV_DATA" 2>/dev/null)" ]; then   # an own server's files left from earlier: set aside, not overwritten
    bak="$SRV_DATA.old-$(date +%Y%m%d-%H%M%S)"
    mv "$SRV_DATA" "$bak" || { rm -rf "$tmp"; warn "Could not set $SRV_DATA aside: container $c stays as it is"; return 1; }
  fi
  mkdir -p "$SRV_DATA"; chmod 700 "$DIR/awg-server" "$SRV_DATA"
  move_app_back() { # put everything back: $1 — the old container was "stopped" or "renamed" already → what to say of it
    # ours exists only after the rename — before it $SRV_NAME may be the old container itself (the app names it amnezia-awg2)
    [ "${1:-}" = renamed ] && docker rm -f "$SRV_NAME" >/dev/null 2>&1
    rm -rf "$SRV_DATA" "$tmp"
    [ -n "$bak" ] && mv "$bak" "$SRV_DATA"
    BACK="container $c stays as it is"
    [ -n "${1:-}" ] || return 0
    # asked, not taken for granted (Я13б.02). Neither its name nor the start came back — the mark stays, and the panel puts it right
    # (system.recover_renamed)
    if [ "$1" = renamed ] && ! docker rename "$old" "$c" >/dev/null 2>&1; then
      BACK="container $c is stopped and is named $old, its clients have no VPN: the panel tries to bring it back"
    else
      rm -f "$mark"
      if srv_back "$c" "$pol" led; then BACK="container $c runs again as before"; else BACK="container $c is back, but $BACK_DOWN"; fi
    fi
  }
  if ! out="$(own_session docker compose run --rm --no-deps -T -v "$tmp:/move:ro" -v "$SRV_DATA:/own" awg-router python3 -m app.movehost own /move /own 2>&1)"; then
    move_app_back; warn "$(echo "$out" | tail -n 1): $BACK"; return 1
  fi
  pol="$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$c" 2>/dev/null)"; pol="${pol:-no}"
  old="$c-app-$(date +%Y%m%d-%H%M%S)"
  # the mark of a cut move, the same as an update's: by it alone the panel brings the old container back. By its name it did so with one left by
  # a move long done — the server of that day, with the clients of then (Я13а.14)
  (umask 077; printf '{"old": "%s", "policy": {"Name": "%s"}}\n' "$old" "$pol" >"$mark"); sync "$mark" 2>/dev/null
  docker update --restart no "$c" >/dev/null 2>&1
  docker stop "$c" >/dev/null 2>&1                     # frees the UDP port
  docker network disconnect -f "$LINK_NET" "$c" >/dev/null 2>&1   # its address in the link is the input's
  if ! docker rename "$c" "$old" >/dev/null 2>&1; then
    move_app_back stopped; warn "Could not rename container $c: $BACK"; return 1
  fi
  docker tag "$ROUTER" "$SRV_NAME" >/dev/null 2>&1
  # the guard closed until the router answers (start.sh: no link — the clients wait); app.linkup writes the real one
  (umask 077; printf '# awgr-guard iface=awg0\n' >"$SRV_DATA/awgr-guard-awg0.nft")
  AWG_PORT="$port"
  EXTRA_NETS=(${nets[@]+"${nets[@]}"})
  run_server_container --guard >"$DIR/data/awg-run.log" 2>&1
  EXTRA_NETS=()
  if ! awg_up "$SRV_NAME"; then
    own_log; why="$(own_why)"
    move_app_back renamed
    warn "The server did not come up in the panel's container: $why (see $DIR/data/awg-run.log, $DIR/data/awg-new.log). Now $BACK"
    return 1
  fi
  # the old container's line in app-autostart.json: its name is our container's now
  python3 -c 'import json, os, sys
p, n = sys.argv[1:3]
try:
    d = json.load(open(p))
except Exception:
    sys.exit(0)
if isinstance(d, dict) and d.pop(n, None) is not None:
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)' "$DIR/data/app-autostart.json" "$c" 2>/dev/null
  rm -rf "$tmp"; rm -f "$mark"
  ok "The AmneziaWG server runs in the panel's container $SRV_NAME: UDP port $port, the same keys and clients — client configs stay the same"
  ok "The old container is kept stopped as $old — when everything works: docker rm $old"
  hooks_note "$out" "the config of container $old"
  AMN="$SRV_NAME"
  return 0
}
if [ "${APP_MOVE:-0}" = 1 ] && [ "$AWG_MODE" = container ] && [ -n "$AMN" ] && [ -z "$INSTALL_AWG" ]; then
  step "Moving the AmneziaWG server from container $AMN into the panel's container (clients reconnect within seconds)"
  move_app "$AMN" || true
fi

# Host mode → container mode (stage 2.3, part 6b, Н5; the owner 2026-12-09, variant C): the AmneziaWG server of the host moves
# into the panel's own container — its keys, port, masking, subnet and clients (the switched-off ones too), so client configs
# keep working; the reverse of move_server. Before, the container came up with the files left in $SRV_DATA from before host
# mode — the server of that day: the port and clients of then, a client removed on the host connecting again (part 6a, the
# test VPS: the host's port 27913, the container's 21892). The host's folder is copied (cp -a), checked and written into
# $SRV_DATA by the panel's module (app.movehost own: awg0.conf without the host's NAT hooks and SaveConfig, the names); the
# old $SRV_DATA is set aside (.old-<time>). The panel (it would start the host's server again) and then the service on the host
# stop first — the port is the same; the service stays enabled until the end, and ours is made the way a new one is (the
# guard file before its first start, the link) with restart policy "no": a reboot in the middle brings back the server on the
# host and never two servers on one port. Ours up within 10 s is the point of no return: the service is disabled, the host's
# folder is set aside (.moved-<time>: its keys stay there; awg-router reconfigure → "Move this server to the host" takes the
# server back with today's clients — left in place, the folder would be offered as "the server on the host", the server of the
# day of this move, and a move to the host would refuse), ours gets "always". Not up, its port taken by another program or
# anything failing on the way — everything back: ours goes (and the router and link this move made), $SRV_DATA as it was, the
# service on the host starts again, host mode (.env). The panel's rules of host mode leave the host after it (the block "The
# same switch" below: app.leave --host). The mark $HOST_MOVE_MARK: a move cut off is put right by the next run (above).
# Switched off in the panel (data/awg-off.json, host): it moves switched off — ours made but not started, its guard closed,
# the record names it; a port, subnet or masking waiting for switching on waits here too, as on a move to the host (Ч2а6.04).
move_host() { # → 0 moved (AMN is $SRV_NAME), 1 nothing changed (the server on the host as before, AWG_MODE=host)
  local d tmp out port new bak="" off=() made=0 rnew=0 aside why
  d="$(dirname "$HOSTCONF")"
  if docker container inspect "$SRV_NAME" >/dev/null 2>&1; then
    warn "A container named $SRV_NAME is there already: the AmneziaWG server stays on the host"; AWG_MODE=host
    sed -i 's/^AWG_MODE=.*/AWG_MODE=host/' "$ENV_FILE" 2>/dev/null; return 1
  fi
  tmp="$(mktemp -d)"; chmod 700 "$tmp"
  if ! cp -a "$d/." "$tmp/" 2>/dev/null; then
    rm -rf "$tmp"; warn "Could not copy $d: the AmneziaWG server stays on the host"; AWG_MODE=host
    sed -i 's/^AWG_MODE=.*/AWG_MODE=host/' "$ENV_FILE" 2>/dev/null; return 1
  fi
  if ! out="$(own_session docker compose run --rm --no-deps -T -v "$tmp:/move:ro" awg-router python3 -m app.movehost check /move own 2>&1)"; then
    rm -rf "$tmp"; warn "$(echo "$out" | tail -n 1): the AmneziaWG server stays on the host"; AWG_MODE=host
    sed -i 's/^AWG_MODE=.*/AWG_MODE=host/' "$ENV_FILE" 2>/dev/null; return 1
  fi
  [ "$(awg_off_mode)" = host ] && off=(--off)
  # the router and the link this move makes (app.linkup) go with it. "container": the SOCKS5 input of host mode is no router — taken for one, what
  # this move had made stayed, and the clean-up below then took the WireGuard service and the SOCKS5 input of the host away with it (Я13а.15)
  has_1270 "$DIR" container || rnew=1
  move_host_back() { # $1 why: everything as before the move
    [ "$made" = 1 ] && docker rm -f "$SRV_NAME" >/dev/null 2>&1
    [ "$rnew" = 1 ] && router_made_go
    rm -rf "$SRV_DATA"
    [ -n "$bak" ] && mv "$bak" "$SRV_DATA"
    [ ${#off[@]} = 0 ] && systemctl enable --now awg-quick@awg0 >/dev/null 2>&1
    sed -i 's/^AWG_MODE=.*/AWG_MODE=host/' "$ENV_FILE" 2>/dev/null; AWG_MODE=host
    rm -f "$HOST_MOVE_MARK"; rm -rf "$tmp"
    warn "$1: the AmneziaWG server stays on the host, and the panel keeps managing it there"
  }
  (umask 077; date +%s >"$HOST_MOVE_MARK"); sync "$HOST_MOVE_MARK" 2>/dev/null
  panel_pause                                            # it leads the server on the host: it would start it again
  # the server first: its clients never go out by its own NAT alone; left up by a stop that failed, it held its own port, and no move
  # was possible (Ш1.12)
  host_unit_off awg-quick@awg0 awg0 "$HOSTCONF" stop
  if [ -n "$(ls -A "$SRV_DATA" 2>/dev/null)" ]; then   # an own server's files of before host mode: set aside, not reused
    bak="$SRV_DATA.old-$(date +%Y%m%d-%H%M%S)"
    mv "$SRV_DATA" "$bak" || { bak=""; move_host_back "Could not set $SRV_DATA aside"; return 1; }
  fi
  mkdir -p "$SRV_DATA"; chmod 700 "$DIR/awg-server" "$SRV_DATA"
  if ! out="$(own_session docker compose run --rm --no-deps -T -v "$tmp:/move:ro" -v "$SRV_DATA:/own" awg-router python3 -m app.movehost own /move /own ${off[@]+"${off[@]}"} 2>&1)"; then
    move_host_back "$(echo "$out" | tail -n 1)"; return 1
  fi
  port="$(echo "$out" | sed -n 's/^port=\([0-9]*\).*/\1/p' | tail -1)"
  [ -n "$port" ] || { move_host_back "No UDP port in the server's config"; return 1; }
  # switched off, and its port was changed meanwhile: Docker publishes the one it last ran on, the panel moves it to the new one when it is
  # switched on (as for our own container that was here all the time). Nothing starts now, and the old port may be somebody else's by now
  new="$(echo "$out" | sed -n 's/^port=.* new=\([0-9]*\).*/\1/p' | tail -1)"
  if [ -z "$new" ] && udp_busy "$port"; then move_host_back "UDP port $port is taken by another program"; return 1; fi
  docker tag "$ROUTER" "$SRV_NAME" >/dev/null 2>&1
  # the guard closed until the router answers (start.sh: no link — the clients wait); app.linkup writes the real one
  (umask 077; printf '# awgr-guard iface=awg0\n' >"$SRV_DATA/awgr-guard-awg0.nft")
  AWG_PORT="$port"
  SRV_POLICY=no; SRV_START=1; [ ${#off[@]} = 0 ] || SRV_START=0
  mapfile -t EXTRA_NETS < <(dns_nets_all)               # it came from an app container once: its clients ask AmneziaDNS
  run_server_container --guard >"$DIR/data/awg-run.log" 2>&1
  EXTRA_NETS=(); SRV_POLICY=always; SRV_START=1
  docker container inspect "$SRV_NAME" >/dev/null 2>&1 && made=1
  if [ ${#off[@]} != 0 ]; then
    [ "$made" = 1 ] || { move_host_back "Could not make the container (see $DIR/data/awg-run.log)"; return 1; }
    # switched off: its guard closed as the panel keeps it (system.CLOSED_GUARD) — started by hand, it takes no client
    (umask 077; printf '# awgr-guard iface=awg0 off=1\n' >"$SRV_DATA/awgr-guard-awg0.nft")
  elif ! awg_up "$SRV_NAME"; then
    own_log; why="$(own_why)"
    move_host_back "The server did not come up in the panel's container: $why (see $DIR/data/awg-run.log, $DIR/data/awg-new.log)"
    return 1
  fi
  # the point of no return: the service no longer starts at boot, its folder set aside — then ours starts at boot
  systemctl disable awg-quick@awg0 >/dev/null 2>&1
  # where it goes is written down first: with the config there the move is done, whatever is on the host by the next run (recover_cut)
  aside="$d.moved-$(date +%Y%m%d-%H%M%S)"
  printf '%s\n' "$aside" >>"$HOST_MOVE_MARK"; sync "$HOST_MOVE_MARK" 2>/dev/null
  host_server_aside "$aside" || [ -f "$aside/$(basename "$HOSTCONF")" ] || { move_host_back "Could not set $d aside"; return 1; }
  if [ ${#off[@]} != 0 ]; then
    awg_off_to_container "$SRV_NAME" moved
  else
    docker update --restart always "$SRV_NAME" >/dev/null 2>&1
  fi
  rm -rf "$tmp"
  if [ ${#off[@]} != 0 ]; then
    ok "The AmneziaWG server is in the panel's container $SRV_NAME, switched off as in the panel: UDP port ${new:-$port}, the same keys and clients"
  else
    ok "The AmneziaWG server runs in the panel's container $SRV_NAME: UDP port $port, the same keys and clients — client configs stay the same"
  fi
  ok "Its files on the host are kept in $aside"
  hooks_note "$out" "$aside/$(basename "$HOSTCONF")"
  AMN="$SRV_NAME"; [ ${#off[@]} = 0 ] || AMN_STOPPED=off
  return 0
}
if [ "${HOST_MOVE:-0}" = 1 ] && [ "$AWG_MODE" = container ] && [ -z "$INSTALL_AWG" ]; then
  step "Moving the AmneziaWG server from the host into the panel's container (clients reconnect within seconds)"
  move_host || true
fi

# An update, container mode: the router on the new image (made with the link on an update from 1.26.0), the AmneziaWG
# container joined to the link. An existing container gets no guard file here: the panel's first pass moves it to the
# router (rules in the router → the guard → the clients' traffic to the router), so if the new panel doesn't start and
# the old one is started again, the AmneziaWG container still runs the old way and not into a router without rules.
if [ "$AWG_MODE" = container ] && [ -z "$INSTALL_AWG" ] && [ -n "$AMN" ] && [ -z "$MOVE_FROM" ]; then
  step "The router of AmneziaWG clients ($ROUTER)"
  # switched off in the panel: the router alone — the panel joins the container to it when AmneziaWG is switched on
  _in=(--input "$AMN"); [ "${AMN_STOPPED:-}" = off ] && _in=()
  if router_up --refresh ${_in[@]+"${_in[@]}"}; then ok "Done"
  else warn "Could not set up the router ($(last_line "$DIR/data/router.log")): the panel sets it up when it starts"; fi
fi

# An update brings a new image of our own AmneziaWG container as well: before 1.22.0 it stayed on the image of
# the day it was installed. Keys, clients and the port live in $SRV_DATA, so the container is created again with
# them: clients reconnect within seconds, their configs stay the same. If the new one doesn't come up, the old
# one is started again. The AmneziaVPN app's container (not ours) is never touched.
# Our own container switched off in the panel — every new install is, until a person switches it on — made again all the same: not started,
# with no restart policy, its guard closed as it is, the way a new install makes one. Before, it kept the image of the day it was switched
# off, and switched on later, an open port ran the previous release's server without a word (Ч6.26; the owner 2026-12-16). Nothing runs, so
# the new one is made beside it and takes its name at once: the panel that is still at work never finds the server gone. The port is
# the one Docker publishes now, not the config's: one changed while it is off is only in the config yet, and switching on makes the
# container again with it (system.awg_switch_on_container)
refresh_off_server() { # $1 the container, $2 the image it is on
  local port prev next ok=0
  port="$(docker inspect -f '{{range $p, $c := .HostConfig.PortBindings}}{{$p}} {{end}}' "$1" 2>/dev/null | sed -n 's,^\([0-9][0-9]*\)/udp $,\1,p')"
  [ -n "$port" ] || { warn "No UDP port of container $1 found: it keeps its old image"; return 0; }
  step "Updating the AmneziaWG container $1 (switched off, it stays so)"
  prev="$1-prev-$(date +%Y%m%d-%H%M%S)"; next="$1-next-$(date +%Y%m%d-%H%M%S)"
  AWG_PORT="$port"; SRV_AS="$next"; SRV_POLICY=no; SRV_START=0
  mapfile -t EXTRA_NETS < <(dns_nets_all "$1")
  if run_server_container >"$DIR/data/awg-run.log" 2>&1; then
    # cut off between the two names, the panel gives the old one its name back by this mark (system.recover_renamed)
    (umask 077; printf '{"old": "%s"}\n' "$prev" >"$DIR/data/port-change.json"); sync "$DIR/data/port-change.json" 2>/dev/null
    if docker rename "$1" "$prev" >/dev/null 2>&1; then
      if docker rename "$next" "$1" >/dev/null 2>&1; then ok=1; else docker rename "$prev" "$1" >/dev/null 2>&1; fi
    fi
    rm -f "$DIR/data/port-change.json"
  fi
  SRV_AS=""; SRV_POLICY=always; SRV_START=1; EXTRA_NETS=()
  if [ "$ok" = 1 ]; then
    docker rm -f "$prev" >/dev/null 2>&1
    [ -n "$2" ] && docker image rm "$2" >/dev/null 2>&1
    ok "Container $1 is made from the new image, switched off as before"
  else
    docker rm -f "$next" >/dev/null 2>&1
    warn "Could not make container $1 again (see $DIR/data/awg-run.log): it stays switched off on the old image"
  fi
}
refresh_own_server() {
  [ "$AWG_MODE" = container ] && [ -z "$INSTALL_AWG" ] && [ -n "$AMN" ] || return 0
  our_container "$AMN" || return 0
  local old_img new_img prev port i was=1
  for i in $(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E "^$SRV_NAME-next-[0-9]{8}-[0-9]{6}\$"); do
    docker rm -f "$i" >/dev/null 2>&1         # refresh_off_server cut off before the new one had its name
  done
  # stopped by a docker command: made again, it would be "created, not started", which the panel starts. It gets the new image at an
  # update while it runs
  if [ "${AMN_STOPPED:-}" = hand ]; then
    ok "The AmneziaWG container $AMN keeps its image while it is stopped: the next update while it runs brings the new one"
    return 0
  fi
  docker tag "$ROUTER" "$SRV_NAME" >/dev/null 2>&1 || { warn "Could not tag the new AmneziaWG image: the server keeps the old one"; return 0; }
  old_img="$(docker inspect -f '{{.Image}}' "$AMN" 2>/dev/null)"
  new_img="$(docker image inspect -f '{{.Id}}' "$SRV_NAME" 2>/dev/null)"
  [ -n "$new_img" ] && [ "$old_img" != "$new_img" ] || return 0
  if [ "${AMN_STOPPED:-}" = off ]; then refresh_off_server "$AMN" "$old_img"; return 0; fi
  port="$(saved_port)"
  [ -n "$port" ] || { warn "No ListenPort in $SRV_DATA/awg0.conf: the AmneziaWG container keeps its old image"; return 0; }
  step "Updating the AmneziaWG container $AMN (clients reconnect within seconds)"
  awg_up "$AMN" 3 || was=0                  # a server that lay before this update too is not one that "runs again" after it (Я8а.20)
  prev="$AMN-prev-$(date +%Y%m%d-%H%M%S)"
  # the same mark as a port change in the panel (system.recover_renamed): cut off between the stop and the rename,
  # the container is left stopped under its usual name with no restart policy, and the panel brings it back by the mark
  (umask 077; printf '{"old": "%s"}\n' "$prev" >"$DIR/data/port-change.json"); sync "$DIR/data/port-change.json" 2>/dev/null
  docker update --restart no "$AMN" >/dev/null 2>&1
  docker stop "$AMN" >/dev/null 2>&1
  if ! docker rename "$AMN" "$prev" >/dev/null 2>&1; then
    docker update --restart always "$AMN" >/dev/null 2>&1; docker start "$AMN" >/dev/null 2>&1
    rm -f "$DIR/data/port-change.json"
    warn "Could not rename the AmneziaWG container: it keeps the old image"; return 0
  fi
  AWG_PORT="$port"
  # a server moved out of an app container keeps AmneziaDNS: its networks, and those of the app's container still kept (a
  # move cut off between making ours and joining it got none — healed here)
  mapfile -t EXTRA_NETS < <(dns_nets_all "$prev")
  run_server_container >"$DIR/data/awg-run.log" 2>&1; i=$?
  EXTRA_NETS=()
  if [ "$i" = 0 ] && awg_up "$SRV_NAME"; then
    rm -f "$DIR/data/port-change.json"
    docker rm -f "$prev" >/dev/null 2>&1
    # without -f: an image something still uses stays (since 1.27.0 the previous one is the panel's too — it goes at the end)
    [ -n "$old_img" ] && docker image rm "$old_img" >/dev/null 2>&1
    ok "AmneziaWG runs on the new image: container $SRV_NAME, UDP port $AWG_PORT"
  else
    own_log
    docker rm -f "$SRV_NAME" >/dev/null 2>&1
    docker rename "$prev" "$SRV_NAME" >/dev/null 2>&1
    docker update --restart always "$SRV_NAME" >/dev/null 2>&1
    docker start "$SRV_NAME" >/dev/null 2>&1
    rm -f "$DIR/data/port-change.json"
    if awg_up "$SRV_NAME"; then
      warn "The new AmneziaWG container did not come up (see $DIR/data/awg-new.log): the old one is running again"
    elif [ "$was" = 0 ]; then
      warn "The AmneziaWG server did not work before this update either, and its clients have no VPN: $(own_why) (see $DIR/data/awg-new.log)"
    else
      warn "The new AmneziaWG container did not come up, and neither does the old one — no VPN for its clients: $(own_why) (see $DIR/data/awg-new.log)"
    fi
  fi
}
refresh_own_server
# A move cut off between making our container and joining it to the AmneziaDNS network (move_app; the panel then starts the
# made one by itself — system.recover_renamed): it joins here, at any run of the installer, live — no restart, the clients
# don't notice (stage 2.3, part 5b stand: until then the moved clients' names didn't resolve)
heal_dns_nets() {
  [ "$AWG_MODE" = container ] && [ -n "$AMN" ] && our_container "$AMN" || return 0
  local n have
  have=" $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$AMN" 2>/dev/null) "
  for n in $(dns_nets_all); do
    case "$have" in *" $n "*) continue ;; esac
    docker network connect "$n" "$AMN" >/dev/null 2>&1 && ok "Container $AMN joined network $n (the DNS of its clients)"
  done
  dns_nets_note "$AMN"
  return 0
}
heal_dns_nets

# Moves the container's server to the host with the same files: keys, port, obfuscation and clients stay,
# so client configs keep working. The container is only stopped and renamed; any failure puts it back.
move_server() { # $1 container → 0 moved, 1 nothing changed
  local c="$1" tmp pol old out
  tmp="$(mktemp -d)"; chmod 700 "$tmp"
  mover() { own_session docker compose run --rm --no-deps -T -v "$tmp:/move:ro" awg-router python3 -m app.movehost "$@" 2>&1; }
  if ! docker cp "$c:/opt/amnezia/awg/." "$tmp/" >/dev/null 2>&1; then
    rm -rf "$tmp"; warn "Could not copy the server files out of $c"; return 1
  fi
  # the module's answer is its last line: Compose prints lines about the container it makes for "run" before it (stage 2.3,
  # part 6c2: "Server in amnezia-awg2:  Container awg-router-awg-router-run-… Creating" on the test VPS)
  # "own": a server on the host is no hindrance — it is set aside below (REPLACE_HOST)
  local own=(); [ "${REPLACE_HOST:-0}" = 1 ] && own=(own)
  if ! out="$(mover check /move ${own[@]+"${own[@]}"})"; then rm -rf "$tmp"; warn "$(echo "$out" | tail -n 1)"; return 1; fi
  ok "Server in $c: $(echo "$out" | tail -n 1)"
  panel_pause                                       # the running panel manages the container
  pol="$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$c" 2>/dev/null)"; pol="${pol:-always}"
  old="$c-moved-$(date +%Y%m%d-%H%M%S)"
  # a move of the host's server into this container, cut off and finished by this run: its mark has done its part. Left, a cut here made the
  # next run take the server on the host for an empty one, set it aside and make a new one (Ш1.09)
  rm -f "${HOST_MOVE_MARK:-}"
  # cut off from here on, the next run puts it right (recover_move): which container, with what restart policy
  [ -f "${MODE_FROM:-}" ] && printf '%s %s\n' "$c" "$pol" >>"$MODE_FROM" && sync "$MODE_FROM" 2>/dev/null
  if [ "${REPLACE_HOST:-0}" = 1 ]; then
    local aside on=off; aside="$(dirname "$HOSTCONF").removed-$(date +%Y%m%d-%H%M%S)"
    systemctl is-enabled --quiet awg-quick@awg0 2>/dev/null && on=on
    printf 'aside %s %s\n' "$aside" "$on" >>"$MODE_FROM"; sync "$MODE_FROM" 2>/dev/null
    retire_host_server "$aside"; REPLACE_HOST=0
  fi
  dns_nets_note "$c"                                # back in a container one day, its clients still ask its AmneziaDNS
  docker update --restart no "$c" >/dev/null 2>&1
  docker stop "$c" >/dev/null 2>&1                  # frees the UDP port
  if ! docker rename "$c" "$old" >/dev/null 2>&1; then
    rm -rf "$tmp"; warn "Could not rename container $c"
    srv_back "$c" "$pol" || warn "Container $c is back, but $BACK_DOWN"
    host_server_back; return 1
  fi
  # switched off in the panel: on the host too (the switch holds there) — its service is installed, not started; the
  # port, subnet or masking changed while it was off move with it and wait for switching on as before (Ч2а6.04)
  local off=(); [ "${AMN_STOPPED:-}" = off ] && off=(--off)
  if out="$(mover install /move ${off[@]+"${off[@]}"})"; then
    rm -rf "$tmp"
    if [ "${AMN_STOPPED:-}" = off ]; then
      ok "AmneziaWG is on the host, switched off as in the panel: $(echo "$out" | tail -n 1); client configs stay the same"
    else
      ok "AmneziaWG runs on the host: $(echo "$out" | tail -n 1); client configs stay the same"
    fi
    ok "The old container is kept stopped as $old — when everything works: docker rm $old"
    hooks_note "$out" "the config of container $old"
    # Docker no longer stands in front of the port: ufw (when it is on) must let it in, as on a new install and for the
    # panel's own server on the host (system.open_firewall_udp). Before, the line below only asked for it — a switched-off
    # app container moved to the host and switched on kept every client out (stage 2.3, part 5b stand)
    local p; p="$(echo "$out" | sed -n 's/.*port=\([0-9][0-9]*\).*/\1/p' | tail -1)"
    if [ -n "$p" ] && command -v ufw >/dev/null && ufw status 2>/dev/null | grep "Status: active" >/dev/null; then
      ufw_allow "$p/udp" && ok "Firewall: UDP $p allowed"
    fi
    warn "If this server has its own firewall, allow the AmneziaWG UDP port there"
    return 0
  fi
  warn "$(echo "$out" | tail -n 1)"
  mover undo >/dev/null 2>&1
  rm -rf "$tmp"
  if ! docker rename "$old" "$c" >/dev/null 2>&1; then
    warn "Container $c is stopped and is named $old, its clients have no VPN. To run it: docker rename $old $c && docker start $c"
  elif ! srv_back "$c" "$pol"; then warn "Container $c is back, but $BACK_DOWN"; fi
  host_server_back; return 1
}
# The WireGuard server kept from host mode was given a subnet next to the host's AmneziaWG server; the container the panel
# leads now may have that very subnet (check Ts, the tocont-host stand: an app-like container on 10.8.2.0/24). The panel then
# keeps WireGuard stopped and says so; here the person learns it at once and where to change it.
wg_subnet_clash() {
  local wg awg c="${AMN:-}"
  wg="$(sed -n 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*\([0-9./]*\).*/\1/p' "$WG_DATA/awgw0.conf" 2>/dev/null | head -1)"
  [ -n "$wg" ] && [ -n "$c" ] || return 0
  if our_container "$c"; then
    awg="$(sed -n 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*\([0-9./]*\).*/\1/p' "$SRV_DATA/awg0.conf" 2>/dev/null | head -1)"
  else
    awg="$(docker exec "$c" sh -c 'cat /opt/amnezia/awg/awg0.conf 2>/dev/null || cat /opt/amnezia/awg/*.conf' 2>/dev/null \
      | sed -n 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*\([0-9./]*\).*/\1/p' | head -1)"
  fi
  [ -n "$awg" ] || return 0
  python3 -c 'import ipaddress, sys
a, b = (ipaddress.ip_network(x, strict=False) for x in sys.argv[1:3])
sys.exit(0 if a.overlaps(b) else 1)' "$wg" "$awg" 2>/dev/null || return 0
  warn "The WireGuard subnet $wg overlaps the AmneziaWG subnet $awg of container $c: WireGuard stays stopped until one of the subnets changes in the panel"
}

if [ -n "$MOVE_FROM" ]; then
  step "Moving AmneziaWG from container $MOVE_FROM to the host"
  if ! move_server "$MOVE_FROM"; then
    if [ "${PREV_AWG_MODE:-}" = host ] && [ -f "$HOSTCONF" ]; then      # it was to replace the host's server, which the panel leads
      warn "The server stays in container $MOVE_FROM, and the panel manages the one on the host as before"
    else
      warn "The server stays in container $MOVE_FROM, and the panel keeps managing it"
      AWG_MODE=container
      sed -i 's/^AWG_MODE=.*/AWG_MODE=container/' "$ENV_FILE"
      router_up --input "$MOVE_FROM" || warn "Could not set up the router ($(last_line "$DIR/data/router.log")): the panel sets it up when it starts"
    fi
    rm -f "$MODE_FROM"     # nothing has moved: the mode before this run again
  fi
fi

# Host mode (a move to the host, --reconfigure): the router of container mode is no use any more, and the panel won't look
# after the AmneziaWG container it was the input of — that one runs as without the panel (app.leave --free), the router goes.
# Whatever of it is left: the WireGuard container alone (an earlier move cut off, a clean-up by hand) kept its port, and the
# WireGuard service of host mode never came up (check Ts, Ts3-02) — has_1270 sees it as the other two checks do
if [ "$AWG_MODE" = host ] && has_1270 "$DIR" container; then
  step "Removing the router of the container mode"
  panel_pause                                           # the running panel would make it again
  own_session docker compose run --rm --no-deps -T ${PANEL_DIRS[@]+"${PANEL_DIRS[@]}"} awg-router python3 -m app.leave --free >>"$DIR/data/router.log" 2>&1 \
    || warn "The AmneziaWG container could not be taken off the router ($(last_line "$DIR/data/router.log"))"
  # a container not made by the panel left as it is: in host mode the panel never starts it, so Docker starts it again
  # after a reboot (its own restart policy back, as on uninstall; check F, F2-08)
  app_autostart_back "$DIR"
  # our own container kept stopped after a move: started by hand, it must not set up a guard with no router behind it
  rm -f "$SRV_DATA"/awgr-guard-*.nft "$SRV_DATA"/awgr-guard6-*.nft 2>/dev/null
  router_down
  ok "Done"
fi
# Container mode after host mode (--reconfigure, "This container"): the WireGuard server of host mode is a service on the
# host that only the panel in host mode looks after. Left, it kept its clients next to the panel in container mode — none
# of its rules, limits or the switch reached them — and its port kept the WireGuard container from starting. It goes; its
# keys and clients stay in $WG_DATA, and the panel makes its container from them: the same server, client configs work.
if [ "$AWG_MODE" = container ] && [ -f "${WG_UNIT_FILE:-/etc/systemd/system/awg-router-wg.service}" ]; then
  step "Removing the WireGuard service of the host mode (its keys stay)"
  panel_pause                                           # the running panel of host mode would make it again
  wg_host_down && ok "Done"
fi
# The same switch, the AmneziaWG server on the host (stage 2.3, part 5a; the owner 2026-12-09: "always stop it"): only the
# panel of host mode looked after it, and left it kept its clients on that panel's frozen rules — no limits, no switch,
# and after a reboot on the rules before the panel: clients with exits went straight out (since 1.26.0). It stops and doesn't
# start at boot; its keys and clients stay in its folder (reconfigure → "The AmneziaWG server on the host" brings it back);
# the panel's rules, exit tunnels and queues leave the host. Only after host mode: a server on the host the panel never led
# is not its business. app.leave --host stops it first, then takes the rules off (the other way round its clients would go
# out by its own NAT for a moment). Without the panel image the shell stops it at least.
# After a move of the host's server into our container (move_host) or a new server in place of it (retire_host_server) the
# folder is set aside — the server on the host stopped already, the panel's rules and exit tunnels must still leave the host
# (before part 6b this block didn't run then: the exit tunnels of host mode kept knocking at the exits' servers next to the
# router's with the same keys until a reboot)
if [ "$AWG_MODE" = container ] && [ "${PREV_AWG_MODE:-}" = host ]; then
  if [ -f "$HOSTCONF" ]; then
    step "Stopping the AmneziaWG server on the host (its keys and clients stay in $(dirname "$HOSTCONF"))"
  else
    step "Taking the panel's rules of host mode off the host"
  fi
  panel_pause                                           # the running panel of host mode would start it again
  # the SOCKS5 input of host mode (stage 2.4, part 3c2) first, by the shell: its open port leads nowhere without the panel of
  # host mode, and its container with the cable's end in it would not do for container mode (the panel makes it again from
  # the same folder: the same users and port). app.leave --host takes the rest of it (its subnet's NAT) and checks again
  socks_down
  echo "--- $(date -u '+%F %T') app.leave --host" >>"$DIR/data/router.log"
  if own_session docker compose run --rm --no-deps -T ${PANEL_DIRS[@]+"${PANEL_DIRS[@]}"} awg-router python3 -m app.leave --host >"$DIR/data/leave.out" 2>&1; then
    sed 's/^/  /' "$DIR/data/leave.out"; ok "Done"
  else
    sed 's/^/  /' "$DIR/data/leave.out"
    host_unit_off awg-quick@awg0 awg0 "$HOSTCONF" || rm -f /etc/systemd/system/multi-user.target.wants/awg-quick@awg0.service
    exits_down
    warn "The panel's rules may be left on the host until a reboot: the server itself is stopped"
  fi
  cat "$DIR/data/leave.out" >>"$DIR/data/router.log" 2>/dev/null; rm -f "$DIR/data/leave.out"
  wg_subnet_clash
fi

# ------------------------------------------------------------------ port 80
# Let's Encrypt validates the panel address on port 80. If a web server already holds it, the
# panel can add its own small file there that serves only the validation for the panel address.
panel_cli() { own_session docker compose run --rm --no-deps -T awg-router python3 -m app.webfront "$@" 2>>"$DIR/data/up.log"; }
if [ "$SET_DOMAIN" = 1 ]; then
  panel_cli domain "$PANEL_DOMAIN" >/dev/null || warn "Could not save the panel domain"
fi
if [ "$ACCESS" = public ] && port_busy 80; then
  step "Port 80"
  out="$(panel_cli check "$TLS_HOST")"; rc=$?
  case "$rc" in
    3) ok "$(echo "$out" | head -1)" ;;
    0) echo "$out" | sed 's/^/  /'
       ans="${AWGR_WEB:-}"
       if [ -z "$ans" ]; then
         if have_tty; then ask "Add it automatically? [Y/n]: " Y; ans="$REPLY"; else ans=n; fi
       fi
       if [[ "$ans" =~ ^[Yy] ]]; then
         res="$(panel_cli add "$TLS_HOST")" && ok "$res" \
           || warn "$res — the panel uses a temporary certificate; add the text above by hand"
       else
         warn "Not added: until then the panel uses a temporary certificate (the browser will warn)"
       fi ;;
    2) echo "$out" | sed 's/^/  /'
       warn "Until then the panel uses a temporary certificate (the browser will warn)" ;;
    *) [ -n "$out" ] && echo "$out" | sed 's/^/  /' ;;
  esac
fi

# ------------------------------------------------------------------ start
step "Starting"
# A new server on the host: the panel makes it at its first pass, on this port, once (system.init_port). The one it replaces goes here
if [ "${INSTALL_AWG:-}" = host ]; then
  panel_pause                                # the running panel would make one on the port of an earlier install
  replaced_gone
  printf 'want %s\n' "$AWG_INIT_PORT" >"$DIR/data/init-server"
fi
rm -f "$DIR/data/status.json"
up_leftovers() { # the panel's containers an "up" cut off midway left under Compose's temporary name
  local c
  for c in $(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E "^[0-9a-f]{12}_$NAME\$"); do docker rm -f "$c" >/dev/null 2>&1; done
}
# Compose makes the new container beside (<12 hex digits>_awg-router), stops and removes the previous one, then renames the new one and starts it. Cut off
# in between — a power loss, Ctrl+C —, both stay, and the next "up" stumbled over them: "the name is already in use", then a panel made but not
# started and five minutes of waiting for it; the third try worked (Я8а.17). And for these seconds the previous panel gets the policy it has in every
# other step that stops it (panel_pause): after a power loss it is back with the boot. Its own comes back with the new container
up_leftovers
docker update --restart always "$NAME" >/dev/null 2>&1
UP=1
docker compose up -d --no-build --force-recreate >"$DIR/data/up.log" 2>&1 || { cat "$DIR/data/up.log"; UP=0; up_leftovers; }
# A move of a server and a switch of the mode are through only now (recover_cut): with the marks gone before, a boot in between brought
# the previous panel back with nothing to tell it where the server is
[ "$UP" = 0 ] || { PANEL_PAUSED=0; rm -f "${HOST_MOVE_MARK:-}" "${MODE_FROM:-}"; }
# not even started — nothing to wait for: the previous panel is put back below, as for one that doesn't answer (Я8а.16)
[ "$UP" = 0 ] || echo "  Waiting for start-up and the certificate (up to 5 minutes)…"
for _ in $(seq 1 "$((UP * 300))"); do
  [ -f "$DIR/data/status.json" ] && break
  sleep 1
done
if [ ! -f "$DIR/data/status.json" ]; then
  [ "${UP:-1}" = 0 ] || docker logs --tail 30 "$NAME"
  # an update whose new panel doesn't start: the previous image is still here (untagged) — put it back and start it,
  # so the server isn't left without a panel until someone fixes it by hand
  if [ -n "$OLD_IMAGE_ID" ] && [ "$OLD_IMAGE_ID" != "$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null)" ]; then
    # a previous panel before 1.27.0 knows nothing of the router: everything goes back into the AmneziaWG container first,
    # as on a rollback (the new panel may have moved it already), and the router, its network, volume, mark and image go
    # — left, they stood next to the older panel, which never looks after them (check F, F2-07). The same for the WireGuard
    # server the new panel may have made: its container, or in host mode its service on the host, would run next to the
    # older panel with its own NAT (stage 2.2, part 3c)
    if [ "$(old_panel_router)" = no ] && has_1270 "$DIR"; then
      panel_pause; PANEL_PAUSED=0          # it didn't start: `die` below doesn't start it again
      echo "--- $(date -u '+%F %T') app.leave (the new panel did not start)" >>"$DIR/data/router.log"
      left=0
      for _ in 1 2; do                     # once more: it may have died of the memory that ran out (as the uninstall does, Ч4а.09)
        { flock -w 30 8 2>/dev/null; own_session docker compose run --rm --no-deps -T ${PANEL_DIRS[@]+"${PANEL_DIRS[@]}"} awg-router python3 -m app.leave \
            >>"$DIR/data/router.log" 2>&1; } 8>>"$DIR/data/autostart.lock" && { left=1; break; }
      done
      # not even then (a broken image fails every time): the shell takes it off itself — before, the router stayed, and the clients of the
      # exits had no connection until the next update, while the older panel said its exits work (Щ3.05)
      if [ "$left" = 1 ]; then
        router_down
      elif guard_down "$OLD_IMAGE_ID"; then
        echo "--- the guard is taken off without the panel" >>"$DIR/data/router.log"
        router_down
        [ -z "$GUARD_OWN" ] || docker restart -t 3 "$GUARD_OWN" >/dev/null 2>&1
      else
        warn "Could not move the routing back into the AmneziaWG container ($(last_line "$DIR/data/router.log")): run the update again"
        # the WireGuard service of host mode goes all the same: the shell needs no panel for it, and the older panel never
        # looks after it — left, it kept its clients and its own NAT next to the older panel, past its exits and Block,
        # after a reboot too (check Ts, Ts3-01: the keys and clients of WireGuard outlive a rollback, so it has clients).
        # The SOCKS5 input the same (stage 2.4, part 3c): the older panel never looks after it, and its open port would
        # take logins that lead nowhere. And what the exits have on the host (Щ3.02), before wg_host_down: that one
        # takes the panel's wg away, and exits_down looks for the tunnels of reverse exits with it
        socks_down
        exits_down
        wg_host_down
      fi
    fi
    if docker tag "$OLD_IMAGE_ID" "$IMAGE" >/dev/null 2>&1; then
      warn "The new panel did not start: the previous one is started again"
      docker compose up -d --no-build --force-recreate >>"$DIR/data/up.log" 2>&1 || true
    fi
  fi
  if [ "${UP:-1}" = 0 ]; then
    # whatever panel is left runs (the same version again, Ctrl+C: stopped, still there) and has its own policy back — stopped for a move of the
    # servers, not before that is through
    [ "${PANEL_PAUSED:-0}" = 1 ] || docker update --restart unless-stopped "$NAME" >/dev/null 2>&1
    docker start "$NAME" >/dev/null 2>&1
    die "Failed to start"
  fi
  die "The panel did not start"
fi
# The previous panel image is not used any more: each update would otherwise leave ~130 MB behind. Since 1.27.0 it is the
# image of the router and of every input too (one image for everything, stage 2.5): the router and our own AmneziaWG
# container were made again above and the panel just now, the WireGuard and SOCKS5 inputs the new panel makes again itself
# ("a new image — made again": their clients reconnect once). Up to a minute is given for it; an input still on the old image
# then — switched off (stopped for good: the panel makes it from the new image when it is switched on; its keys, users, port
# and subnet stay in its folder) or not made again yet — goes by its Id: a container the panel made again in the meantime has
# the same name and stays. Before, the inputs held the old image on every update. An own AmneziaWG container stopped by a docker
# command keeps its image (never made again while it is stopped — AMN_STOPPED=hand), and so does Docker then: no -f, an image goes
# only when nothing uses it.
old_inputs() { # the WireGuard and SOCKS5 inputs still on the old image: "<Id> <running>" per line
  local c v
  for c in awg-router-wg awg-router-socks; do
    v="$(docker container inspect -f '{{.Id}} {{.Image}} {{.State.Running}}' "$c" 2>/dev/null)" || continue
    set -- $v
    [ "${2:-}" = "$OLD_IMAGE_ID" ] && echo "$1 ${3:-}"
  done
  return 0
}
old_image_gone() {
  local i id
  if [ -n "$OLD_IMAGE_ID" ] && [ "$OLD_IMAGE_ID" != "$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null)" ]; then
    for i in $(seq 1 60); do
      case "$(old_inputs)" in *" true"*) sleep 1 ;; *) break ;; esac
    done
    for id in $(old_inputs | cut -d' ' -f1); do docker rm -f "$id" >/dev/null 2>&1; done
  fi
  listed_images_gone        # OLD_IMAGE_ID is there, and whatever a cut-off run before this one left
  return 0
}
old_image_gone

# ------------------------------------------------------------------ the WireGuard server (1.27.0, Р24)
# Made by the panel at its first start (С21): its port is known only then — the installer waits for its config a little and
# says it, with the firewall line; the AmneziaWG port and where both change come with it on a new install.
wg_port() { sed -n 's/^[[:space:]]*ListenPort[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$WG_DATA/awgw0.conf" 2>/dev/null | head -1; }
wg_switched_off() {
  python3 -c 'import json, sys
try:
    w = (json.load(open(sys.argv[1])).get("settings") or {}).get("wg") or {}
except Exception:
    sys.exit(1)
sys.exit(0 if isinstance(w, dict) and w.get("on") is False else 1)' "$DIR/data/state.json" 2>/dev/null
}
wg_runs() { # is the WireGuard server up: its service in host mode, its container otherwise
  if [ "${AWG_MODE:-}" = host ]; then systemctl is-active --quiet awg-router-wg 2>/dev/null
  else [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ]; fi
}
wg_summary() {
  local p i had="$1"
  if wg_switched_off; then
    [ "${NEW_INSTALL:-0}" = 1 ] || ok "WireGuard: switched off in the panel"     # a new install: new_install_summary says it
    return 0
  fi
  for i in $(seq 1 30); do
    p="$(wg_port)"
    [ -n "$p" ] && wg_runs && break
    sleep 1
  done
  if [ -z "$p" ]; then
    warn "WireGuard: the panel is still setting it up"
    return 0
  fi
  if ! wg_runs; then          # its port taken, its subnet on another server's: "✓ WireGuard server" stood here all the same (Ч6.32)
    warn "WireGuard server: not running yet ($WG_WHERE, UDP port $p) — the panel's events say why"
  elif [ "$had" = 1 ]; then ok "WireGuard server: $WG_WHERE, UDP port $p"
  else ok "WireGuard (new): $WG_WHERE, UDP port $p — on"; fi
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep "Status: active" >/dev/null; then
    ufw_allow "$p/udp" && ok "Firewall: UDP $p allowed"
  fi
  return 0
}
# A new install (stage 2.5, part 3b): what is switched off, in one line — no port of a protocol that is off. A server kept
# with its keys and clients is not in it: its own line says where it runs
new_install_summary() {
  local off=() s
  [ "${NEW_INSTALL:-0}" = 1 ] || return 0
  [ "${AWG_OFF_NEW:-0}" = 1 ] && off+=(AmneziaWG)
  wg_switched_off && off+=(WireGuard)
  off+=(SOCKS5)
  s="$(printf '%s, ' "${off[@]}")"
  ok "Off, no ports open until switched on in the panel: ${s%, }"
}
new_install_summary
wg_summary "$WG_HAD"

# ------------------------------------------------------------------ helper command
# Into a file of its own, then a rename: an update started by this very command is still read from the old file — bash went on from the
# same place of the new one, and a longer helper (releases before 1.20.0, or one to come) ran the tail of its "uninstall" line there:
# the command was gone (Ч6.25). "exec" below is the other half: an installer that writes over the file in place — every one before 1.27.0
HELPER=/usr/local/bin/awg-router
cat > "$HELPER.new" <<EOF && chmod 755 "$HELPER.new" && mv -f "$HELPER.new" "$HELPER" || { rm -f "$HELPER.new"; warn "Could not write $HELPER"; }
#!/usr/bin/env bash
# AWG Router helper
DIR="$DIR"; CMD="\${1:-info}"
no() { echo "\$1" >&2; exit 1; }
root() { [ "\$(id -u)" = 0 ] || no "Run as root: sudo awg-router \$1"; }
# Docker that hangs or is down is said, not waited for without end
docker_answers() { # \$1 what didn't happen
  local t=() e
  timeout --foreground 5 true 2>/dev/null && t=(timeout --foreground "\${AWGR_DOCKER_WAIT:-20}")
  e="\$(\${t[@]+"\${t[@]}"} docker version 2>&1 >/dev/null)" && return 0
  [[ "\$e" != *"permission denied"* ]] || root "\$CMD"       # not root and not of the docker group: Docker itself is all right
  no "\${1:-}Docker does not answer\${e:+ (\$(tail -n 1 <<<"\$e"))}. Look at: systemctl status docker"
}
# The installer changes the same container: both at once broke an update halfway, with the panel left under a wrong name. Only a live
# installer counts, as in install_lock: without systemd a daemon an earlier run started can hold the descriptor
alone() {
  local p lock="\${AWGR_LOCK:-/run/awg-router-install.lock}"
  command -v flock >/dev/null 2>&1 || return 0
  { exec 9>>"\$lock"; } 2>/dev/null || return 0
  if ! flock -n 9; then
    sleep 1                                     # the holder writes its number right after taking the lock
    p="\$(cat "\$lock" 2>/dev/null)"
    [ "\$(basename "\$(readlink "/proc/\${p:-none}/exe" 2>/dev/null)")" != bash ] \\
      || no "An install or an update of AWG Router is running: nothing was changed. Run the same command again when it ends."
    exec 9>&-
    return 0
  fi
  echo "\$\$" >"\$lock"
}
# A word these three don't take: "update 1.26.0" put the latest version in without a word, "uninstall --help" began to uninstall (Я14.23)
if [ "\$#" -gt 1 ]; then
  case "\$CMD" in update|reconfigure|uninstall)
    V="\${2#v}"; [ "\$CMD" = update ] && [[ "\$V" =~ ^[0-9]+(\.[0-9]+)+\$ ]] || no "awg-router \$CMD takes no other words: nothing was changed"
    no "awg-router update installs only the latest version: nothing was changed. To go to \$V, as root:
  AWGR_SRC_URL=https://github.com/${REPO:-r-slashslash/AWG-Router}/releases/download/v\$V/awg-router.tar.gz awg-router update" ;;
  esac
fi
case "\$CMD" in
  info)        bash "\$DIR/install.sh" --info ;;
  # 3 seconds, as after a new password: the address of the start before is still there, and a panel that can't start would look ready
  restart)     docker_answers; alone; cd "\$DIR" && docker compose restart && sleep 3 && bash "\$DIR/install.sh" --info ;;
  logs)        docker_answers
               if [ -t 1 ]; then docker logs --tail 100 -f awg-router; else docker logs --tail 2000 awg-router 2>&1; fi ;;
  update)      exec bash "\$DIR/install.sh" --update ;;
  install-kernel) bash "\$DIR/install.sh" --install-kernel ;;
  reconfigure) exec bash "\$DIR/install.sh" --reconfigure ;;
  # The panel takes the password when its container is made: shown before that, a new one didn't open a panel that Docker had not made again, and the
  # one that did was written nowhere any more. Not made — the earlier .env is back, as it was
  password)    root password; docker_answers "The password was not changed: "; alone; W="The password was not changed"
               cd "\$DIR" || exit 1
               P=\$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 16)
               cp -p .env .env.was || { rm -f .env.was; no "\$W"; }
               sed -i "s/^PANEL_PASSWORD=.*/PANEL_PASSWORD=\$P/" .env || { mv -f .env.was .env; no "\$W"; }
               E="\$(docker compose up -d 2>&1)" || { mv -f .env.was .env; no "\$W: \$(tail -n 1 <<<"\$E")"; }
               rm -f .env.was data/panel_password.json
               sleep 3; bash "\$DIR/install.sh" --info ;;
  2fa-off)     root 2fa-off; rm -f "\$DIR/data/totp.json"
               echo "Two-factor sign-in is off: the panel password alone is enough now." ;;
  uninstall)   exec bash "\$DIR/install.sh" --uninstall ;;
  *) echo "awg-router info | restart | logs | password | 2fa-off | update | reconfigure | install-kernel | uninstall" ;;
esac
EOF

# ------------------------------------------------------------------ the server's own firewall
# A cloud's image may come with rules of its own: Oracle's lets in only SSH. Docker opens its containers' ports past them; the panel, and
# the servers on the host, stay closed, and the end said "ready" (Я8а.10). Such rules are not the panel's to change, and it doesn't make
# out every one of them: closed is only what a refusal for everybody stops with nothing above it that lets the port in — anything less
# plain (a set of addresses, an interface, a chain of one's own that may let it in), and nftables without iptables, is left unsaid
input_closed() { # $1 tcp or udp, then ports → those of them iptables closes to everybody
  iptables -S 2>/dev/null | python3 -c '
import re, shlex, sys
proto, ports, rules, policy = sys.argv[1], sys.argv[2:], {}, "ACCEPT"
for line in sys.stdin:
    w = shlex.split(line)
    if w[:2] == ["-P", "INPUT"]:
        policy = w[2]
    elif w[:1] == ["-A"]:
        opts, no = [], False                    # [option, its values, is there "!" before it]
        for x in w[2:]:
            if x == "!":
                no = True
            elif x.startswith("-"):
                opts.append([x, [], no])
                no = False
            else:
                opts[-1][1].append(x)
        rules.setdefault(w[1], []).append(opts)

def sees(rule, port):           # new connections to the port from outside: 0 none of them, 1 some, 2 all
    n = 2
    for k, v, no in rule:
        v = (v or [""])[0]
        if k == "-p":
            hit = v == proto
        elif k in ("--ctstate", "--state"):
            hit = "NEW" in v.split(",")
        elif k in ("--dport", "--dports"):
            hit = any(int(x) <= port <= int(y or x) for x, y in re.findall(r"(\d+)(?::(\d+))?", v))
        elif k == "-i" and v == "lo":
            hit = False
        elif k in ("-m", "--comment", "-j", "-g", "--reject-with"):
            continue
        else:
            n = 1
            continue
        if hit == no:
            return 0
    return n

def verdict(chain, port, deep=0):               # "open", "closed", or None: the chain says nothing
    for rule in rules.get(chain, []):
        n, keys = sees(rule, port), {k for k, v, no in rule}
        to = next((v[0] for k, v, no in rule if k in ("-j", "-g") and v), "")
        got = {"ACCEPT": "open", "DROP": "closed", "REJECT": "closed"}.get(to)
        if n and to in rules and deep < 8:
            got = verdict(to, port, deep + 1)
        if n == 2 and to == "RETURN":
            return None
        # a refusal of some, or a way in for some senders: whoever else comes goes on to the next rule
        if n == 2 and got or n == 1 and got == "open" and not keys & {"-s", "--src-range", "--sport", "--sports"}:
            return got
    return None

for p in ports:
    if (verdict("INPUT", int(p)) or ("open" if policy == "ACCEPT" else "closed")) == "closed":
        print(p)' "$@" 2>/dev/null
}
say_closed() { # a new install and reconfigure: the ports the panel needs and this server closes, with the commands that open them
  local p t=() u=() closed=() rule=() file="${AWGR_RULES_V4:-/etc/iptables/rules.v4}"
  [ "${NEW_INSTALL:-0}" = 1 ] || [ "$RECONF" = 1 ] || return 0
  command -v iptables >/dev/null || return 0
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep "Status: active" >/dev/null; then return 0; fi
  if [ "$ACCESS" = public ]; then
    [ "$TLS_MODE" != letsencrypt ] || [ "$PANEL_PORT" = 80 ] || t+=(80)
    t+=("$PANEL_PORT")
  fi
  # in containers Docker opens the servers' ports itself; the SOCKS5 server's the panel opens in both modes
  if [ "$AWG_MODE" = host ]; then
    for _ in $(seq 1 10); do          # a new install: the panel makes both files in its first pass
      [ "${NEW_INSTALL:-0}" = 1 ] && { [ ! -f "$HOSTCONF" ] || [ ! -f "$WG_DATA/awgw0.conf" ]; } || break
      sleep 1
    done
    u=($(conf_port "$HOSTCONF") $(conf_port "$WG_DATA/awgw0.conf"))
  fi
  for p in $(input_closed tcp ${t[@]+"${t[@]}"}); do closed+=("$p/tcp"); rule+=("INPUT -p tcp --dport $p -j ACCEPT"); done
  for p in $(input_closed udp ${u[@]+"${u[@]}"}); do closed+=("$p/udp"); rule+=("INPUT -p udp --dport $p -j ACCEPT"); done
  [ ${#rule[@]} != 0 ] || return 0
  warn "The server's own firewall (iptables) closes ${closed[*]}. To open:"
  printf '      iptables -I %s\n' "${rule[@]}"
  if [ -f "$file" ]; then       # as in the README: above the refusal, and never "iptables-restore" — it wipes Docker's rules (Я8а.18)
    echo "    and for the next boots:"
    for p in "${rule[@]}"; do printf '      %s\n' "sed -i '0,/^-A INPUT/s//-A $p\\n&/' $file"; done
  else
    echo "    A reboot forgets these rules: add them to the firewall's settings as well."
  fi
  echo
}

print_info
say_closed
