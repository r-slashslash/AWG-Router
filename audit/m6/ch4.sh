# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд проверки Ч, часть 4а (установщик: один образ, обновление, откат, удаление). Подключается из st.sh. Цепочки:
#   c4rb   — несостоявшийся откат, потом обычная команда (4а.15): VAR pull (ghcr.io недоступен), int (Ctrl+C во время скачивания)
#   c4dk   — откат при неработающем Docker (4а.17), Docker починили, та же команда ещё раз
#   c4un   — «убрать всё» при неработающем Docker (4а.16), Docker починили
#   c4curl — «curl … | bash» поверх 1.27.0, а последний выпуск старше (4а.18)
#   c4hand — контейнер AmneziaWG остановлен командой, два обновления, запуск (4а.25)
#   c4old  — новая панель не запустилась, вернулась 1.26.0, потом смена порта в ней (4а.19)
#   c4skip — обновление через выпуск с VAR (4а.28); c4rbold — откат на VAR (4а.29)
#   c4room — почти полный диск у Docker (4а.30)
# Удалить с веткой audit-tmp-ch4a-inst.

c4_old_tgz() { # $1 vX.Y.Z → $LOGS/old-X.Y.Z.tgz (с проверкой суммы, где она есть)
  local v=${1#v} u
  [ -s "$LOGS/old-$v.tgz" ] && return 0
  u="https://github.com/r-slashslash/AWG-Router/releases/download/v$v/awg-router.tar.gz"
  curl -fsSL --retry 5 -o "$LOGS/old-$v.part" "$u" || { res "no archive v$v"; return 1; }
  echo "$(curl -fsSL --retry 5 "$u.sha256" | awk '{print $1}')  $LOGS/old-$v.part" | sha256sum -c --status || res "v$v: checksum not checked"
  mv "$LOGS/old-$v.part" "$LOGS/old-$v.tgz"
  res "v$v: IMAGES=[$(tar -xzOf "$LOGS/old-$v.tgz" awg-router/IMAGES 2>/dev/null | cut -d= -f1 | tr '\n' ' ')]"
}
c4_folder() { # $1 метка: чья сейчас папка панели — код, IMAGES, compose, установщик
  res "$1: folder: VERSION=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$DIR/app/version.py" 2>/dev/null) install.sh=$(grep -q '^leave_router()' "$DIR/install.sh" 2>/dev/null && echo 1.27.0 || echo older) IMAGES=[$(sed 's/=.*sha256:\(.\{8\}\).*/=\1/' "$DIR/IMAGES" 2>/dev/null | tr '\n' ' ')] compose_healthcheck=$(grep -c healthcheck "$DIR/docker-compose.yml" 2>/dev/null) running_panel=$(ver 2>/dev/null) app/engine/=$([ -d "$DIR/app/engine" ] && echo there || echo none) app/engine.py=$([ -f "$DIR/app/engine.py" ] && echo there || echo none) left=[$(ls -Ad "$DIR"/.new* 2>/dev/null | tr '\n' ' ')] helper=$([ -x /usr/local/bin/awg-router ] && wc -c </usr/local/bin/awg-router || echo GONE)"
}
c4_names() { # $1 метка: имена образов → Id и что за программа в образе панели
  local n i
  for n in awg-router:latest awg-router-net amnezia-awg2; do
    i=$(docker image inspect -f '{{.Id}}' "$n" 2>/dev/null)
    res "$1: image $n = ${i:7:12} version=$([ -n "$i" ] && docker run --rm --network none --entrypoint sh "$n" -c 'sed -n "s/^VERSION = .\(.*\).$/\1/p" app/version.py 2>/dev/null' 2>/dev/null || true)"
  done
}
c4_ctl() { # $1 метка: действует ли панель на клиентов — S2 «Блокировать», через 20 с ответов быть не должно; потом назад
  local eid lid n0 ok t
  eid=$(cat "$LOGS/eid"); lid=$(cat "$LOGS/lid")
  t=$(wait_s2 60) || { res "$1: control: the client does not reach S2 at all now"; return 0; }
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"block\"}]}" | cut -c1-120
  sleep 20; n0=$(plines); sleep 15
  ok=$(tail -n +"$((n0 + 1))" "$LOGS/probe.log" | awk '$2 == "P" && $4 == "OK"' | wc -l)
  if [ "$ok" = 0 ]; then res "$1: control: S2 blocked in the panel - the client gets nothing (as it must)"
  else res "$1: control: FAIL S2 is blocked in the panel, but the client still gets it ($ok answers in 15 s)"; fi
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}]}" >/dev/null
  sleep 8
}
c4_left() { # $1 метка: что от 1.27.0 стоит
  res "$1: 1.27.0 parts: router=$(cst awg-router-net) wg=$(cst awg-router-wg) socks=$(cst awg-router-socks) link=$(docker network inspect awgr-link >/dev/null 2>&1 && echo yes || echo no) wg_service=$([ -f "$WGUNIT" ] && systemctl is-active awg-router-wg || echo none) guard_file=$([ -f "$DIR/awg-server/data/awgr-guard-awg0.nft" ] && echo yes || echo no) own=$(cst amnezia-awg2) panel=$(cst awg-router)/$(ver 2>/dev/null)"
  res "$1: SOCKS5 port $(cat "$LOGS/sport" 2>/dev/null): $(ss_listening && echo LISTENING || echo closed); host tables: [$(nft list tables 2>/dev/null | grep awg | awk '{print $2":"$3}' | tr '\n' ' ')]"
}
c4_setup() { # 1.26.0 → ветка, WireGuard и SOCKS5 с пользователями
  # NOSOCKS=1 — SOCKS5 не включали ни разу (режим хоста: откат не снимал службу WireGuard, поправка к Ч4а.02); NOWG=1 — WireGuard
  # (так после новой установки: в режиме хоста о 1.27.0 говорит один контейнер SOCKS5, Ч6.14)
  install_from_rel; prep 1.26.0 || return 1; nowg
  upd br 1.27.0; wg_up_or_not || true; [ "${NOSOCKS:-0}" = 1 ] || ss_on; c4_folder "1.27.0 works"
}
c4_ss() { [ "${NOSOCKS:-0}" = 1 ] || "$@"; }
c4_says() { tr -d '\r\000' <"$1" | sed 's/\^@//g' | sed 's/\x1b\[[0-9;]*m//g; s/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | grep -vE '^ *$|Password:|Link:|ssh -N|https?://<ip>|http://127' | tail -n "${3:-30}" | sed "s/^/$2 says: /"; }
c4_docker_off() { # Docker не запускается: испорченный daemon.json (и сокет остановлен) — как после неудачной правки
  mkdir -p /etc/docker; cp -p /etc/docker/daemon.json /etc/docker/daemon.json.c4 2>/dev/null || true
  echo '{ "log-driver": ' >/etc/docker/daemon.json
  systemctl stop docker.socket docker 2>/dev/null; systemctl start docker 2>/dev/null; sleep 2
  res "docker is broken now: service $(systemctl is-active docker), docker ps: $(docker ps 2>&1 | tail -1 | cut -c1-90)"
}
c4_docker_on() {
  if [ -f /etc/docker/daemon.json.c4 ]; then mv /etc/docker/daemon.json.c4 /etc/docker/daemon.json; else rm -f /etc/docker/daemon.json; fi
  systemctl reset-failed docker docker.socket 2>/dev/null; systemctl start docker.socket docker
  for _ in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
  res "docker is repaired: $(systemctl is-active docker)"
  hnet_again 2>/dev/null || true
}
c4_smalldisk() { # $1 МБ: /var/lib/docker и /var/lib/containerd — на своём диске
  systemctl stop docker.socket docker containerd; truncate -s "$1M" /c4disk; mkfs.ext4 -q -m 0 -F /c4disk; mkdir -p /var/lib/docker /var/lib/containerd
  mount -o loop /c4disk /var/lib/docker; mkdir -p /var/lib/docker/ctd; mount --bind /var/lib/docker/ctd /var/lib/containerd
  systemctl start containerd docker; sleep 3; df -Pm /var/lib/docker | tail -1; docker info -f '{{.Driver}}'
}
c4_fill() { # $1 МБ свободных оставить
  local fr; fr=$(df -Pm /var/lib/docker | awk 'NR==2{print $4}')
  dd if=/dev/zero of=/var/lib/docker/fill bs=1M count=$((fr - $1)) 2>/dev/null; [ "$1" = 0 ] && dd if=/dev/zero of=/var/lib/docker/fill2 bs=4k 2>/dev/null
  [ "$1" = 0 ] && { cat /var/lib/docker/fill2 >/dev/null; }; sync; df -Pk /var/lib/docker | tail -1
}
c4_disk() { res "$1: / used $(df -Pm / | awk 'NR==2{print $3}') MB; images without a name: $(docker images -qf dangling=true | wc -l), all $(docker images -aq | sort -u | wc -l); $(docker system df --format '{{.Type}}={{.Size}}({{.Reclaimable}})' | head -2 | tr '\n' ' ')"; }
c4_reconf() { # $1 метка: awg-router reconfigure человеком — везде «как есть»
  local log="$LOGS/c4reconf-$RANDOM.log" rc t; base
  python3 "$HERE/ptyrun.py" "$log" 1500 'awg-router reconfigure' 'What should the panel manage\?(?s:.*)Enter a number \[1\]: =>1\n' \
    'How will you open the panel\?(?s:.*)Enter a number \[1\]: =>2\n' 'Which AmneziaWG engine(?s:.*)Enter a number \[1\]: =>2\n' \
    'Panel port \[[0-9]*\]: =>\n' 'Move it into the panel(?s:.*)Enter a number \[1\]: =>2\n'; rc=$?
  hide_secrets "$DIR"; c4_says "$log" "reconfigure"
  t=$(wait_panel "$(ver)" 60) || true
  res "$1: reconfigure rc=$rc, the panel now: $(ver)"
  t=$(wait_s2 120) && res "$1: after reconfigure the client reaches S2 (${t}s)" || res "$1: after reconfigure S2 NOT reached in 120s"
}

c4_chain() {
  local rc t log url
  case "$1" in
    c4rb)
      c4_setup || return 1
      oi_snap; log="$LOGS/c4rb.log"
      if [ "${VAR:-pull}" = int ]; then
        python3 "$HERE/ptyrun.py" "$log" 900 "AWGR_SRC_URL=$REL_URL awg-router update" 'Downloading the images of AWG Router=>\x03'; rc=$?
      elif [ "${VAR:-pull}" = ssh ]; then   # обрыв SSH, пока качаются образы прежнего выпуска (скачивание придержано на 12 с)
        mkdir -p /root/.ssh && chmod 700 /root/.ssh; ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/c4; cat /root/.ssh/c4.pub >>/root/.ssh/authorized_keys
        systemctl start ssh 2>/dev/null || systemctl start sshd
        local real; real=$(command -v docker); printf '#!/bin/bash\n[ "$1" = pull ] && sleep 12\nexec %s "$@"\n' "$real" >/usr/local/sbin/docker; chmod 755 /usr/local/sbin/docker
        ssh -tt -i /root/.ssh/c4 -o StrictHostKeyChecking=no -o BatchMode=yes root@127.0.0.1 "AWGR_SRC_URL=$REL_URL awg-router update" >"$log" 2>&1 </dev/zero &
        local sp=$!; for _ in $(seq 1 600); do grep -q 'Downloading the images' "$log" 2>/dev/null && break; sleep 0.1; done; sleep 2
        kill -9 "$sp"; sleep 3; res "c4rb ssh: 3 s after the drop the installer is $(pgrep -f 'install.sh' >/dev/null && echo alive || echo gone)"
        sleep 40; rm -f /usr/local/sbin/docker; rc=dropped; hash -r
        res "c4rb ssh: 40 s later the installer is $(pgrep -f 'install.sh' >/dev/null && echo alive || echo gone)"
      else
        printf '127.0.0.1 ghcr.io\n127.0.0.1 pkg-containers.githubusercontent.com\n' >>/etc/hosts
        AWGR_SRC_URL="$REL_URL" awg-router update </dev/null >"$log" 2>&1; rc=$?
        sed -i '/ghcr.io$/d; /pkg-containers.githubusercontent.com$/d' /etc/hosts
      fi
      c4_says "$log" "rollback"
      res "c4rb ${VAR:-pull}: the rollback ended rc=$rc; the panel: $(ver)"; oi_same "c4rb ${VAR:-pull}: containers and images"
      c4_folder "c4rb ${VAR:-pull}: after the failed rollback"
      sleep 10; win "c4rb: after the failed rollback"; c4_ctl "c4rb: after the failed rollback"
      note "the person goes on with 1.27.0 and runs reconfigure"
      c4_reconf "c4rb"
      c4_folder "c4rb: after reconfigure"; c4_names "c4rb: after reconfigure"; c4_left "c4rb: after reconfigure"
      sleep 20; win "c4rb: after reconfigure"; wwin "c4rb: after reconfigure"; state "c4rb: after reconfigure"
      c4_ctl "c4rb: after reconfigure"; c4_ss ss_after "c4rb: after reconfigure"
      reboot_emu; c4_left "c4rb: after the reboot"; c4_ctl "c4rb: after the reboot"; wwin "c4rb: after the reboot"
      note "the way back: an update to the branch"
      upd br 1.27.0; c4_left "c4rb: an update heals it"; c4_ctl "c4rb: after the update"; wgst "c4rb: after the update"; wwin "c4rb: after the update"; oi_left "c4rb: after the update" ;;
    c4dk)
      c4_setup || return 1
      c4_docker_off; log="$LOGS/c4dk1.log"
      AWGR_SRC_URL="$REL_URL" awg-router update </dev/null >"$log" 2>&1; rc=$?; c4_says "$log" "rollback 1" 16
      res "c4dk: the rollback with Docker down: rc=$rc"; c4_folder "c4dk: after it"
      c4_docker_on; t=$(wait_s2 200) && res "c4dk: Docker repaired: S2 (${t}s)" || res "c4dk: Docker repaired: S2 NOT reached"
      c4_folder "c4dk: Docker repaired"; c4_left "c4dk: Docker repaired"; base
      note "the same command again"; log="$LOGS/c4dk2.log"
      AWGR_SRC_URL="$REL_URL" awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; c4_says "$log" "rollback 2"
      t=$(wait_panel 1.26.0 200) && res "c4dk: again rc=$rc, panel 1.26.0 (${t}s)" || res "c4dk: again rc=$rc, panel now $(ver)"
      sleep 25; c4_left "c4dk: after the rollback"; t=$(wait_s2 120) && res "c4dk: after the rollback S2 (${t}s)" || res "c4dk: after the rollback S2 NOT reached"
      win "c4dk: after the rollback"; wwin "c4dk: after the rollback (the WireGuard client must get nowhere)"; state "c4dk: after the rollback"
      c4_ctl "c4dk: after the rollback"; c4_ss ss_gone "c4dk: after the rollback" kept; sswset off; c4_ss ss_after "c4dk: after the rollback"
      reboot_emu; c4_left "c4dk: after the reboot"; c4_ctl "c4dk: after the reboot"; wwin "c4dk: after the reboot" ;;
    c4un)
      c4_setup || return 1
      ls -la "$DIR/awg-server/data" | sed 's/^/before: /'
      c4_docker_off; log="$LOGS/c4un.log"
      python3 "$HERE/ptyrun.py" "$log" 600 'awg-router uninstall' 'Type yes: =>yes\n' 'what should happen to them\?(?s:.*)Enter a number \[1\]: =>2\n' \
        'what should happen to it\?(?s:.*)Enter a number \[1\]: =>1\n'; rc=$?
      c4_says "$log" "uninstall" 40
      res "c4un: uninstall with Docker down rc=$rc: asked about the AmneziaWG server: $(tr -d '\r' <"$log" | grep -c 'The AmneziaWG server in') times; the settings question named it: $(tr -d '\r' <"$log" | grep 'Panel settings in' | grep -c 'AmneziaWG')"
      res "c4un: the panel's folder: $([ -d "$DIR" ] && echo there || echo GONE), AmneziaWG keys (awg0.conf): $([ -f "$DIR/awg-server/data/awg0.conf" ] && echo there || echo "$([ -f "$HOSTCONF" ] && echo 'on the host' || echo GONE)")"
      c4_docker_on; sleep 45
      res "c4un: after Docker is repaired: containers=[$(docker ps -a --format '{{.Names}}={{.Status}}' | grep -E 'awg|amnezia' | tr ' ' '_' | tr '\n' ' ')] folder=$(ls "$DIR" 2>/dev/null | tr '\n' ' ')"
      res "c4un: SOCKS5 port $(cat "$LOGS/sport" 2>/dev/null): $(ss_listening && echo LISTENING || echo closed); listening now: [$(ss -Hltnup 2>/dev/null | grep -E 'docker-proxy|python3|awg' | awk '{print $1":"$5}' | sort -u | tr '\n' ' ')]"
      docker logs --tail 12 awg-router 2>&1 | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | cut -c1-200 | sed 's/^/panel says: /'
      t=$(wait_s2 60) && res "c4un: the client reaches S2 (${t}s)" || res "c4un: the client does NOT reach S2 (its server has no keys any more)"
      win "c4un: the end" ;;
    c4twice) # решения Ч, часть 3 (Ч4а.09, Ч5.10): модуль удаления умирает каждый раз — первая команда останавливается с ошибкой, та же
             # команда доводит (VAR=again) или, если модуль не проходит никогда, идёт без него (VAR=never)
      if [ "$MODE" = app ]; then install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0; wg_up || return 1; else c4_setup || return 1; fi
      base; wgbase; touch /run/killun
      ( while [ -f /run/killun ]; do pkill -9 -f '^python3 -m app.uninstall'; sleep 0.05; done ) >/dev/null 2>&1 &
      c4_un() { # $1 метка
        log="$LOGS/c4twice-$1.log"; local cmd="awg-router uninstall"; [ -x /usr/local/bin/awg-router ] || cmd="bash $DIR/install.sh --uninstall"
        printf 'yes\n1\n1\n' | timeout 900 script -qec "$cmd" /dev/null >"$log" 2>&1; rc=$?
        c4_says "$log" "uninstall $1" 24
        res "c4twice $1: rc=$rc, command $([ -x /usr/local/bin/awg-router ] && echo there || echo gone), panel image $(docker image inspect awg-router:latest >/dev/null 2>&1 && echo there || echo gone), router $(docker container inspect awg-router-net >/dev/null 2>&1 && echo there || echo gone), mark $([ -f "$DIR/data/uninstall-failed" ] && echo there || echo none), own $(cst amnezia-awg2) policy $(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' amnezia-awg2 2>/dev/null), tables [$(nft list tables 2>/dev/null | grep awg | awk '{print $2":"$3}' | tr '\n' ' ')], DNS without the panel [$(ls "$DIR"/awg-server/data/awgr-away* /etc/amnezia/amneziawg/awgr-away* 2>/dev/null | sed 's,.*/,,' | tr '\n' ' ')]"
      }
      c4_un first
      t=$(wait_s2 60) && res "c4twice first: S2 (${t}s)" || res "c4twice first: S2 NOT reached"
      win "c4twice first"
      [ "${VAR:-again}" = never ] || { rm -f /run/killun; sleep 1; }
      base; c4_un second; rm -f /run/killun
      t=$(wait_s2 120) && res "c4twice second: the client reaches S2 (${t}s)" || res "c4twice second: FAIL S2 NOT reached"
      sleep 10; state "c4twice second"; wwin "c4twice second: the WireGuard client must get nowhere"
      reboot_emu; t=$(wait_s2 150) && res "c4twice after the reboot: S2 (${t}s)" || res "c4twice after the reboot: FAIL S2 NOT reached"
      state "c4twice after the reboot" ;;
    c4curl)
      c4_setup || return 1; base; log="$LOGS/c4curl.log"
      # как в README: curl … | bash; последний выпуск сейчас — 1.26.0 (так же выглядит отозванный 1.27.0)
      tar -xzOf "$LOGS/br.tgz" awg-router/install.sh | bash >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; c4_says "$log" "curl|bash"
      res "c4curl: rc=$rc, the panel now $(ver)"; c4_folder "c4curl: after it"; c4_names "c4curl: after it"
      sleep 25; c4_left "c4curl: after it"; t=$(wait_s2 120) && res "c4curl: S2 (${t}s)" || res "c4curl: S2 NOT reached"
      win "c4curl: after it"; wwin "c4curl: after it (the WireGuard client must get nowhere)"; state "c4curl: after it"
      c4_ctl "c4curl: after it"; ss_gone "c4curl: after it" kept; sswset off; ss_after "c4curl: after it"
      reboot_emu; c4_left "c4curl: after the reboot"; c4_ctl "c4curl: after the reboot"; wwin "c4curl: after the reboot" ;;
    c4full) # решения Ч, часть 4 (Ч4а.05): папка панели на своём маленьком диске, места на нём нет — обновление и откат ничего не меняют
      truncate -s 90M /root/panel.img; mkfs.ext4 -q -F /root/panel.img; mkdir -p "$DIR"; mount -o loop /root/panel.img "$DIR"; rmdir "$DIR/lost+found"
      c4_setup || return 1
      df -Pk "$DIR" | tail -1
      c4_sum() { (cd "$DIR" && find . -path ./data -prune -o -path ./awg-server -prune -o -name fill -prune -o -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16); }
      local s0 k
      for k in 600 40 0; do   # мало места — на распаковку; почти нет — уже на папку
        oi_snap; s0=$(c4_sum); base
        dd if=/dev/zero of="$DIR/fill" bs=1k count=$(( $(df -Pk "$DIR" | awk 'NR==2 {print $4}') - k )) 2>/dev/null; [ "$k" = 0 ] && cat /dev/zero >>"$DIR/fill" 2>/dev/null
        for t in brx rel; do
          url="file://$LOGS/$t.tgz"; [ "$t" = rel ] && url=$REL_URL; log="$LOGS/c4full-$k-$t.log"
          AWGR_SRC_URL="$url" awg-router update </dev/null >"$log" 2>&1; rc=$?; c4_says "$log" "$k KB left, $t" 8
          [ "$s0" = "$(c4_sum)" ] && res "c4full $k KB, $t: rc=$rc, the folder is the same to a byte" || res "c4full $k KB, $t: FAIL rc=$rc the folder changed"
          c4_folder "c4full $k KB, $t"; oi_same "c4full $k KB, $t"; oi_left "c4full $k KB, $t"
        done
        rm -f "$DIR/fill"; win "c4full $k KB"; c4_ctl "c4full $k KB"
      done
      upd brx 1.27.0; c4_folder "c4full: room again"; c4_ctl "c4full: room again"; oi_left "c4full: room again"
      upd rel 1.26.0; c4_folder "c4full: the rollback with room"; c4_ctl "c4full: the rollback with room" ;;
    c4off) # решения Ч, часть 4 (Ч6.26): AmneziaWG выключен в панели — обновление делает его контейнер на новом образе, не запуская
      c4_setup || return 1
      c4_own() { docker container inspect -f '{{.Image}}' amnezia-awg2 2>/dev/null | cut -c8-19; }
      awg_off "c4off"; offview "c4off: off"; v0=$(c4_own)
      for t in brx br; do
        note "update to $t while AmneziaWG is off"; log="$LOGS/c4off-$t.log"
        AWGR_SRC_URL="file://$LOGS/$t.tgz" awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; c4_says "$log" "update $t" 24
        wait_panel 1.27.0 200 >/dev/null; sleep 12; offview "c4off: after $t"
        v=$(c4_own); i=$(docker image inspect -f '{{.Id}}' awg-router:latest | cut -c8-19)
        [ "$v" = "$i" ] && [ "$v" != "$v0" ] && res "c4off $t: rc=$rc, the switched-off container is on the new image $v (was $v0), as it must" || res "c4off $t: FAIL rc=$rc image of the switched-off container $v, the panel's $i, before $v0"
        case "$(cst amnezia-awg2)" in created/no|exited/no) res "c4off $t: it stays off: $(cst amnezia-awg2)" ;; *) res "c4off $t: FAIL it must stay off: $(cst amnezia-awg2)" ;; esac
        res "c4off $t: set aside: [$(docker ps -a --format '{{.Names}}' | grep -E '^amnezia-awg2-' | tr '\n' ' ')] mark: $([ -f "$DIR/data/port-change.json" ] && echo LEFT || echo none)"
        docker logs awg-router 2>&1 | grep -iE "amnezia|container|target|ERROR|Traceback" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | cut -c1-220 | tail -n 8 | sed "s/^/panel log: /"
        iview "c4off: after $t"; oi_left "c4off: after $t"; wwin "c4off: after $t (the WireGuard client goes on)"
        v0=$v
      done
      reboot_emu; offview "c4off: after the reboot"
      case "$(cst amnezia-awg2)" in created/no|exited/no) res "c4off: after the reboot it stays off" ;; *) res "c4off: FAIL after the reboot $(cst amnezia-awg2)" ;; esac
      base; awg_on "c4off"; t=$(wait_s2 120) && res "c4off: switched on: S2 (${t}s), $(cst amnezia-awg2), image $(c4_own)" || res "c4off: FAIL switched on: S2 NOT reached"
      sleep 15; win "c4off: switched on"; state "c4off: switched on"; c4_ctl "c4off: switched on"
      note "a port changed while it is off, then an update"
      awg_off "c4off port"; awg_pend 4799; offview "c4off port: pending"
      AWGR_SRC_URL="file://$LOGS/brx.tgz" awg-router update </dev/null >"$LOGS/c4off-port.log" 2>&1; rc=$?; hide_secrets "$DIR"; c4_says "$LOGS/c4off-port.log" "update, port pending" 12
      wait_panel 1.27.0 200 >/dev/null; sleep 12; offview "c4off port: after the update"
      res "c4off port: rc=$rc, publishes [$(docker inspect -f '{{json .HostConfig.PortBindings}}' amnezia-awg2)], config $(sed -n 's/^ListenPort *= *//p' "$DIR/awg-server/data/awg0.conf"), image $(c4_own)"
      base; awg_on "c4off port"; client_port 4799
      t=$(wait_s2 120) && res "c4off port: switched on with the new port: S2 (${t}s)" || res "c4off port: FAIL switched on: S2 NOT reached"
      res "c4off port: publishes [$(docker inspect -f '{{json .HostConfig.PortBindings}}' amnezia-awg2)]"; sleep 15; win "c4off port: on"; iview "c4off port: on"
      reboot_emu; res "c4off: the end: $(cst amnezia-awg2)" ;;
    c4hostapp) # решения Ч, часть 4 (Ч6.15, Ч3б.01): режим хоста, рядом контейнер AmneziaWG, который панель не ведёт
      c4_setup || return 1
      app_container || return 1
      c4_app() { docker container inspect -f '{{.State.Status}}/{{.State.StartedAt}}/{{.HostConfig.RestartPolicy.Name}}' amnezia-awg2 2>/dev/null | head -1; }
      c4_apptab() { in_ns amnezia-awg2 nft list tables 2>/dev/null | grep -c awgr || true; }
      docker stop -t 3 amnezia-awg2 >/dev/null; v0=$(c4_app); upd brx 1.27.0; c4_says "$(lastlog brx)" "update, a stopped container next to it" 16
      [ "$v0" = "$(c4_app)" ] && res "c4hostapp: the stopped container is left stopped: $v0" || res "c4hostapp: FAIL the container was $v0, now $(c4_app)"
      docker rm -f amnezia-awg2 >/dev/null; docker create --name amnezia-awg2 --restart no -p 4712:4712/udp amnezia-awg2 >/dev/null
      docker start amnezia-awg2 >/dev/null 2>&1 && res "c4hostapp: the stand is wrong: it starts" || res "c4hostapp: a container that can't start: $(cst amnezia-awg2)"
      upd br 1.27.0; c4_says "$(lastlog br)" "update, a broken container next to it" 16
      note "the rollback next to it: refused before anything changes (the 1.26.0 installer would start it and end there), the person renames it"
      oi_snap; upd rel 1.27.0; c4_says "$(lastlog rel)" "rollback, a broken container next to it" 16; oi_same "c4hostapp: the refused rollback"; c4_folder "c4hostapp: the refused rollback"
      grep -q 'Rename it first' "$(lastlog rel)" && res "c4hostapp: the rollback names the container (as it must)" || res "c4hostapp: FAIL the rollback did not name the container"
      docker rename amnezia-awg2 amnezia-awg2-old; upd rel 1.26.0; c4_left "c4hostapp: after the rollback"; docker rm amnezia-awg2-old >/dev/null
      c4_ctl "c4hostapp: 1.26.0"; upd br 1.27.0; wg_back "c4hostapp: forward"
      docker rm -f amnezia-awg2 >/dev/null; app_container; v0=$(c4_app); upd rel 1.26.0
      res "c4hostapp: a running container next to the rollback: before $v0, after $(c4_app); the panel's tables in it: $(c4_apptab) (must be 0)" ;;
    c4hand)
      c4_setup || return 1
      docker stop -t 5 amnezia-awg2 >/dev/null; sleep 12; res "c4hand: stopped by a command: $(cst amnezia-awg2)"
      for t in brx br; do
        AWGR_SRC_URL="file://$LOGS/$t.tgz" awg-router update </dev/null >"$LOGS/c4hand-$t.log" 2>&1; rc=$?; c4_says "$LOGS/c4hand-$t.log" "update $t" 14
        wait_panel 1.27.0 120 >/dev/null; res "c4hand: update to $t rc=$rc: own $(cst amnezia-awg2)"; iview "c4hand: after $t"
      done
      base; docker start amnezia-awg2 >/dev/null 2>&1; res "c4hand: docker start: rc=$? $(cst amnezia-awg2)"
      t=$(wait_s2 120) && res "c4hand: started: S2 (${t}s)" || res "c4hand: started: S2 NOT reached"
      sleep 20; win "c4hand: started"; state "c4hand: started"; c4_ctl "c4hand: started"
      upd brx 1.27.0; oi_left "c4hand: after one more update" ;;
    c4old)
      install_from_rel; prep 1.26.0 || return 1
      local d; d=$(mktemp -d); tar -xzf "$LOGS/br.tgz" -C "$d"; rm -f "$d/awg-router/IMAGES"
      sed -i 's/^def run():$/def run():\n    raise SystemExit("stand: this panel does not start")/' "$d/awg-router/app/main.py"; grep -c 'stand: this panel' "$d/awg-router/app/main.py"
      tar -C "$d" -czf "$LOGS/c4bad.tgz" awg-router; rm -rf "$d"
      upd c4bad 1.26.0; c4_says "$(lastlog c4bad)" "update" 14; c4_folder "c4old: 1.26.0 back"; c4_names "c4old"; c4_left "c4old: 1.26.0 back"
      iview "c4old: 1.26.0 back"; c4_ctl "c4old: 1.26.0 back"
      res "c4old: new port in 1.26.0: $(api PUT server '{"port": 4799}' | cut -c1-200)"; sleep 25; client_port 4799
      res "c4old: own: $(docker container inspect -f '{{.Path}} {{join .Args " "}} {{.State.Status}} ports={{json .HostConfig.PortBindings}}' amnezia-awg2 2>/dev/null)"
      t=$(wait_s2 120) && res "c4old: after the port change S2 (${t}s)" || res "c4old: FAIL after the port change S2 NOT reached"
      win "c4old: after the port change"; iview "c4old: after the port change"
      note "reconfigure in this state (1.26.0 runs, the folder is of 1.27.0)"; reboot_emu; c4_ctl "c4old: after the reboot"
      upd br 1.27.0; c4_ctl "c4old: forward"; oi_left "c4old: forward" ;;
    c4skip)
      local V=${VAR:-1.25.0}; c4_old_tgz "$V" || return 1
      install_from "$LOGS/old-$V.tgz"; tail -n 25 "$LOGS/install.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | grep -v Password | sed 's/^/old install: /'
      prep "$V" || { res "c4skip $V: prep failed"; docker logs --tail 30 awg-router 2>&1 | tail -20; }
      state "$V"; oi_pre
      upd br 1.27.0; c4_says "$(lastlog br)" "update" 40; oi_prev "$V → the branch" "$LOGS/oi-pre"; oi_left "$V → the branch"
      c4_ctl "$V → the branch"; wg_up || true; ss_on; c4_left "$V → the branch"
      reboot_emu; c4_ctl "$V → the branch, reboot"; wwin "reboot"
      note "back to $V"; AWGR_SRC_URL="file://$LOGS/old-$V.tgz"; unset AWGR_SRC_URL
      upd "old-$V" "$V"; c4_says "$(lastlog "old-$V")" "back to $V" 40; c4_left "back to $V"; c4_ctl "back to $V"
      ss_gone "back to $V" kept; sswset off; wg_after_rollback "back to $V"
      res "back to $V: the app container's policy: $(cst amnezia-awg2), app-autostart.json $([ -f "$DIR/data/app-autostart.json" ] && cat "$DIR/data/app-autostart.json" || echo none)"
      reboot_emu; c4_left "back to $V, reboot"; c4_ctl "back to $V, reboot"
      upd br 1.27.0; c4_ctl "forward again"; wg_back "forward again"; oi_left "forward again" ;;
    c4room)  # 1.26.0 → ветка, у Docker почти нет места (контейнеры и образы — на своём маленьком диске)
      c4_smalldisk "${ROOM:-2600}"
      install_from_rel; prep 1.26.0 || return 1
      c4_fill 45; oi_snap; base
      log="$LOGS/c4room.log"; AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update </dev/null >"$log" 2>&1; rc=$?; c4_says "$log" "update"
      res "c4room: update rc=$rc; the panel $(ver)"; oi_same "c4room: update without room"; c4_folder "c4room: after it"
      win "c4room: after it"; c4_ctl "c4room: after it"; df -Pm /var/lib/docker | tail -1
      rm -f /var/lib/docker/fill; upd br 1.27.0; oi_left "c4room: room again" ;;
    c4build) # готового образа нет и сборка не проходит: что остаётся на диске (4а.32)
      install_from_rel; prep 1.26.0 || return 1
      c4_du() { res "$1: $(docker system df --format '{{.Type}}={{.Size}}' | tr '\n' ' ') | $(du -sm /var/lib/docker/* /var/lib/containerd "$DIR" /root /tmp /var/log /home/runner/.docker 2>/dev/null | awk '$1 > 4 {print $2 "=" $1}' | tr '\n' ' ')"; }
      c4_du "c4build: du before"
      c4_disk "c4build: before"
      for t in 1 2; do
        AWGR_SRC_URL="file://$LOGS/nobuild.tgz" awg-router update </dev/null >"$LOGS/c4build-$t.log" 2>&1; rc=$?
        res "c4build: update $t, no ready image and the build fails: rc=$rc: $(grep -E 'Could not download|Build failed|Not enough' "$LOGS/c4build-$t.log" | sed 's/\x1b\[[0-9;]*m//g' | cut -c1-150 | tr '\n' ';')"
        c4_disk "c4build: after failed build $t"
        c4_du "c4build: du after failed build $t"
      done
      docker images -a --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.Size}}' | sed 's/^/image: /'
      upd br 1.27.0; c4_disk "c4build: after a good update"
      note "uninstall: remove everything"; printf 'yes\n2\n2\n' | timeout 600 script -qec 'awg-router uninstall' /dev/null >"$LOGS/c4build-un.log" 2>&1
      c4_disk "c4build: after 'remove everything'"; docker image prune -f | tail -1; c4_disk "c4build: after docker image prune -f (by hand)" ;;
    c4unmod) # модуль удаления не запустился (нет места для контейнера): «оставить» (4а.33)
      c4_smalldisk "${ROOM:-3000}"
      c4_setup || return 1
      res "c4unmod: host tables before: [$(nft list tables 2>/dev/null | grep awg | awk '{print $2":"$3}' | tr '\n' ' ')] ip rules $(ip rule | grep -cE 'fwmark|lookup (5|6|7)[0-9]+')"
      c4_fill 0; base; log="$LOGS/c4unmod.log"
      printf 'yes\n1\n1\n' | timeout 600 script -qec 'awg-router uninstall' /dev/null >"$log" 2>&1; rc=$?; c4_says "$log" "uninstall" 40
      res "c4unmod: uninstall (keep) rc=$rc; host tables now: [$(nft list tables 2>/dev/null | grep awg | awk '{print $2":"$3}' | tr '\n' ' ')], ip rules: [$(ip rule | grep -vE 'lookup (local|main|default)$' | tr '\n' ';' | cut -c1-300)], links [$(ip -o link | awk -F': ' '{print $2}' | grep -E '^awg' | tr '\n' ' ')], panel image $(docker image inspect awg-router:latest >/dev/null 2>&1 && echo there || echo gone), own tables [$(in_ns amnezia-awg2 nft list tables 2>/dev/null | awk '{print $2":"$3}' | tr '\n' ' ')]"
      t=$(wait_s2 60) && res "c4unmod: S2 (${t}s)" || res "c4unmod: S2 NOT reached"
      sleep 10; win "c4unmod: kept, the rules of the panel - S1 is behind the dead exit"
      rm -f /var/lib/docker/fill /var/lib/docker/fill2; log="$LOGS/c4unmod2.log"
      note "the same again"; printf 'yes\n1\n1\n' | timeout 600 script -qec "bash $DIR/install.sh --uninstall" /dev/null >"$log" 2>&1; c4_says "$log" "uninstall again" 20
      res "c4unmod: again: host tables: [$(nft list tables 2>/dev/null | grep awg | awk '{print $2":"$3}' | tr '\n' ' ')]"; sleep 10; win "c4unmod: again"
      reboot_emu; res "c4unmod: after the reboot: host tables: [$(nft list tables 2>/dev/null | grep awg | awk '{print $2":"$3}' | tr '\n' ' ')]" ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
