#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.5, часть 4 (один образ на всё на настоящем установщике). Подключается из st.sh. Цепочки:
#   oiup    — 1.26.0 (два образа) → ветка (один) → WireGuard и SOCKS5 с пользователями → ветка с другим образом (прежний уходит,
#             входы заново, те же логины) → «перезагрузка» → откат на 1.26.0 (два образа по его IMAGES) → снова вперёд →
#             удаление «оставить» (имя панели прочь, свой контейнер держит образ под своим именем) → «перезагрузка»; MODE own|app|host
#   oicut   — обрыв обновления на шаге CUT (i1 скачано — имени нет; i2 имя маршрутизатора есть — он на прежнем; i3 панель новая —
#             прежний образ ещё есть; u1…u4 — пересоздание своего контейнера) или отката (r1…r5); CUTFROM 26 — с 1.26.0, 27 — с
#             ветки на другой образ (WireGuard и SOCKS5 включены); дальше — как cutrun: 150 с без перезагрузки (NOBOOT=1),
#             «перезагрузка», та же команда
#   oinoimg — готового образа нет и сборка не проходит — «ничего не изменено» (те же контейнеры и образы) с 1.26.0 и с ветки;
#             готового нет — собран на месте
#   oissh   — обрыв SSH (настоящий sshd) на шаге CUT обновления: установщик доделывает сам
# Удалить с веткой audit-tmp-25g.

slow_on() { # обёртка docker: окна i1…i3 шире (~4 с) — только пока есть /run/awgr-slow (cutrun убирает отметку после обрыва)
  local real; real=$(PATH=/usr/sbin:/usr/bin:/sbin:/bin command -v docker)
  cat >/usr/local/sbin/docker <<WRAP
#!/bin/bash
# стенд 2.5/4 (audit/m6/oi.sh): окна i1…i3 шире, пока есть /run/awgr-slow
if [ -f /run/awgr-slow ]; then
  if [ "\$1" = tag ] && [ "\${3:-}" = awg-router:latest ]; then sleep 4; fi
  if [ "\$1" = image ] && [ "\${2:-}" = rm ]; then sleep 4; fi
fi
"$real" "\$@"; rc=\$?
if [ -f /run/awgr-slow ] && [ "\$1" = tag ] && [ "\${3:-}" = awg-router-net ]; then sleep 4; fi
exit \$rc
WRAP
  chmod 755 /usr/local/sbin/docker; touch /run/awgr-slow
  res "slow docker wrapper on (real docker: $real; which docker now: $(command -v docker))"
}
slow_off() { rm -f /run/awgr-slow /usr/local/sbin/docker; }

oi_snap() { # что стоит сейчас: контейнеры (имя, Id, образ) и Id имён образов → $LOGS/oi-snap
  { docker ps -a --format '{{.Names}}' | grep -E '^(awg-router|amnezia)' | sort | while read -r n; do
      echo "$n $(docker container inspect -f '{{.Id}} {{.Image}} {{.State.Status}}' "$n" 2>/dev/null | cut -c1-200)"; done
    for n in awg-router:latest awg-router-net amnezia-awg2; do echo "image $n $(docker image inspect -f '{{.Id}}' "$n" 2>/dev/null)"; done
  } >"$LOGS/oi-snap"
}
oi_same() { # $1 метка: то же, что в oi_snap (ничего не изменено)
  local now; now=$(mktemp)
  cp "$LOGS/oi-snap" "$LOGS/oi-snap.before"; oi_snap; cp "$LOGS/oi-snap" "$now"
  if diff -q "$LOGS/oi-snap.before" "$now" >/dev/null; then res "$1: nothing changed (the same containers and images, as it must)"
  else res "$1: FAIL something changed: $(diff "$LOGS/oi-snap.before" "$now" | grep '^[<>]' | cut -c1-160 | tr '\n' ';' | cut -c1-900)"; fi
  rm -f "$now"
}
oi_prev() { # $1 метка, $2 файл с Id образов до обновления: прежние образы, которыми никто больше не пользуется, ушли
  local id left=""
  for id in $(sort -u "$2"); do
    docker image inspect "$id" >/dev/null 2>&1 || continue
    [ -n "$(docker ps -aq --filter "ancestor=$id")" ] && continue
    left="$left ${id:7:12}[$(docker image inspect -f '{{join .RepoTags ","}}' "$id" 2>/dev/null)]"
  done
  if [ -z "$left" ]; then res "$1: the previous images nobody uses are gone (as it must)"
  elif [ "${3:-}" = note ]; then res "$1: previous images left on the disk:$left (a rollback: the older installer's way)"
  else res "$1: FAIL IMG-PREV-LEFT previous images left on the disk, used by no container:$left"; fi
}
oi_pre() { # Id образов, которыми пользуются контейнеры панели, и имён образов — до обновления
  { docker ps -a --format '{{.Names}}' | grep -E '^(awg-router|amnezia-awg2)' | while read -r n; do docker container inspect -f '{{.Image}}' "$n"; done
    for n in awg-router:latest awg-router-net amnezia-awg2; do docker image inspect -f '{{.Id}}' "$n" 2>/dev/null; done
  } 2>/dev/null | sort -u >"$LOGS/oi-pre"
  [ -f "$LOGS/app-image" ] && grep -vxF -f "$LOGS/app-image" "$LOGS/oi-pre" >"$LOGS/oi-pre.t" && mv "$LOGS/oi-pre.t" "$LOGS/oi-pre"
  true
}
oi_upd() { # $1 архив, $2 версия, $3 метка: обновление (upd) и прежние образы после
  oi_pre; upd "$1" "$2"
  oi_prev "$3" "$LOGS/oi-pre" "$([ "$2" = 1.26.0 ] && echo note)"
}
oi_left() { # $1 метка: образы панели и выпусков (и безымянные), которыми не пользуется ни один контейнер, кроме образа под
  # именем панели, — FAIL IMG-LEFT (круг 2: после исправления 94cd7a9 их быть не должно и после обрыва, и после отката)
  local cur id n left=""
  cur=$(docker image inspect -f '{{.Id}}' awg-router:latest 2>/dev/null)
  for id in $(docker images -q --no-trunc 2>/dev/null | sort -u); do
    [ "$id" = "$cur" ] && continue
    [ -n "$(docker ps -aq --filter "ancestor=$id" 2>/dev/null)" ] && continue
    n=$(docker image inspect -f '{{join .RepoTags ","}} {{join .RepoDigests ","}}' "$id" 2>/dev/null)
    case "$n" in *awg-router*|*amnezia*|" ") left="$left ${id:7:12}[${n// /}]" ;; esac
  done
  if [ -z "$left" ]; then res "$1: no image of ours left without a container (as it must)"
  else res "$1: FAIL IMG-LEFT images of ours used by no container:$left"; fi
}
oi_kept() { # $1 метка: после удаления «оставить»: имени панели нет; свой контейнер держит свой образ под amnezia-awg2; образ
  # контейнера не панелью — его; в режиме хоста — ни одного образа панели
  local lat img amn app
  lat=$(docker image inspect -f '{{.Id}}' awg-router:latest 2>/dev/null)
  [ -z "$lat" ] && res "$1: the panel image name is gone (as it must)" || res "$1: FAIL the panel image name awg-router:latest is still there (${lat:7:12})"
  img=$(docker container inspect -f '{{.Image}}' amnezia-awg2 2>/dev/null); amn=$(docker image inspect -f '{{.Id}}' amnezia-awg2 2>/dev/null)
  app=$(cat "$LOGS/app-image" 2>/dev/null)
  case "$MODE" in
    own) if [ -n "$img" ] && [ "$img" = "$amn" ]; then res "$1: the kept container keeps its image under amnezia-awg2 ($(cst amnezia-awg2))"
         else res "$1: FAIL the kept container's image ${img:7:12} has not the name amnezia-awg2 (it is on ${amn:7:12})"; fi ;;
    app) [ -n "$app" ] && [ "$amn" = "$app" ] && res "$1: the image amnezia-awg2 is the app's still" \
           || res "$1: FAIL the image amnezia-awg2 is ${amn:7:12}, the app's was ${app:7:12}" ;;
    host) [ -z "$amn$(docker images -q --filter reference='awg-router*')" ] && res "$1: no image of the panel left" \
           || res "$1: FAIL images left: $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'awg-router|amnezia' | tr '\n' ' ')" ;;
  esac
  res "$1: images now: [$(docker images --format '{{.Repository}}:{{.Tag}}={{.ID}}' | grep -E 'awg-router|amnezia' | tr '\n' ' ')] dangling=$(docker images -qf dangling=true | wc -l)"
}

oi_chain() {
  case "$1" in
    oiup)
      ufw_on
      install_from_rel; prep 1.26.0 || return 1; state "1.26.0"
      oi_upd br 1.27.0 "1.26.0 → the branch"
      wg_up || return 1
      ss_on
      oi_pre; ss_upd brx 1.27.0 "update to another image (WireGuard and SOCKS5 on)"; oi_prev "update to another image" "$LOGS/oi-pre"
      wgst "after the update to another image"; wwin "after the update to another image"
      reboot_emu; wg_back "after the reboot"
      oi_pre; ss_rb "rollback to 1.26.0"; oi_prev "rollback to 1.26.0" "$LOGS/oi-pre" note; wg_after_rollback "rollback to 1.26.0"
      oi_pre; ss_fwd "forward again"; oi_prev "forward again" "$LOGS/oi-pre"; wg_back "forward again"
      oi_left "forward again"
      uninst; oi_kept "after the uninstall (keep)"
      reboot_emu; oi_kept "after the uninstall (keep), reboot" ;;
    oicut)
      ufw_on
      install_from_rel; prep 1.26.0 || return 1
      case "${CUT:-i1}" in
        r*) oi_upd br 1.27.0 "1.26.0 → the branch"; wg_up || return 1; ss_on
            oi_pre; cutrun "$CUT" rel 1.26.0; oi_prev "cut $CUT: rolled back" "$LOGS/oi-pre" note
            wg_after_rollback "cut $CUT: rolled back"; ss_gone "cut $CUT: rolled back" kept
            oi_upd br 1.27.0 "cut $CUT: forward again"; wg_back "cut $CUT: forward again"; oi_left "cut $CUT: forward again" ;;
        *)  if [ "${CUTFROM:-26}" = 27 ]; then
              oi_upd br 1.27.0 "1.26.0 → the branch"; wg_up || return 1; ss_on
              oi_pre; slow_on; cutrun "$CUT" brx 1.27.0
            else oi_pre; slow_on; cutrun "$CUT" br 1.27.0; fi
            slow_off; oi_prev "cut $CUT: end" "$LOGS/oi-pre"
            oi_left "cut $CUT: end"
            if [ -f "$LOGS/wgpk" ]; then wg_back "cut $CUT: end"; else wg_up || true; fi
            if [ "$(ssw)" = on ]; then ss_after "cut $CUT: end"; sstate "cut $CUT: end"; ss_img "cut $CUT: end" ""; fi ;;
      esac ;;
    oinoimg)
      install_from_rel; prep 1.26.0 || return 1
      oi_snap; upd nobuild 1.26.0; oi_same "no ready image, the build fails (from 1.26.0)"
      res "oinoimg: the installer said: $(grep -E 'Could not download|building it here|Build failed|Not enough' "$(lastlog nobuild)" | cut -c1-120 | tr '\n' ';')"
      oi_upd nodl 1.27.0 "no ready image: built here"
      res "oinoimg: built here: $(grep -cE 'building it here|Building the panel' "$(lastlog nodl)") lines; label of the image: $(docker image inspect -f '{{index .Config.Labels "p25g"}}' awg-router:latest 2>/dev/null)"
      wg_up || return 1
      oi_snap; upd nobuild 1.27.0; oi_same "no ready image, the build fails (from the branch)"
      wgst "after the failed build"; wwin "after the failed build" ;;
    oissh)
      install_from_rel; prep 1.26.0 || return 1
      oi_pre; slow_on; sshrun "${CUT:-i2}" br 1.27.0; slow_off; oi_prev "ssh ${CUT:-i2}" "$LOGS/oi-pre"
      wg_up || true ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
