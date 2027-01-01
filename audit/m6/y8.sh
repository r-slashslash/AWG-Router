# shellcheck shell=bash
# ВРЕМЕННЫЙ стенд проверки Я, часть 8а (установщик). Подключается из st.sh. Цепочки (задания — jobs8.json):
#   y8pipe  — вывод установщика в трубу, и читатель ушёл на словах VAR («+» — пробел): MV=1 — переход в режим хоста, иначе обновление
#   y8ssh   — ssh без терминала (ssh root@сервер "awg-router update"), связь оборвалась на словах VAR
#   y8rec   — reconfigure без терминала: что стало с прежними ответами (контейнер «как есть», amneziawg-go, только SSH)
#   y8path  — установка из «su» без тире: в PATH нет /usr/sbin; ufw включён; VAR=ctl — с обычным PATH
#   y8mute  — dockerd завис (SIGSTOP): info, update, uninstall — сколько ждут и что говорят
#   y8env   — папка панели на полном диске: та же установка ещё раз, что осталось в .env
#   y8oracle— облачный образ с закрытым INPUT (как у Oracle): новая установка, снаружи — панель и сервер
#   y8nat   — сайты «какой мой IP» закрыты, у сервера частный адрес: что попало в .env и в конфиг клиента
#   y8cb    — Ctrl+C во время сборки образа: кончилась ли сборка сама, чей образ под именем панели
#   y8dock  — Docker перезапущен посреди обновления (как unattended-upgrades) на словах VAR
#   y8nopy  — новая панель не запускается вовсе («up» отказал сразу): FROMV 26 | 27
#   y8cmd   — команды awg-router: не от root, лишнее слово, Docker лежит, нет .env, панель лежит
#   y8ten   — десять обновлений туда и обратно: место на диске и образы
#   y8bad   — обновление, пока сервер AmneziaWG лежит из-за негодной маскировки (Я6а.01); y8utf — байт не в UTF-8 в awg0.conf (Я6а.12)
#   y8snap, y8podman, y8cenv — Docker из snap; podman-docker; COMPOSE_* в окружении
#   y8clean, y8after, y8cutvm, y8again, y8gone — чистая система в виртуальной машине (audit/ya8a/vm.sh): установка, после перезагрузки, обрыв питания, та же команда, удаление
# Удалить с веткой audit-tmp-ya-8a.
y8_nc() { tr -d '\r\000' <"$1" | sed 's/\x1b\[[0-9;]*m//g; s/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | grep -vE '^ *$|Password:|Link:|ssh -N|https?://<ip>|http://127'; }
y8_up() { install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up; appkey >"$LOGS/hostkey"; return 0; }
y8_cs() { res "$1: containers=[$(docker ps -a --format '{{.Names}}={{.State}}' 2>/dev/null | grep -E 'awg|amnezia' | sort | tr '\n' ' ')] policy: panel=$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' awg-router 2>/dev/null) marks=[$(ls "$DIR/data" 2>/dev/null | grep -xE 'mode-from|host-move|port-change.json|installing|old-images' | tr '\n' ' ')] images=[$(for c in awg-router awg-router-net amnezia-awg2 awg-router-wg; do printf '%s:%s ' "${c#awg-router}" "$(docker inspect -f '{{.Image}}' $c 2>/dev/null | cut -c8-13)"; done)] files=$(sha256sum "$DIR/IMAGES" 2>/dev/null | cut -c1-6) mode=$(envget AWG_MODE) helper=$([ -x /usr/local/bin/awg-router ] && echo yes || echo no) panel=$(ver 2>/dev/null)"; }
y8_same() { # $1 метка, $2… та же команда ещё раз
  local l=$1 rc t; shift
  c5_run "$LOGS/y8same.log" "$@"; rc=$?; y8_nc "$LOGS/y8same.log" | tail -n 12 | sed 's/^/again says: /'
  t=$(wait_panel 1.27.0 120); res "$l: the same command again rc=$rc, the panel after ${t}s"; c5_after "$l: the same command again" 120; y8_cs "$l: the same command again"
}
y8_out() { ip netns exec ucli timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null && echo open || echo closed; }   # TCP снаружи — из сети клиента
y8_outnet() { # сеть «снаружи» без клиента
  ip netns add ucli 2>/dev/null; ip link add uc0 type veth peer name uc1 2>/dev/null; ip link set uc1 netns ucli 2>/dev/null
  ip addr add 10.251.0.1/30 dev uc0 2>/dev/null; ip link set uc0 up
  ip netns exec ucli sh -c "ip addr add 10.251.0.2/30 dev uc1; ip link set uc1 up; ip link set lo up; ip route add $(hostip)/32 via 10.251.0.1" 2>/dev/null
}
y8_un() { python3 "$HERE/ptyrun.py" "$LOGS/un.log" 1200 "awg-router uninstall" 'Type yes: =>yes\n' 'The AmneziaWG server in(?s:.*)Enter a number \[1\]: =>2\n' 'Panel settings in(?s:.*)Enter a number \[1\]: =>2\n'; }
y8_nodocker() { # на своей одноразовой машине GitHub: пакеты Docker долой
  systemctl stop docker docker.socket containerd; apt-get purge -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin docker.io containerd >/dev/null 2>&1; hash -r
}
y8_snap() { # $1 файл: вся система глазами удаления
  {
    find /etc /usr/local /opt /root /var/lib/awg-router /lib/systemd/system /usr/share/keyrings -xdev \( -path "$DIR" -o -path "$LOGS" -o -path /root/src -o -path /root/py -o -path /root/wrap -o -path /root/.cache \) -prune -o \( -type f -o -type l \) -printf 'file %p\n' 2>/dev/null | grep -vE '/etc/(alternatives|rc[0-9S].d|ssl/certs|ld.so.cache|mtab|resolv)|machine-id|\.dpkg|/etc/docker/key|ssh_host'
    dpkg-query -W -f='pkg ${Package} ${db:Status-Abbrev}\n' | grep ' ii' ; apt-mark showmanual 2>/dev/null | sed 's/^/manual /'
    systemctl list-unit-files --state=enabled --no-legend 2>/dev/null | awk '{print "enabled " $1}'
    ip rule show | sed 's/^/rule /'; ip route show table all 2>/dev/null | grep -vE 'linkdown|proto kernel|^(broadcast|local|multicast|fe80|ff00|anycast)' | sed 's/^/route /'
    { iptables-save; ip6tables-save; } 2>/dev/null | grep -E '^[-:]' | sed 's/\[[0-9:]*\]//; s/^/ipt /' | grep -v 'DOCKER\|docker'
    nft list tables 2>/dev/null | sed 's/^/nft /'
    sysctl -a 2>/dev/null | grep -E '^(net\.(core|netfilter|ipv4\.(ip_forward|conf\.(all|default)|tcp_))|net.ipv6.conf.(all|default)|kernel\.panic) ?|^kernel.panic' | grep -vE 'nf_conntrack_count|random|tcp_mem|tcp_fastopen_key' | sed 's/^/sysctl /'
    lsmod | awk 'NR > 1 {print "mod " $1}'
    docker images --format 'image {{.Repository}}:{{.Tag}}' 2>/dev/null; docker volume ls -q 2>/dev/null | sed 's/^/volume /'; docker network ls --format 'network {{.Name}}' 2>/dev/null; docker ps -a --format 'container {{.Names}}' 2>/dev/null
    crontab -l 2>/dev/null | sed 's/^/cron /'
  } | sort -u >"$1"
}

y8_chain() {
  local t rc log cmd rd k n0 pp ap w
  case "$1" in
    y8pipe)
      y8_up || return 1; log="$LOGS/y8pipe.log"; w=$(echo "${VAR:-Starting}" | tr + ' '); [ -p /run/y8.fifo ] || mkfifo /run/y8.fifo; base; wgbase
      python3 - "$log" "$w" <<'PY' &
import sys
log, word = sys.argv[1:3]
with open("/run/y8.fifo", errors="replace") as f, open(log, "w") as o:
    for ln in f:
        o.write(ln); o.flush()
        if word in ln:
            break
PY
      rd=$!
      if [ "${MV:-0}" = 1 ]; then cmd="env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure"; else cmd="env AWGR_SRC_URL=file://$LOGS/bpx.tgz awg-router update"; fi
      # shellcheck disable=SC2086
      env --default-signal=PIPE timeout 900 $cmd </dev/null >/run/y8.fifo 2>&1; rc=$?; wait "$rd"; hide_secrets "$DIR"; y8_nc "$log" | tail -n 6 | sed 's/^/says: /'
      res "y8pipe: the reader left at «$w»: the installer rc=$rc (141 — killed by the pipe), alive: $(pgrep -f install.sh >/dev/null && echo yes || echo no)"
      y8_cs "y8pipe: right after"; c5_after "y8pipe: 100 s without anybody" 100; reboot_emu; sleep 30; c5_after "y8pipe: after a reboot" 60; y8_cs "y8pipe: after a reboot"
      # shellcheck disable=SC2086
      y8_same "y8pipe" $cmd ;;
    y8ssh)
      y8_up || return 1; log="$LOGS/y8ssh.log"; w=$(echo "${VAR:-Starting}" | tr + ' '); mkdir -p /root/.ssh; chmod 700 /root/.ssh
      [ -f /root/.ssh/y8 ] || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/y8; cat /root/.ssh/y8.pub >>/root/.ssh/authorized_keys; systemctl start ssh 2>/dev/null; base; wgbase
      if [ "${MV:-0}" = 1 ]; then cmd="env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure"; else cmd="env AWGR_SRC_URL=file://$LOGS/bpx.tgz awg-router update"; fi
      # shellcheck disable=SC2029
      ssh -i /root/.ssh/y8 -o StrictHostKeyChecking=no -o BatchMode=yes root@127.0.0.1 "$cmd" </dev/null >"$log" 2>&1 &
      python3 "$HERE/cut.py" "l:${VAR:-Starting}" ssh $! "$log" 900 | tee -a "$LOGS/results.txt"
      for t in $(seq 1 420); do pgrep -f install.sh >/dev/null || break; sleep 1; done; hide_secrets "$DIR"
      res "y8ssh: no terminal, the connection dropped at «$w»: the installer lived ${t}s more; the panel's image now $(docker inspect -f '{{.Image}}' awg-router 2>/dev/null | cut -c8-19), wanted $(docker image inspect -f '{{.Id}}' "${PANELX_REF:-none}" 2>/dev/null | cut -c8-19)"
      # shellcheck disable=SC2086
      y8_cs "y8ssh: after"; c5_after "y8ssh: 100 s without anybody" 100; y8_same "y8ssh" $cmd ;;
    y8rec)
      app_container || return 1; c5_unpack
      env AWGR_MODE=container AWGR_APP=keep AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1; res "y8rec: a new install, answers: this container as it is, only SSH, amneziawg-go: rc=$?"; hide_secrets "$DIR"
      prep 1.27.0 || return 1
      y8_v() { echo "AWG_APP=$(envget AWG_APP) PANEL_ACCESS=$(envget PANEL_ACCESS) PANEL_HOST=$(envget PANEL_HOST) TLS_MODE=$(envget TLS_MODE) port=$(envget PANEL_PORT) listens=[$(ss -Hltn | awk '{print $4}' | grep ":$(envget PANEL_PORT)\$" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*:/<ip>:/' | tr '\n' ' ')] module=$([ -d /sys/module/amneziawg ] && echo loaded || echo no) dkms=$(dpkg-query -W -f='${db:Status-Abbrev}' amneziawg-dkms 2>/dev/null) server container: $(docker ps -a --format '{{.Names}}={{.State}}' | grep amnezia | tr '\n' ' ')"; }
      res "y8rec: before: $(y8_v)"; log="$LOGS/y8rec.log"; base
      setsid -w timeout 1500 awg-router reconfigure </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | head -n 70 | sed 's/^/says: /'
      res "y8rec: awg-router reconfigure without a terminal and without words: rc=$rc"; res "y8rec: after: $(y8_v)"
      t=$(wait_s2 150) && res "y8rec: the client reaches S2 (${t}s)" || res "y8rec: the client does NOT reach S2"; win "y8rec" ;;
    y8rech)    # режим хоста, рядом чужой контейнер; reconfigure без терминала — сервер хоста остаётся, контейнер не тронут
      y8_up || return 1; docker run -d --name amnezia-awg2 --entrypoint sh awg-router:latest -c 'mkdir -p /opt/amnezia/awg; echo x >/opt/amnezia/awg/awg0.conf; sleep 99999' >/dev/null
      y8_v() { echo "AWG_MODE=$(envget AWG_MODE) PANEL_ACCESS=$(envget PANEL_ACCESS) port=$(envget PANEL_PORT) the host's server: $(systemctl is-active awg-quick@awg0) $(systemctl is-enabled awg-quick@awg0) keys $(sha256sum /etc/amnezia/amneziawg/awg0.conf | cut -c1-8); containers: $(docker ps -a --format '{{.Names}}={{.State}}' | grep amnezia | tr '\n' ' ')"; }
      res "y8rech: before: $(y8_v)"; log="$LOGS/y8rech.log"; base; wgbase
      setsid -w timeout 1500 awg-router reconfigure </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | head -n 60 | sed 's/^/says: /'
      res "y8rech: awg-router reconfigure without a terminal: rc=$rc"; res "y8rech: after: $(y8_v)"; c5_after "y8rech"; return 0 ;;
    y8dirup)   # 1.26.0 уже стоит в папке с пробелом: обновление до ветки не останавливать
      DIR="/opt/my panel"; install_from_rel; wait_panel 1.26.0 120 >/dev/null; res "y8dirup: installed: $(ver) in [$DIR]"; log="$LOGS/y8dirup.log"
      env AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 8 | sed 's/^/says: /'
      wait_panel 1.27.0 120 >/dev/null; res "y8dirup: update rc=$rc: the panel $(ver), containers: $(docker ps -a --format '{{.Names}}={{.State}}' | grep -E 'awg|amnezia' | tr '\n' ' ')" ;;
    y8path)
      ufw_on; y8_outnet; c5_unpack; log="$LOGS/y8path.log"; k="PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"; [ "${VAR:-}" = ctl ] && k="PATH=$PATH"
      env -i HOME=/root "$k" AWGR_SRC_URL="file://$LOGS/br.tgz" AWGR_INSTALL="$([ "$MODE" = host ] && echo host || echo container)" AWGR_ACCESS=public AWGR_ENGINE=go bash -c "cat $SRC/install.sh | bash" >"$log" 2>&1 </dev/null; rc=$?
      hide_secrets "$DIR"; y8_nc "$log" | sed 's/^/says: /' | head -n 70; pp=$(envget PANEL_PORT)
      res "y8path ${VAR:-su}: rc=$rc; ufw: $(ufw status | grep -E "^($pp|80)/tcp" | grep -vc v6) of 2 rules for the panel; from outside the panel's port is $(y8_out "$(hostip)" "$pp"); from the server itself $(timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$pp" 2>/dev/null && echo open || echo closed)"
      res "y8path ${VAR:-su}: words about it: $(y8_nc "$log" | grep -iE 'ufw|firewall|ifb|nft|not available' | tr '\n' '|' | cut -c1-400)"
      wait_panel 1.27.0 120 >/dev/null; res "y8path: switch AmneziaWG on: $(api PUT server '{"awg_on": true, "wg": {"on": true}}' | cut -c1-80)"; sleep 20; ap=$(api GET server | jqp 'd.get("port")')
      res "y8path ${VAR:-su}: ufw lets the AmneziaWG port in: $(ufw status | grep -E "^$ap/udp" | grep -vc v6)"
      env -i HOME=/root "$k" TERM=dumb python3 "$HERE/ptyrun.py" "$LOGS/un.log" 900 "awg-router uninstall" 'Type yes: =>yes\n' 'The AmneziaWG server in(?s:.*)Enter a number \[1\]: =>2\n' 'Panel settings in(?s:.*)Enter a number \[1\]: =>2\n'; rc=$?; y8_nc "$LOGS/un.log" | tail -n 14 | sed 's/^/uninstall says: /'
      res "y8path ${VAR:-su}: remove everything rc=$rc; left: ufw rules of ours $(ufw show added | grep -c awg-router), nft tables [$(nft list tables | grep awgr | tr '\n' ' ')], links [$(ls /sys/class/net | grep -E '^awg' | tr '\n' ' ')], iptables $(iptables-save | grep -cE 'awg0|awgw0|awgs0|awgr')" ;;
    y8mute)
      # VAR=hard — Docker не отпускает и SIGCONT от systemd: служба ждёт свой срок и убивает его; иначе — отвис на SIGTERM
      y8_stop() { k=$(pgrep -x dockerd | head -1); kill -STOP "$k"; [ "${VAR:-}" = hard ] && { python3 -c 'import os,sys,signal,time
while True:
    try: os.kill(int(sys.argv[1]), signal.SIGSTOP)
    except OSError: break
    time.sleep(0.001)' "$k" & }; sleep 1; }
      y8_cont() { pkill -f 'signal.SIGSTOP'; kill -CONT "$k" 2>/dev/null; }
      y8_up || return 1
      for w in "awg-router info" "env AWGR_SRC_URL=file://$LOGS/bpx.tgz awg-router update" "awg-router restart" "awg-router logs"; do
        log="$LOGS/y8mute.log"; base; wgbase; y8_stop; n0=$(date +%s)
        # shellcheck disable=SC2086
        timeout -k 5 240 $w </dev/null >"$log" 2>&1; rc=$?; y8_cont; hide_secrets "$DIR"; y8_nc "$log" | head -n 12 | sed 's/^/says: /'
        res "y8mute: Docker hangs: «${w##*awg-router }»: rc=$rc after $(( $(date +%s) - n0 ))s (124 — still waiting at 240 s); the last words: $(y8_nc "$log" | tail -n 2 | tr '\n' '|' | cut -c1-200)"; pkill -9 -f install.sh; sleep 8
        y8_cs "y8mute: after «${w##*awg-router }»"; t=$(wait_s2 120) && res "y8mute: after «${w##*awg-router }»: S2 (${t}s)" || res "y8mute: after «${w##*awg-router }»: S2 NOT reached"
        case "$w" in *update) c5_after "y8mute: after the update" 60 ;; esac
      done
      y8_stop; n0=$(date +%s); timeout -k 5 240 python3 "$HERE/ptyrun.py" "$LOGS/y8mute-un.log" 230 "awg-router uninstall" 'Type yes: =>yes\n' 'Enter a number \[1\]: =>1\n'; rc=$?; y8_cont; pkill -9 -f install.sh
      res "y8mute: Docker hangs: uninstall: rc=$rc after $(( $(date +%s) - n0 ))s; says: $(y8_nc "$LOGS/y8mute-un.log" | grep -v ptyrun | tail -n 4 | tr '\n' '|' | cut -c1-200)"
      sleep 10; c5_after "y8mute: Docker answers again" 90; y8_cs "y8mute: end" ;;
    y8late)    # исправления Я, 6б: Docker ещё запускается (как сразу после загрузки: сокет вопрос уже принял) — не перезапускать его, а дождаться
      y8_up || return 1; mkdir -p /etc/systemd/system/docker.service.d; printf '[Service]\nExecStartPre=/bin/sleep %s\n' "${LATE:-45}" >/etc/systemd/system/docker.service.d/slow.conf; systemctl daemon-reload
      systemctl restart --no-block docker; sleep 5; res "y8late: the service is $(systemctl is-active docker), the socket $(systemctl is-active docker.socket)"; log="$LOGS/y8late.log"; n0=$(date +%s)
      AWGR_SRC_URL="file://$LOGS/bpx.tgz" timeout 900 awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | head -n 20 | sed 's/^/says: /'
      res "y8late: the update rc=$rc in $(( $(date +%s) - n0 ))s, restarted by the installer: $(grep -c 'restarting it' "$log"), starts of Docker: $(journalctl -u docker --since "@$n0" --no-pager | grep -c 'Starting docker')"; c5_after "y8late" 120; y8_cs "y8late" ;;
    y8num)     # исправления Я, 6б (Я8б.14): негодное число в .env — панель работает, причина в её журнале
      y8_up || return 1
      for w in "ACME_HTTP_PORT=" "RECONCILE_INTERVAL=" "SNI_PROXY_PORT=auto" "RECONCILE_INTERVAL=0" "EXIT_ENGINE=amneziawg" "PANEL_PORT=99999" "AWG_INIT_PORT=x"; do
        cp "$DIR/.env" /root/env.keep; echo "$w" >>"$DIR/.env"; (cd "$DIR" && docker compose up -d --no-build --force-recreate >/dev/null 2>&1); sleep 40
        res "y8num: «$w»: the panel $(ver || echo NONE), $(docker exec awg-router ls /data/status.json 2>/dev/null || echo 'no status'), restarts $(docker inspect -f '{{.RestartCount}}' awg-router), CPU $(docker stats --no-stream --format '{{.CPUPerc}}' awg-router 2>/dev/null), said: $(docker logs awg-router 2>&1 | grep -a 'is not valid' | sort -u | head -2 | tr '\n' '|')"; cp /root/env.keep "$DIR/.env"
      done; upd bpx 1.27.0 ;;
    y8leave)   # исправления Я, 6б (Я13а.09): режим хоста, AmneziaWG выключен человеком, Docker не отдаёт вход SOCKS5 — откат не состоялся, AmneziaWG остался выключен
      y8_up || return 1; ss_on; sleep 5; res "y8leave: AmneziaWG off: $(api PUT server '{"awg_on": false}' | cut -c1-80)"; sleep 10
      y8_v() { echo "awg0 $([ -d /sys/class/net/awg0 ] && echo up || echo down), its port $(ss -Hlun | grep -c ":$(sed -n 's/^ListenPort *= *//p' "$HOSTCONF")\b"), off mark $([ -f "$DIR/data/awg-off.json" ] && echo there || echo none), the WireGuard service $(systemctl is-active awg-router-wg), SOCKS5 $(cst awg-router-socks), the panel $(ver || echo NONE)"; }
      res "y8leave: before: $(y8_v)"; k=$(docker inspect -f '{{.Id}}' awg-router-socks); ls "/var/lib/docker/containers/$k" | head; touch "/var/lib/docker/containers/$k/stuck"; chattr +i "/var/lib/docker/containers/$k/stuck"
      log="$LOGS/y8leave.log"; AWGR_SRC_URL="$REL_URL" timeout 1200 awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 20 | sed 's/^/says: /'
      sleep 20; res "y8leave: the rollback that could not be: rc=$rc"; res "y8leave: after: $(y8_v)"; y8_cs "y8leave: after"
      chattr -i "/var/lib/docker/containers/$k/stuck"; sleep 60; res "y8leave: a minute later: $(y8_v)"
      AWGR_SRC_URL="$REL_URL" timeout 1200 awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 12 | sed 's/^/says: /'; wait_panel 1.26.0 120 >/dev/null; res "y8leave: then the rollback rc=$rc: $(y8_v)"; c5_after "y8leave: on 1.26.0" 90 ;;
    y8env)
      truncate -s 90M /root/panel.img; mkfs.ext4 -q -F /root/panel.img; mkdir -p "$DIR"; mount -o loop /root/panel.img "$DIR"      # lost+found остаётся: установщику он не мешает
      y8_up || return 1; printf 'EXIT_ENGINE=go\nSNI_PROXY_PORT=10444\nACME_HTTP_PORT=8080\n' >>"$DIR/.env"; cp "$DIR/.env" "/root/env.before"
      dd if=/dev/zero of="$DIR/fill" bs=4k 2>/dev/null; cat /dev/zero >>"$DIR/fill" 2>/dev/null; df -Pk "$DIR" | tail -1; log="$LOGS/y8env.log"
      y8_gone() { for k in EXIT_ENGINE SNI_PROXY_PORT ACME_HTTP_PORT; do grep -q "^$k=" "$DIR/.env" || printf '%s ' "$k"; done; }
      c5_run "$log" env AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; y8_nc "$log" | tail -n 25 | sed 's/^/says: /'
      res "y8env: the panel's disk is full, the installer again: rc=$rc; .env $(stat -c %s "/root/env.before") → $(stat -c %s "$DIR/.env") bytes, .env.bak $(stat -c %s "$DIR/.env.bak" 2>/dev/null) bytes; written by hand and gone: [$(y8_gone)]; other lines changed: $(diff <(grep -v '^#' "/root/env.before" | sort) <(grep -v '^#' "$DIR/.env" | sort) | grep -cE '^[<>] (PANEL|PUBLIC|AWG)')"
      truncate -s 0 "$DIR/fill"; t=$(wait_panel 1.27.0 60); y8_cs "y8env: after"; c5_run "$log" env AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; res "y8env: room again, the installer again rc=$?; by hand and gone: [$(y8_gone)]" ;;
    y8oracle)
      y8_outnet; k=$(hostip)
      iptables -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT; iptables -A INPUT -p icmp -j ACCEPT; iptables -A INPUT -i lo -j ACCEPT
      iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT; iptables -A INPUT -j REJECT --reject-with icmp-host-prohibited; iptables -A FORWARD -j REJECT --reject-with icmp-host-prohibited
      c5_unpack; log="$LOGS/y8oracle.log"
      c5_run "$log" env AWGR_INSTALL="$([ "$MODE" = host ] && echo host || echo container)" AWGR_ACCESS=public AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; y8_nc "$log" | tail -n 22 | sed 's/^/says: /'; pp=$(envget PANEL_PORT)
      res "y8oracle: rc=$rc; words about a firewall: $(y8_nc "$log" | grep -ciE 'firewall|iptables|port .*closed'); from outside: the panel's port $(y8_out "$k" "$pp"), port 80 (Let's Encrypt) $(y8_out "$k" 80), 22 $(y8_out "$k" 22)"
      prep 1.27.0; t=$(wait_s2 60) && res "y8oracle: AmneziaWG ($MODE) from outside: the client reaches S2 (${t}s)" || res "y8oracle: AmneziaWG ($MODE) from outside: the client does NOT get in"
      iptables -S INPUT | sed 's/^/INPUT: /' | head -20 ;;
    y8nat)
      for k in api.ipify.org ifconfig.me ipv4.icanhazip.com; do echo "127.0.0.2 $k" >>/etc/hosts; done
      install_from "$LOGS/br.tgz"; y8_nc "$LOGS/install.log" | grep -iE 'address' | sed 's/^/says: /'
      res "y8nat: the address sites are closed; this machine's own address is private: $(hostip | sed -E 's/\.[0-9]+\.[0-9]+$/.x.x/'); .env PUBLIC_HOST=$(grep '^PUBLIC_HOST=' "$DIR/.env" | cut -d= -f2 | sed -E 's/\.[0-9]+\.[0-9]+$/.x.x/'); a warning: $(y8_nc "$LOGS/install.log" | grep -ciE 'private|could not detect|check the address|is an inner one'), a tick next to it: $(y8_nc "$LOGS/install.log" | grep -c '✓.*[Aa]ddress')"
      on_new; wait_panel 1.27.0 60 >/dev/null; k=$(api POST users '{"name":"y8"}' | jqp 'd["public_key"]')
      res "y8nat: Endpoint in the client's config: $(api GET "users/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$k")/config" | jqp 'd["conf"]' | sed -n 's/^Endpoint *= *//p' | sed -E 's/\.[0-9]+\.[0-9]+:/.x.x:/'); the panel says about it: $(api GET state | python3 -c 'import json,sys; t=json.dumps(json.load(sys.stdin)); print("nat" in t.lower())')" ;;
    y8cb)
      y8_up || return 1; k=$(docker image inspect -f '{{.Id}}' awg-router:latest | cut -c8-19); log="$LOGS/y8cb.log"; n0=$(date +%s)
      python3 "$HERE/ptyrun.py" "$log" 900 "env AWGR_SRC_URL=file://$LOGS/nodl.tgz awg-router update" 'Building the panel=>\x03'; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 8 | sed 's/^/says: /'
      sleep 3; res "y8cb: Ctrl+C at «Building the panel» (after $(( $(date +%s) - n0 ))s): rc=$rc; right after: installer $(pgrep -f 'install.sh' >/dev/null && echo alive || echo gone), docker build $(pgrep -f 'docker(-buildx)? build|buildx build' >/dev/null && echo RUNNING || echo gone)"
      for t in $(seq 1 600); do pgrep -f 'docker(-buildx)? build|buildx build' >/dev/null || break; sleep 1; done
      res "y8cb: the build went on for ${t}s more; the image under the panel's name: $k → $(docker image inspect -f '{{.Id}}' awg-router:latest | cut -c8-19); the running panel $(docker inspect -f '{{.Image}}' awg-router | cut -c8-19)"
      y8_cs "y8cb: after"; awg-router password >"$LOGS/y8pw.log" 2>&1; hide_secrets "$DIR"; sleep 15; res "y8cb: then awg-router password: the running panel $(docker inspect -f '{{.Image}}' awg-router | cut -c8-19), $(ver)" ;;
    y8dock)
      y8_up || return 1; log="$LOGS/y8dock.log"; base; wgbase; w=$(echo "${VAR:-Updating}" | tr + ' ')
      setsid -w env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update </dev/null >"$log" 2>&1 & rd=$!
      for t in $(seq 1 6000); do grep -q "$w" "$log" && break; sleep 0.1; done; sleep "${LATE:-1}"; systemctl restart docker; res "y8dock: Docker restarted ${LATE:-1}s after «$w»"
      wait "$rd"; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 16 | sed 's/^/says: /'; res "y8dock: the update rc=$rc"; y8_cs "y8dock: after"; c5_after "y8dock: after" 150; y8_same "y8dock" env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update ;;
    y8nopy)
      if [ "${FROMV:-27}" = 26 ]; then install_from_rel; prep 1.26.0 || return 1; k=1.26.0; else y8_up || return 1; k=1.27.0; fi
      log="$LOGS/y8nopy.log"; base; AWGR_SRC_URL="file://$LOGS/nopy.tgz" timeout 1200 awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 18 | sed 's/^/says: /'
      t=$(wait_panel "$k" 60); res "y8nopy from $k: rc=$rc; the panel now: $(ver 2>/dev/null || echo NONE)"; y8_cs "y8nopy: right after"; t=$(wait_s2 90) && res "y8nopy: the client reaches S2 (${t}s)" || res "y8nopy: the client does NOT reach S2"; win "y8nopy"
      reboot_emu; sleep 40; y8_cs "y8nopy: after a reboot"; t=$(wait_s2 60) && res "y8nopy: after a reboot: S2 (${t}s)" || res "y8nopy: after a reboot: S2 NOT reached" ;;
    y8cmd)
      y8_up || return 1; echo '{"secret": "x"}' >"$DIR/data/totp.json"; chmod 600 "$DIR/data/totp.json"
      for w in info "2fa-off" password restart update reconfigure uninstall install-kernel logs; do
        log="$LOGS/y8cmd.log"; n0=$(date +%s); runuser -u nobody -- env HOME=/tmp timeout 60 awg-router "$w" </dev/null >"$log" 2>&1; rc=$?
        res "y8cmd: not root: $w: rc=$rc $(( $(date +%s) - n0 ))s: $(y8_nc "$log" | tail -n 4 | tr '\n' '|' | cut -c1-260)"
      done
      res "y8cmd: after «2fa-off» of not root the second factor's file is $([ -f "$DIR/data/totp.json" ] && echo STILL THERE || echo gone)"; mv -f "$DIR/data/totp.json" "$LOGS/totp.away" 2>/dev/null
      for w in "infoo" "update now" "-h" "--help" "help" ""; do
        # shellcheck disable=SC2086
        AWGR_SRC_URL="file://$LOGS/br.tgz" timeout 120 awg-router $w </dev/null >"$LOGS/y8cmd.log" 2>&1; rc=$?; res "y8cmd: «$w»: rc=$rc: $(y8_nc "$LOGS/y8cmd.log" | tail -n 2 | tr '\n' '|' | cut -c1-200)"; done
      k=$(envget PANEL_PASSWORD); docker stop awg-router >/dev/null; awg-router info >"$LOGS/y8cmd.log" 2>&1; res "y8cmd: info, the panel stopped: rc=$?: $(y8_nc "$LOGS/y8cmd.log" | tr '\n' '|' | cut -c1-200)"
      systemctl stop docker docker.socket; for w in info password restart logs; do timeout 60 awg-router "$w" >"$LOGS/y8cmd.log" 2>&1 </dev/null; rc=$?; hide_secrets "$DIR"; res "y8cmd: Docker stopped: $w: rc=$rc: $(y8_nc "$LOGS/y8cmd.log" | tail -n 4 | tr '\n' '|' | cut -c1-260)"; done
      res "y8cmd: the password in .env after it: $([ "$k" = "$(envget PANEL_PASSWORD)" ] && echo the same || echo NEW)"; systemctl start docker.socket docker; sleep 5; docker start awg-router >/dev/null; sleep 12
      res "y8cmd: Docker is back: the password that was shown opens the panel: $([ -n "$(ver)" ] && echo yes || echo NO); the one before it: $(sed -i "s/^PANEL_PASSWORD=.*/PANEL_PASSWORD=$k/" "$DIR/.env"; [ -n "$(ver)" ] && echo yes || echo no)"
      mv "$DIR/.env" "$DIR/.env.away"; for w in info password; do timeout 60 awg-router "$w" >"$LOGS/y8cmd.log" 2>&1 </dev/null; rc=$?; hide_secrets "$DIR"; res "y8cmd: no .env: $w: rc=$rc: $(y8_nc "$LOGS/y8cmd.log" | tail -n 4 | tr '\n' '|' | cut -c1-260)"; done; ls -la "$DIR"/.env* | awk '{print $1, $5, $9}'; mv -f "$DIR/.env.away" "$DIR/.env" ;;
    y8ten)
      y8_up || return 1; y8_v() { echo "$(df -Pm / | awk 'NR==2 {print $3}') MB used, images $(docker images -aq | sort -u | wc -l), containers $(docker ps -aq | wc -l), volumes $(docker volume ls -q | wc -l), cache $(docker system df --format '{{.Type}}={{.Size}}' | tr '\n' ' ') panel folder $(du -sm "$DIR" | cut -f1) MB"; }
      docker volume create y8-mine >/dev/null; docker pull -q alpine:3 >/dev/null; res "y8ten: 0: $(y8_v)"
      for n0 in 1 2 3 4 5 6 7 8 9 10; do k=bpx; [ $((n0 % 2)) = 0 ] && k=br; AWGR_SRC_URL="file://$LOGS/$k.tgz" awg-router update </dev/null >"$LOGS/y8ten.log" 2>&1; rc=$?; sleep 12; res "y8ten: $n0: rc=$rc $(y8_v)"; done
      res "y8ten: another's image and volume: $(docker image inspect alpine:3 >/dev/null 2>&1 && echo there || echo GONE), $(docker volume inspect y8-mine >/dev/null 2>&1 && echo there || echo GONE)"; ls -la "$DIR/data" | awk '{print $5, $9}' | sort -rn | head -8; c5_after "y8ten: the end" 60 ;;
    y8bad)
      install_from_rel; prep 1.26.0 || return 1; k="$DIR/awg-server/data/awg0.conf"
      sed -i 's/^Jmin = .*/Jmin = 900/; s/^Jmax = .*/Jmax = 50/' "$k"; docker restart -t 2 amnezia-awg2 >/dev/null; sleep 8; res "y8bad: Jmin more than Jmax: awg0 $(docker exec amnezia-awg2 ip link show awg0 >/dev/null 2>&1 && echo up || echo DOWN), the container $(docker inspect -f '{{.State.Status}}' amnezia-awg2)"
      log="$LOGS/y8bad.log"; n0=$(date +%s); AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 24 | sed 's/^/says: /'
      res "y8bad: the update rc=$rc in $(( $(date +%s) - n0 ))s; the panel $(ver); awg0 $(docker exec amnezia-awg2 ip link show awg0 >/dev/null 2>&1 && echo up || echo DOWN)"; y8_cs "y8bad"; sed 's/^/awg-new.log: /' "$DIR/data/awg-new.log" 2>/dev/null | tail -5
      sed -i 's/^Jmin = .*/Jmin = 40/; s/^Jmax = .*/Jmax = 70/' "$k"; docker restart -t 2 amnezia-awg2 >/dev/null; t=$(wait_s2 120) && res "y8bad: the file put right by hand: S2 (${t}s)" || res "y8bad: the file put right by hand: S2 NOT reached"
      upd bpx 1.27.0; y8_cs "y8bad: the next update" ;;
    y8utf)
      if [ "${FROMV:-27}" = 26 ]; then install_from_rel; prep 1.26.0 || return 1; else y8_up || return 1; fi
      k="$DIR/awg-server/data/awg0.conf"; [ "$MODE" = host ] && k=$HOSTCONF
      sed -i '1a # \xcc\xee\xe9 \xf1\xe5\xf0\xe2\xe5\xf0' "$k"; base; res "y8utf: a comment in CP1251 in $(basename "$k"), no restart yet"; log="$LOGS/y8utf.log"
      AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 14 | sed 's/^/says: /'
      sleep 45; res "y8utf from ${FROMV:-27} ($MODE): the update rc=$rc, the panel $(ver)"; win "y8utf: 45 s after the update"; y8_cs "y8utf" ;;
    y8torn)    # списки пакетов порваны или пусты, как после потери питания; VAR — zeros, empty
      apt-get -o DPkg::Lock::Timeout=300 update -qq; n0=0
      for k in /var/lib/apt/lists/*_Packages /var/lib/apt/lists/*_Translation-en; do [ -s "$k" ] || continue; n0=$((n0+1)); w=$(stat -c %s "$k"); if [ "${VAR:-zeros}" = empty ]; then : >"$k"; else truncate -s $((w / 2)) "$k"; truncate -s "$w" "$k"; fi; done; rm -f /var/cache/apt/*.bin
      res "y8torn ${VAR:-zeros}: $n0 lists spoiled; apt-get update rc=$(apt-get update -qq >/dev/null 2>&1; echo $?); then apt-get install docker.io: $(apt-get install -s -qq docker.io 2>&1 | grep '^E:' | head -2 | tr '\n' '|' | cut -c1-200)"
      c5_unpack; log="$LOGS/y8torn.log"; c5_run "$log" env AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; hash -r; y8_nc "$log" | tail -n 16 | sed 's/^/says: /'
      res "y8torn ${VAR:-zeros}: rc=$rc; docker [$(command -v docker)]"; [ "$rc" = 0 ] && prep 1.27.0; return 0 ;;
    y8nocli)   # Debian 13: служба Docker стоит, а команды docker (пакет docker-cli) нет — как после обрыва между двумя пакетами
      DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends docker.io >/dev/null 2>&1; hash -r
      res "y8nocli: before: the docker command [$(command -v docker)], dockerd [$(command -v dockerd)], the service $(systemctl is-active docker)"
      c5_unpack; log="$LOGS/y8nocli.log"; c5_run "$log" env AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; hash -r; y8_nc "$log" | tail -n 30 | sed 's/^/says: /'
      res "y8nocli: rc=$rc; the docker command [$(command -v docker)]"; prep 1.27.0; y8_cs "y8nocli" ;;
    y8snap)
      y8_nodocker; for k in /usr/libexec/docker /usr/local/lib/docker /home/runner/.docker /root/.docker; do [ -e "$k" ] && mv "$k" "$k.away"; done
      snap install docker 2>&1 | tail -1; sleep 10; hash -r; ls -l /snap/bin/docker /usr/bin/snap /snap/bin | head -12; res "y8snap: readlink: [$(readlink -f "$(command -v docker)")] root [$(docker info -f '{{.DockerRootDir}}' 2>&1 | tail -1 | cut -c1-80)] PATH [$PATH]"; res "y8snap: docker is $(command -v docker), server $(docker version -f '{{.Server.Version}}' 2>&1 | tail -1 | cut -c1-60)"
      c5_unpack; log="$LOGS/y8snap.log"; c5_run "$log" env AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; y8_nc "$log" | tail -n 30 | sed 's/^/says: /'
      res "y8snap: rc=$rc; the last words: $(y8_nc "$log" | tail -n 2 | tr '\n' '|' | cut -c1-240)"; y8_cs "y8snap" ;;
    y8podman)
      y8_nodocker; apt-get install -y -qq podman podman-docker >/dev/null 2>&1; hash -r
      res "y8podman: docker is $(command -v docker): $(docker --version 2>&1 | tail -1 | cut -c1-80)"; c5_unpack; log="$LOGS/y8podman.log"
      c5_run "$log" timeout 1200 env AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; y8_nc "$log" | tail -n 30 | sed 's/^/says: /'; res "y8podman: rc=$rc; the last words: $(y8_nc "$log" | tail -n 2 | tr '\n' '|' | cut -c1-240)"; podman ps -a 2>/dev/null | head -5 ;;
    y8cenv)
      y8_up || return 1; mkdir -p /srv/other; printf 'services:\n  web:\n    image: alpine:3\n    command: sleep 9999\n' >/srv/other/compose.yml
      for w in "COMPOSE_FILE=/srv/other/compose.yml" "COMPOSE_PROJECT_NAME=other" "COMPOSE_PROFILES=x COMPOSE_ENV_FILES=/dev/null"; do
        log="$LOGS/y8cenv.log"; base
        # shellcheck disable=SC2086
        env $w AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 8 | sed 's/^/says: /'
        res "y8cenv [$w]: rc=$rc, the panel $(ver)"; y8_cs "y8cenv [$w]"; t=$(wait_s2 60) && res "y8cenv [$w]: S2 (${t}s)" || res "y8cenv [$w]: S2 NOT reached"; docker ps -a --format '{{.Names}}' | grep other | tr '\n' ' '
        AWGR_SRC_URL="file://$LOGS/br.tgz" awg-router update </dev/null >"$log" 2>&1; rc=$?; wait_panel 1.27.0 60 >/dev/null; res "y8cenv [$w]: then a plain update rc=$rc, the panel $(ver)"
      done ;;
    y8black)   # github.com молчит (пакеты пропадают): сколько ждёт обновление и что говорит; потом молчит и api.github.com; потом — Compose (версия «старая»)
      y8_up || return 1; iptables -I OUTPUT -d 198.51.100.7 -j DROP; log="$LOGS/y8black.log"; cp /etc/hosts "$LOGS/hosts.before"
      for w in "github.com" "github.com api.github.com"; do
        cp "$LOGS/hosts.before" /etc/hosts; for k in $w; do echo "198.51.100.7 $k" >>/etc/hosts; done; n0=$(date +%s)
        timeout 2400 awg-router update </dev/null >"$log" 2>&1 & rd=$!
        for t in $(seq 1 2400); do grep -qE "Rolling back|rolls back|Could not download|Going back|older" "$log" && break; kill -0 $rd 2>/dev/null || break; sleep 1; done
        res "y8black [$w silent]: ${t}s until something is said after the first line; it said till now: $(y8_nc "$log" | head -n 4 | tr '\n' '|' | cut -c1-300)"
        pkill -f "install.sh" ; wait $rd; res "y8black [$w silent]: the panel $(ver)"; docker start awg-router >/dev/null 2>&1; sleep 5
      done
      cp "$LOGS/hosts.before" /etc/hosts; upd br 1.27.0
      echo "198.51.100.7 github.com" >>/etc/hosts; for k in /usr/local/lib/docker/cli-plugins /usr/libexec/docker/cli-plugins /usr/lib/docker/cli-plugins /root/.docker/cli-plugins; do [ -f "$k/docker-compose" ] && mv "$k/docker-compose" "$k/docker-compose.away"; done
      n0=$(date +%s); AWGR_SRC_URL="file://$LOGS/bpx.tgz" timeout 3600 awg-router update </dev/null >"$log" 2>&1; rc=$?; y8_nc "$log" | tail -n 8 | sed 's/^/says: /'
      res "y8black [no Compose here, github.com silent]: rc=$rc in $(( $(date +%s) - n0 ))s, the panel $(ver), Compose $(docker compose version --short 2>&1 | tail -1 | cut -c1-60)"; cp "$LOGS/hosts.before" /etc/hosts ;;
    y8plug)    # Compose прежней версии на маленьком диске: новый не поместился
      y8_up || return 1; k=/usr/local/lib/docker/cli-plugins; mkdir -p "$k"; mount -t tmpfs -o size=75m tmpfs "$k"
      curl -fsSL --retry 3 -o "$k/docker-compose" https://github.com/docker/compose/releases/download/v2.32.4/docker-compose-linux-x86_64; chmod 755 "$k/docker-compose"
      dd if=/dev/zero of="$k/ballast" bs=1M count=$(( 75 - $(du -m "$k/docker-compose" | cut -f1) - 6 )) 2>/dev/null; df -m "$k" | tail -1
      w=$(sha256sum "$k/docker-compose" | cut -c1-12); res "y8plug: before: Compose $(docker compose version --short 2>&1), sum $w"; log="$LOGS/y8plug.log"; base
      AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 14 | sed 's/^/says: /'
      res "y8plug: the update rc=$rc; Compose now: $(docker compose version --short 2>&1 | tail -1 | cut -c1-120); file: $(stat -c '%s bytes %a' "$k/docker-compose"), sum $(sha256sum "$k/docker-compose" | cut -c1-12)"; y8_cs "y8plug"; t=$(wait_s2 60) && res "y8plug: S2 (${t}s)" || res "y8plug: S2 NOT reached"
      truncate -s 0 "$k/ballast"; AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update </dev/null >"$log" 2>&1; res "y8plug: room again, the same command: rc=$?; Compose $(docker compose version --short 2>&1 | tail -1 | cut -c1-120), the panel $(ver)" ;;
    y8old)     # FROMV — выпуск, с которого обновляют сразу до 1.27.0
      k="https://github.com/r-slashslash/AWG-Router/archive/refs/tags/v$FROMV.tar.gz"; curl -fsSL --retry 5 -o "$LOGS/old.tgz" "$k" || return 1; mkdir -p "$DIR"; tar -xzf "$LOGS/old.tgz" --strip-components=1 -C "$DIR"
      n0=$(date +%s); env AWGR_INSTALL="$([ "$MODE" = host ] && echo host || echo container)" AWGR_ACCESS=ssh AWGR_ENGINE=go AWGR_AWG_PORT=4712 timeout 2400 bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$LOGS/install.log" | tail -n 8 | sed 's/^/says: /'
      res "y8old $FROMV: installed rc=$rc in $(( $(date +%s) - n0 ))s, the panel $(ver)"; prep "$FROMV" || res "y8old $FROMV: the stand could not make its client on the old panel"; ls -la "$DIR" "$DIR/data" | awk '{print $1, $5, $9}' | head -60; cp "$DIR/.env" "/root/env.before"; k=$(c5_key "$DIR/awg-server/data/awg0.conf" 2>/dev/null)
      log="$LOGS/y8old.log"; AWGR_SRC_URL="file://$LOGS/br.tgz" timeout 2400 awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 26 | sed 's/^/says: /'
      t=$(wait_panel 1.27.0 120); res "y8old $FROMV: the update to 1.27.0 rc=$rc, the panel after ${t}s: $(ver)"; t=$(wait_s2 120) && res "y8old $FROMV: the same client reaches S2 (${t}s)" || res "y8old $FROMV: the same client does NOT reach S2"; y8_cs "y8old $FROMV"; win "y8old $FROMV"
      res "y8old $FROMV: .env lost: $(comm -23 <(grep -oE '^[A-Z_0-9]+' "/root/env.before" | sort) <(grep -oE '^[A-Z_0-9]+' "$DIR/.env" | sort) | tr '\n' ' ') values changed: $(diff <(grep -v '^#' "/root/env.before" | sort) <(grep -v '^#' "$DIR/.env" | sort) | grep '^>' | sed 's/=.*//' | tr '\n' ' ')"; res "y8old $FROMV: clients in the panel: $(api GET state | jqp 'len(d.get("users") or d.get("clients") or [])')"; wg_up; ss_on; state "y8old" ;;
    y8rbold)   # FROMV — выпуск, на который откатываются с 1.27.0, потом снова вперёд
      y8_up || return 1; ss_on; log="$LOGS/y8rb.log"; base; wgbase; k="https://github.com/r-slashslash/AWG-Router/releases/download/v$FROMV/awg-router.tar.gz"
      AWGR_SRC_URL="$k" timeout 2400 awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 40 | sed 's/^/says: /'
      t=$(wait_panel "$FROMV" 150); res "y8rbold $FROMV: rc=$rc, the panel $(ver) after ${t}s"; t=$(wait_s2 120) && res "y8rbold $FROMV: the client reaches S2 (${t}s)" || res "y8rbold $FROMV: the client does NOT reach S2"; y8_cs "y8rbold $FROMV"; win "y8rbold $FROMV"
      res "y8rbold $FROMV: left of 1.27.0: containers [$(docker ps -a --format '{{.Names}}' | grep -E 'awg-router-' | tr '\n' ' ')] units [$(ls /etc/systemd/system | grep -E '^awg-router' | tr '\n' ' ')] tables [$(nft list tables | grep awgr | tr '\n' ' ')] helper folder $([ -d /usr/local/lib/awg-router ] && echo there || echo no)"
      reboot_emu; upd br 1.27.0; wg_back "y8rbold $FROMV: forward again" ;;
    y8odd)     # странные ответы переменными: установленная панель, та же команда ещё раз
      y8_up || return 1; cp "$DIR/.env" "/root/env.before"; log="$LOGS/y8odd.log"
      while IFS= read -r w; do
        [ -n "$w" ] || continue; cp "/root/env.before" "$DIR/.env"; n0=$(date +%s)
        timeout 900 env "${w%%=*}=${w#*=}" bash "$DIR/install.sh" $([ "${w%%=*}" = AWGR_MODE ] || [ "${w%%=*}" = AWGR_APP ] && echo --reconfigure) </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"
        res "y8odd [$w]: rc=$rc $(( $(date +%s) - n0 ))s; .env: $(diff <(grep -v '^#' "/root/env.before" | sort) <(grep -v '^#' "$DIR/.env" | sort) | grep '^>' | grep -vE 'PASSWORD|BASE_PATH|PUBLIC_HOST' | tr '\n' ' ' | cut -c1-200); says: $(y8_nc "$log" | grep -E '^ *!|✗|must|not |wrong|odd|unknown' | tail -n 3 | tr '\n' '|' | cut -c1-300); panel=$(docker inspect -f '{{.State.Status}}' awg-router 2>/dev/null)"
      done <<'ODD'
AWGR_MODE=foo
AWGR_MODE=HOST
AWGR_ACCESS=foo
AWGR_ENGINE=foo
AWGR_APP=foo
AWGR_AWG_PORT=abc
AWGR_AWG_PORT=70000
AWGR_AWG_PORT=022
AWGR_PORT=abc
AWGR_PORT=0
AWGR_PORT=70000
AWGR_PORT=22
AWGR_PORT=080
AWGR_PORT= 8443
AWGR_DOMAIN=https://example.com/path
AWGR_DOMAIN=exa mple.com
AWGR_DOMAIN=пример.рф
AWGR_DOMAIN=-rf
AWGR_DOMAIN=a'b"c.com
AWGR_DOMAIN=$(touch /root/pwned).com
AWGR_DOMAIN=example.com.
AWGR_DOMAIN=EXAMPLE.com
AWGR_DOMAIN=1.2.3.4
AWGR_DOMAIN=*.example.com
AWGR_CLIENT_DOMAIN=foo
AWGR_WEB=foo
AWGR_VERSION=foo
AWGR_VERSION=9.9.9
AWGR_YES=foo
AWGR_PULL_TIMEOUT=abc
AWGR_BUILD=foo
ODD
      res "y8odd: a command in a value was run: $([ -e /root/pwned ] && echo YES || echo no)"; cp "/root/env.before" "$DIR/.env"; bash "$DIR/install.sh" </dev/null >"$log" 2>&1; res "y8odd: the good answers again rc=$?"; c5_after "y8odd: the end" 60 ;;
    y8odd2)    # те же странные значения — там, где их читают: reconfigure с открытой панелью
      y8_up || return 1; cp "$DIR/.env" /root/env.before; log="$LOGS/y8odd.log"
      while IFS= read -r w; do
        [ -n "$w" ] || continue; cp /root/env.before "$DIR/.env"; n0=$(date +%s)
        timeout 900 env AWGR_MODE=container AWGR_ENGINE=go AWGR_ACCESS=public "${w%%=*}=${w#*=}" bash "$DIR/install.sh" --reconfigure </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"
        res "y8odd2 [$w]: rc=$rc $(( $(date +%s) - n0 ))s; .env: $(grep -E '^(PANEL_PORT|TLS_DOMAIN|TLS_MODE)=' "$DIR/.env" | tr '\n' ' ') says: $(y8_nc "$log" | grep -E '^ *!|✗|port|Domain|domain|address' | grep -v 'Public address\|Panel domain\|no ports open' | head -n 5 | tr '\n' '|' | cut -c1-420); the last: $(y8_nc "$log" | tail -n 1 | cut -c1-120)"
      done <<'ODD'
AWGR_PORT=abc
AWGR_PORT=0
AWGR_PORT=70000
AWGR_PORT=22
AWGR_PORT=080
AWGR_PORT= 8443
AWGR_PORT=80
AWGR_PORT=443
AWGR_DOMAIN=https://example.com/path
AWGR_DOMAIN=exa mple.com
AWGR_DOMAIN=пример.рф
AWGR_DOMAIN=-rf
AWGR_DOMAIN=a'b"c.com
AWGR_DOMAIN=$(touch /root/pwned).com
AWGR_DOMAIN=example.com.
AWGR_DOMAIN=EXAMPLE.com
AWGR_DOMAIN=1.2.3.4
AWGR_DOMAIN=*.example.com
AWGR_DOMAIN=localhost
AWGR_MODE=foo
AWGR_ACCESS=foo
ODD
      res "y8odd2: a command in a value was run: $([ -e /root/pwned ] && echo YES || echo no)"; cp /root/env.before "$DIR/.env"; env AWGR_MODE=container AWGR_ENGINE=go AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure </dev/null >"$log" 2>&1; res "y8odd2: the good answers again rc=$?"; c5_after "y8odd2: the end" 60 ;;
    y8dir)     # папка панели в необычном месте: VAR — sp (пробел), ru (кириллица), rel (относительный путь), lnk (ссылка), sl (со слешем), in (чужая непустая папка)
      case "${VAR:-sp}" in sp) k="/opt/my panel" ;; ru) k="/opt/панель" ;; rel) k="panel"; cd /srv || return 1 ;; lnk) mkdir -p /srv/awg; ln -s /srv/awg /opt/awg-router; k=/opt/awg-router ;; sl) k="/opt/awg-router/" ;; in) mkdir -p /opt/mine/data /opt/mine/app; echo mine >/opt/mine/data/x; echo mine >/opt/mine/app/x; echo mine >/opt/mine/README.md; k=/opt/mine ;; esac
      log="$LOGS/y8dir.log"; cat "$SRC/install.sh" | env AWGR_DIR="$k" AWGR_SRC_URL="file://$LOGS/br.tgz" AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=go timeout 1200 bash >"$log" 2>&1; rc=$?; hide_secrets "$k"; y8_nc "$log" | tail -n 14 | sed 's/^/says: /'
      res "y8dir [$k]: rc=$rc; containers: $(docker ps -a --format '{{.Names}}={{.State}}' | grep awg | tr '\n' ' ') mounts: $(docker inspect -f '{{range .Mounts}}{{.Source}}→{{.Destination}} {{end}}' awg-router 2>/dev/null | cut -c1-300)"
      env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update </dev/null >"$log" 2>&1; res "y8dir [$k]: awg-router update rc=$?: $(y8_nc "$log" | tail -n 2 | tr '\n' '|' | cut -c1-200)"; awg-router info >"$log" 2>&1; res "y8dir [$k]: info rc=$?"
      y8_un; res "y8dir [$k]: remove everything rc=$?: left: $(ls -la "$k" 2>&1 | wc -l) lines in the folder; others' files: $(cat /opt/mine/data/x /opt/mine/app/x /opt/mine/README.md 2>/dev/null | wc -l)"; y8_nc "$LOGS/un.log" | tail -n 8 | sed 's/^/uninstall says: /' ;;
    y8two)     # пока идёт обновление — другие команды панели
      y8_up || return 1; log="$LOGS/y8two.log"; base; wgbase; setsid -w env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update </dev/null >"$log" 2>&1 & rd=$!
      for t in $(seq 1 3000); do grep -q "$([ "$MODE" = host ] && echo Starting || echo "Updating the AmneziaWG container")" "$log" && break; sleep 0.1; done
      rd2=$(pgrep -f "install.sh" | tr '\n' ' '); kill -STOP $rd2; res "y8two: the installer is held where it is: $(echo $rd2 | wc -w) processes, $(y8_nc "$log" | tail -n 1)"      # обновление на стенде — секунды: иначе половина команд приходит после него
      for w in "awg-router update" "awg-router reconfigure" "awg-router password" "awg-router restart" "awg-router info" "awg-router 2fa-off" "awg-router logs" "awg-router uninstall"; do
        # shellcheck disable=SC2086
        timeout 60 $w </dev/null >"$LOGS/y8two2.log" 2>&1; rc=$?; hide_secrets "$DIR"; res "y8two: «$w» during an update: rc=$rc: $(y8_nc "$LOGS/y8two2.log" | tail -n 2 | tr '\n' '|' | cut -c1-200)"; done
      kill -CONT $rd2
      wait $rd; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 10 | sed 's/^/says: /'; res "y8two: the update itself rc=$rc"; y8_cs "y8two"; c5_after "y8two" 120
      res "y8two: the password in .env opens the panel: $(api GET state | jqp 'bool(d)')"; sed 's/^/up.log: /' "$DIR/data/up.log" | tail -n 6 | cut -c1-260
      y8_same "y8two" env AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update ;;
    y8mod)     # старый модуль ядра уже загружен (тот же код с версией 1.0.0), на нём чужой туннель myawg; VAR=new — новая установка с модулем, VAR=own — свой сервер на старом модуле и «install-kernel»
      export DEBIAN_FRONTEND=noninteractive; apt-get install -y -qq dkms "linux-headers-$(uname -r)" software-properties-common >/dev/null 2>&1; add-apt-repository -y ppa:amnezia/ppa >/dev/null 2>&1; apt-get update -qq
      mkdir -p /root/oldmod && cd /root/oldmod && apt-get download -q amneziawg-dkms && dpkg -x amneziawg-dkms_*.deb . && cd usr/src/amneziawg-*/ || return 1
      grep -rln "WIREGUARD_VERSION" . | head -3; sed -i -E 's/(define WIREGUARD_VERSION ).*/\1"1.0.0"/' version.h; make -s -C "/lib/modules/$(uname -r)/build" M="$PWD" modules 2>&1 | tail -2; install -D -m 644 amneziawg.ko "/lib/modules/$(uname -r)/extra/amneziawg.ko"; depmod -a; modprobe amneziawg
      cd "$SRC" || return 1; add-apt-repository -y --remove ppa:amnezia/ppa >/dev/null 2>&1; res "y8mod: before the panel: module $(cat /sys/module/amneziawg/version 2>/dev/null || echo NOT LOADED)"
      ip link add myawg type amneziawg && ip addr add 10.77.0.1/24 dev myawg && ip link set myawg up; res "y8mod: another's tunnel: $(ip -br link show myawg 2>&1)"; log="$LOGS/y8mod.log"
      if [ "${VAR:-new}" = new ]; then ENGINE=kernel install_from "$LOGS/br.tgz"; y8_nc "$LOGS/install.log" | grep -iE "module|kernel" | sed 's/^/says: /'
      else y8_up; res "y8mod: our server's engine: $(docker exec amnezia-awg2 sh -c 'pgrep -a amneziawg-go || echo module')"; base; wgbase; AWGR_YES=y awg-router install-kernel </dev/null >"$log" 2>&1; res "y8mod: install-kernel rc=$?"; y8_nc "$log" | sed 's/^/says: /'
        t=$(wait_s2 150) && res "y8mod: the client reaches S2 (${t}s)" || res "y8mod: the client does NOT reach S2 in 150s"; win "y8mod: after install-kernel"; wwin "y8mod: after install-kernel"; fi
      res "y8mod: after: module $(cat /sys/module/amneziawg/version 2>/dev/null || echo NOT LOADED); another's tunnel: $(ip -br link show myawg 2>&1); a word about it: $(y8_nc "$([ "${VAR:-new}" = new ] && echo "$LOGS/install.log" || echo "$log")" | grep -ciE 'tunnel|in use|interface')" ;;
    y8sur)     # новая установка в неудобном окружении: VAR — umask (077), noexec (/tmp без права запуска), clockb (часы на 3 года назад), clockf (на 3 года вперёд), dns (имена не разбираются), tz (кириллица, другой язык)
      c5_unpack; log="$LOGS/y8sur.log"; n0=$(date +%s)
      case "$VAR" in umask) umask 077 ;; noexec) mount -t tmpfs -o noexec,size=2g tmpfs /tmp ;; clockb) timedatectl set-ntp false; systemctl stop systemd-timesyncd chrony 2>/dev/null; date -s '-3 years' >/dev/null ;; clockf) timedatectl set-ntp false; systemctl stop systemd-timesyncd chrony 2>/dev/null; date -s '+3 years' >/dev/null ;;
        dns) cp --remove-destination "$(readlink -f /etc/resolv.conf)" /etc/resolv.conf; echo "nameserver 198.51.100.9" >/etc/resolv.conf; iptables -I OUTPUT -d 198.51.100.9 -j DROP ;; tz) export LANG=ru_RU.UTF-8 LC_ALL=ru_RU.UTF-8 LANGUAGE=ru TZ=Asia/Tehran; locale-gen ru_RU.UTF-8 >/dev/null 2>&1 ;; esac
      t=$(cut -d. -f1 /proc/uptime); [ "$VAR" = dns ] && k=1 || k=0
      if [ $k = 1 ]; then timeout 3000 bash -c "cat $SRC/install.sh | env AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=go bash" >"$log" 2>&1; rc=$?   # путь README: скачивает сам
        res "y8sur dns, the README command: rc=$rc in $(( $(cut -d. -f1 /proc/uptime) - t ))s: $(y8_nc "$log" | tail -n 3 | tr '\n' '|' | cut -c1-300)"; t=$(cut -d. -f1 /proc/uptime); fi
      c5_run "$log" env AWGR_INSTALL="$([ "$MODE" = host ] && echo host || echo container)" AWGR_ACCESS=ssh AWGR_ENGINE="${ENGINE:-go}" bash "$DIR/install.sh"; rc=$?; y8_nc "$log" | tail -n 30 | sed 's/^/says: /'
      res "y8sur $VAR: the installer rc=$rc in $(( $(cut -d. -f1 /proc/uptime) - t ))s; the panel $(ver); the last words: $(y8_nc "$log" | tail -n 2 | tr '\n' '|' | cut -c1-300)"
      [ "$rc" = 0 ] || return 0
      prep 1.27.0; wg_up; y8_cs "y8sur $VAR"; find "$DIR" -maxdepth 2 -printf '%m %p\n' | grep -vE '^(755|644|700|600) ' | head -10 | sed 's/^/mode: /'
      upd bpx 1.27.0; y8_un; res "y8sur $VAR: remove everything rc=$?: $(tail -n 1 "$LOGS/un.log" | tr -d '\r' | cut -c1-120)" ;;
    y8big)     # N клиентов: обновление и переходы туда и обратно — время и перерыв
      y8_up || return 1; k="$DIR/awg-server/data"; [ "$MODE" = host ] && k=$(dirname "$HOSTCONF"); log="$LOGS/y8big.log"
      python3 - "$k" "${N:-1000}" <<'PY'
import base64, json, os, sys
d, n = sys.argv[1], int(sys.argv[2])
conf = open(f"{d}/awg0.conf").read(); t = json.load(open(f"{d}/clientsTable"))
net = [l for l in conf.splitlines() if l.startswith("Address")][0].split("=")[1].strip().split(",")[0].split("/")[0].rsplit(".", 2)[0]
for i in range(n):
    pk = base64.b64encode(os.urandom(31) + b"\x40").decode(); ip = f"{net}.{2 + i // 250}.{1 + i % 250}"
    conf += f"\n[Peer]\nPublicKey = {pk}\nPresharedKey = {base64.b64encode(os.urandom(32)).decode()}\nAllowedIPs = {ip}/32\n"
    t.append({"clientId": pk, "userData": {"clientName": f"big-{i}", "creationDate": "Mon Dec 28 10:00:00 2026"}})
open(f"{d}/awg0.conf", "w").write(conf); json.dump(t, open(f"{d}/clientsTable", "w"))
PY
      sed -i -E 's#^(Address *= *[0-9.]+)/[0-9]+#\1/16#' "$k/awg0.conf"; if hmode; then systemctl restart awg-quick@awg0; else docker restart -t 3 amnezia-awg2 >/dev/null; fi; t=$(wait_s2 180) && res "y8big: ${N:-1000} clients: the server is up, S2 (${t}s)" || res "y8big: S2 NOT reached with ${N:-1000} clients"; sleep 30
      y8_n() { res "$1: clients in the panel $(api GET state | jqp 'len(d.get("users") or d.get("clients") or [])')"; }; y8_n "y8big: before"
      for w in "env AWGR_SRC_URL=file://$LOGS/bpx.tgz awg-router update" "env AWGR_MODE=$(hmode && echo "container" || echo "host AWGR_MOVE=yes") AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure" "env AWGR_MODE=$(hmode && echo "host AWGR_MOVE=yes" || echo "container") AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure" "env AWGR_SRC_URL=$REL_URL awg-router update" "env AWGR_SRC_URL=file://$LOGS/br.tgz awg-router update"; do
        base; n0=$(date +%s)
        # shellcheck disable=SC2086
        c5_run "$log" $w; rc=$?; t=$(( $(date +%s) - n0 )); k=$(wait_s2 180) || k="NOT in 180"; sleep 15; res "y8big: «$(echo "$w" | sed "s#$LOGS/##; s#$DIR/##" | cut -c1-90)»: rc=$rc in ${t}s, S2 after ${k}s more"; win "y8big"; y8_n "y8big"; y8_nc "$log" | grep -E '^ *!' | sed 's/^/warn: /'
      done ;;
    y8ans)     # ответы в терминале: не те буквы, конец ввода
      y8_up || return 1
      for w in Yes YES y ' yes' 'yes ' '' да; do python3 "$HERE/ptyrun.py" "$LOGS/ans.log" 60 "awg-router uninstall" "Type yes: =>$w\\n" 'should happen to.*(?s:.*)Enter a number \[1\]: =>\x03'; rc=$?; res "y8ans: «Remove AWG Router? Type yes:» ← «$w»: rc=$rc: $(y8_nc "$LOGS/ans.log" | tail -n 2 | tr '\n' '|' | cut -c1-200)"; : >"$LOGS/ans.log"; done
      for w in 'abc' '9' '-1' '01' '1 ' '\x04' '1.5'; do python3 "$HERE/ptyrun.py" "$LOGS/ans.log" 25 "awg-router reconfigure" "Enter a number \\[1\\]: =>$w\\n"; rc=$?; res "y8ans: «Enter a number» ← «$w»: rc=$rc, asked $(grep -c 'Enter a number' "$LOGS/ans.log") times: $(y8_nc "$LOGS/ans.log" | grep -v ptyrun | tail -n 2 | tr '\n' '|' | cut -c1-200)"; pkill -f install.sh; sleep 3; : >"$LOGS/ans.log"; done
      for w in 80 0 65536 abc 22 022 443 '8443 ' ; do python3 "$HERE/ptyrun.py" "$LOGS/ans.log" 40 "env AWGR_ACCESS=ssh AWGR_ENGINE=go AWGR_MODE=container awg-router reconfigure" "Panel port \\[[0-9]*\\]: =>$w\\n" 'Downloading the panel=>\x03'; rc=$?; res "y8ans: «Panel port» ← «$w»: rc=$rc: $(y8_nc "$LOGS/ans.log" | grep -iE 'port' | grep -v ptyrun | tail -n 3 | tr '\n' '|' | cut -c1-260)"; pkill -f install.sh; sleep 3; : >"$LOGS/ans.log"; done
      y8_cs "y8ans: the end"; bash "$DIR/install.sh" </dev/null >"$LOGS/ans.log" 2>&1; res "y8ans: after all the cancels the installer rc=$?"; c5_after "y8ans: the end" 60 ;;
    # ------------------------------------------------------------ виртуальные машины (audit/ya8a/vm.sh)
    y8clean)   # MODE own|host; ENGINE kernel|go: команда из README, ответы — в терминале
      k=1; [ "$MODE" = host ] && k=2; w=1; [ "${ENGINE:-kernel}" = go ] && w=2
      y8_snap "$LOGS/sys-before"; free -m | sed -n 2p; df -Pm / | tail -1; log="$LOGS/clean.log"; n0=$(date +%s)
      python3 "$HERE/ptyrun.py" "$log" 2400 "cat /root/src/install.sh | AWGR_SRC_URL=file://$LOGS/br.tgz bash" "Where should the tunnels run\\?(?s:.*)Enter a number \\[1\\]: =>$k\\n" 'How will you open the panel\?(?s:.*)Enter a number \[1\]: =>2\n' \
        "Which AmneziaWG engine(?s:.*)Enter a number \\[1\\]: =>$w\\n" 'Panel port \[[0-9]*\]: =>\n'; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | sed 's/^/says: /' | head -n 110
      . /etc/os-release; res "y8clean: $PRETTY_NAME, kernel $(uname -r): rc=$rc in $(( $(date +%s) - n0 ))s; Docker $(docker version -f '{{.Server.Version}}' 2>/dev/null), Compose $(docker compose version --short 2>/dev/null), python $(/usr/bin/python3 -V 2>&1 | cut -d' ' -f2), bash $BASH_VERSION, module $(cat /sys/module/amneziawg/version 2>/dev/null || echo none), warnings: $(y8_nc "$log" | grep -E '^ *! ' | tr '\n' '|' | cut -c1-500)"
      res "y8clean: strange words of the programs: $(y8_nc "$log" | grep -iE 'command not found|unrecognized|invalid option|unexpected argument|syntax error|No such file' | tr '\n' '|' | cut -c1-300)"
      free -m | sed -n 2p; df -Pm / | tail -1; systemctl list-units --failed --no-legend | sed 's/^/failed unit: /'
      for k in iproute2 iptables nftables conntrack wireguard-tools; do dpkg -s "$k" >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq "$k" >/dev/null 2>&1; done
      [ "$rc" = 0 ] || return 1; prep 1.27.0 || return 1; wg_up; ss_on; sleep 5; hm_view "y8clean" ;;
    y8arm)     # ARM целиком: установка с модулем ядра, все входы, обновление, переход, «убрать всё»
      y8_snap "$LOGS/sys-before"; ENGINE=kernel install_from "$LOGS/br.tgz"; y8_nc "$LOGS/install.log" | sed 's/^/says: /' | head -n 60; prep 1.27.0 || return 1; wg_up; ss_on; hm_view "y8arm"
      upd bpx 1.27.0; k=container; [ "$MODE" = own ] && k=host
      c5_run "$LOGS/arm.log" env AWGR_MODE=$k $([ $k = host ] && echo AWGR_MOVE=yes) AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; res "y8arm: the switch to $k rc=$?"; c5_after "y8arm: switched"; reboot_emu
      y8_un; res "y8arm: remove everything rc=$?"; y8_nc "$LOGS/un.log" | tail -n 16 | sed 's/^/uninstall says: /' ;;
    y8ora)     # совет README для Oracle, выполненный буквально: правила образа, установка, строки в rules.v4, iptables-restore; потом — работает ли VPN
      mkdir -p /etc/iptables; cat >/etc/iptables/rules.v4 <<'R'
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [463:49013]
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p udp -m udp --sport 123 -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
-A FORWARD -j REJECT --reject-with icmp-host-prohibited
COMMIT
R
      y8_outnet; k=$(hostip); systemctl stop docker docker.socket; iptables-restore </etc/iptables/rules.v4; systemctl start docker.socket docker; sleep 5      # как после загрузки: правила образа, потом Docker
      c5_unpack; log="$LOGS/y8ora.log"; c5_run "$log" env AWGR_INSTALL="$([ "$MODE" = host ] && echo host || echo container)" AWGR_ACCESS=public AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; pp=$(envget PANEL_PORT)
      res "y8ora: installed rc=$rc; from outside: the panel $(y8_out "$k" "$pp"), port 80 $(y8_out "$k" 80)"; prep 1.27.0; t=$(wait_s2 40) && res "y8ora: before the advice: the client reaches S2 (${t}s)" || res "y8ora: before the advice: the client does NOT get in"
      ap=$(api GET server | jqp 'd.get("port")'); w=$(iptables -S FORWARD | wc -l)
      if [ "${VAR:-}" = said ]; then
        y8_nc "$log" | sed -n '/own firewall/,$p' | sed 's/^/says: /'; grep -E '^ +(iptables -I INPUT|sed -i )' "$log" | sed 's/^ *//' >"$LOGS/said.sh"
        base; bash "$LOGS/said.sh"; res "y8ora: $(wc -l <"$LOGS/said.sh") commands from the screen done: rc=$?; FORWARD rules $w → $(iptables -S FORWARD | wc -l), from outside: the panel $(y8_out "$k" "$pp")"
        sleep 60; t=$(wait_s2 60) && res "y8ora: after the commands the client reaches S2 (${t}s)" || res "y8ora: after the commands the client does NOT reach S2"; win "y8ora: after the commands"
        ip netns exec ucli timeout 5 bash -c "exec 3<>/dev/tcp/$k/8443" 2>/dev/null; res "y8ora: a port nobody opened is still closed by the firewall: $(iptables -S INPUT | grep -c 'REJECT') REJECT"
        systemctl stop docker docker.socket; iptables -F INPUT; iptables-restore </etc/iptables/rules.v4; systemctl start docker.socket docker; wait_panel 1.27.0 180 >/dev/null
        res "y8ora: as after a reboot (the file, then Docker): from outside: the panel $(y8_out "$k" "$pp"); lines of ours in the file: $(grep -cE "dport ($pp|80|$ap) " /etc/iptables/rules.v4)"
        t=$(wait_s2 100) && res "y8ora: as after a reboot: the client reaches S2 (${t}s)" || res "y8ora: as after a reboot: the client does NOT reach S2"; iptables -S INPUT | sed 's/^/INPUT: /' | head -14
        env AWGR_ACCESS=public bash "$DIR/install.sh" --reconfigure </dev/null >"$log" 2>&1; res "y8ora: reconfigure rc=$?: words about the firewall: $(grep -c 'own firewall' "$log")"; hide_secrets "$DIR"; return 0
      fi
      sed -i "/^-A INPUT -j REJECT/i -A INPUT -p tcp -m state --state NEW -m tcp --dport 80 -j ACCEPT\n-A INPUT -p tcp -m state --state NEW -m tcp --dport $pp -j ACCEPT\n-A INPUT -p udp -m state --state NEW -m udp --dport $ap -j ACCEPT" /etc/iptables/rules.v4
      base; iptables-restore < /etc/iptables/rules.v4; res "y8ora: the README's advice done: FORWARD rules $w → $(iptables -S FORWARD | wc -l), from outside: the panel $(y8_out "$k" "$pp")"
      sleep 90; t=$(wait_s2 30) && res "y8ora: 90 s after the advice: the client reaches S2 (${t}s)" || res "y8ora: 90 s after the advice: the client does NOT reach S2"; win "y8ora: after the advice"; iptables -S FORWARD | head -12 | sed 's/^/FORWARD: /'
      api GET state | python3 -c 'import json,sys; d=json.load(sys.stdin); print("RESULT y8ora: the panel says: ", json.dumps([d.get("target_error"), d.get("last_error"), d.get("warnings")], ensure_ascii=False)[:300])'
      systemctl restart docker; sleep 20; t=$(wait_s2 100) && res "y8ora: Docker restarted: S2 (${t}s)" || res "y8ora: Docker restarted: S2 NOT reached" ;;
    y8aaup)    # Ubuntu 26.04: живой выход обычного WireGuard на 1.26.0 → обновление до 1.27.0 → откат
      install_from_rel; wait_panel 1.26.0 120 >/dev/null; . /etc/os-release
      ip netns add wx; ip link add wxa type veth peer name wxb netns wx; ip addr add 10.252.0.1/30 dev wxa; ip link set wxa up; ip netns exec wx sh -c 'ip addr add 10.252.0.2/30 dev wxb; ip link set wxb up; ip link set lo up'
      k=$(docker exec awg-router awg genkey); w=$(docker exec awg-router awg genkey); mkdir -p /etc/wireguard
      printf '[Interface]\nPrivateKey = %s\nListenPort = 51999\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.99.1.2/32\n' "$k" "$(echo "$w" | docker exec -i awg-router awg pubkey)" >/etc/wireguard/wx.conf; chmod 600 /etc/wireguard/wx.conf
      ip netns exec wx sh -c 'ip link add wx0 type wireguard && wg setconf wx0 /etc/wireguard/wx.conf && ip addr add 10.99.1.1/24 dev wx0 && ip link set wx0 up'; ip netns exec wx wg show wx0 | grep -E "listening|allowed" | sed 's/^/wx: /'
      ap=$(echo "$k" | docker exec -i awg-router awg pubkey)
      api POST upstreams "$(python3 -c 'import json,sys; print(json.dumps({"name": "live-wg", "config": f"[Interface]\nPrivateKey = {sys.argv[1]}\nAddress = 10.99.1.2/32\n\n[Peer]\nPublicKey = {sys.argv[2]}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 10.252.0.2:51999\nPersistentKeepalive = 5\n", "fallback": "block", "make_default": True}))' "$w" "$ap")" | cut -c1-120
      y8_lx() { api GET state | python3 -c 'import json,re,sys; t=json.dumps(json.load(sys.stdin), ensure_ascii=False); print(" ".join(sorted(set(re.findall(r"\"(?:state|healthy|error)\": (?:\"[^\"]*\"|true|false)", t))))[:300])'; }
      sleep 30; res "y8aaup: $PRETTY_NAME: 1.26.0: the exit: $(y8_lx); handshake at the other end: $(ip netns exec wx wg show wx0 latest-handshakes | awk '{print ($2 > 0) ? "yes" : "no"}')"
      upd br 1.27.0; sleep 40; res "y8aaup: updated to 1.27.0: the exit: $(y8_lx); last handshake $(( $(date +%s) - $(ip netns exec wx wg show wx0 latest-handshakes | awk '{print $2}') ))s ago"; sleep 120
      res "y8aaup: 160 s after the update: the exit: $(y8_lx); last handshake $(( $(date +%s) - $(ip netns exec wx wg show wx0 latest-handshakes | awk '{print $2}') ))s ago"; docker logs awg-router 2>&1 | grep -a "Permission denied" | tail -n 2 | cut -c1-250
      ln -sf /etc/apparmor.d/wg /etc/apparmor.d/disable/wg 2>/dev/null || { mkdir -p /etc/apparmor.d/disable; ln -sf /etc/apparmor.d/wg /etc/apparmor.d/disable/wg; }; [ -f /etc/apparmor.d/wg ] && apparmor_parser -R /etc/apparmor.d/wg; sleep 90
      docker restart -t 5 awg-router >/dev/null; sleep 40; res "y8aaup: …and the panel restarted: the exit: $(y8_lx)"
      res "y8aaup: the system's profile taken off: the exit: $(y8_lx); last handshake $(( $(date +%s) - $(ip netns exec wx wg show wx0 latest-handshakes | awk '{print $2}') ))s ago" ;;
    y8int)     # Ctrl+C (VAR=int) или смерть (VAR=kill) в миг, когда Compose меняет контейнер панели; потом та же команда — сколько раз понадобится
      y8_up || return 1; log="$LOGS/y8int.log"; base; wgbase
      setsid env AWGR_SRC_URL="file://$LOGS/bpx.tgz" bash -c 'exec awg-router update </dev/null' >"$log" 2>&1 &
      python3 "$HERE/cut.py" "${CUT:-up1}" "${VAR:-int}" $! "$log" 600 | tee -a "$LOGS/results.txt"; sleep 25; hide_secrets "$DIR"; y8_nc "$log" | tail -n 5 | sed 's/^/says: /'; sed 's/^/up.log: /' "$DIR/data/up.log" | tail -n 6 | cut -c1-250
      docker ps -a --format '{{.Names}}={{.State}}' | grep awg-router | tr '\n' ' ' | sed 's/^/now: /'; echo; res "y8int ${VAR:-int} at ${CUT:-up1}: the panel $(ver || echo NONE)"; y8_cs "y8int: after"
      for k in 1 2 3; do
        n0=$(date +%s); AWGR_SRC_URL="file://$LOGS/bpx.tgz" awg-router update </dev/null >"$log" 2>&1; rc=$?
        res "y8int ${VAR:-int} at ${CUT:-up1}: the same command, try $k: rc=$rc in $(( $(date +%s) - n0 ))s: $(y8_nc "$log" | grep -E '✗|ready' | tail -n 1); containers $(docker ps -a --format '{{.Names}}={{.State}}' | grep awg-router | grep -vE 'net|wg=|socks' | tr '\n' ' ') the panel $(ver || echo NONE)"; [ $rc = 0 ] && break; sleep 5
      done; c5_after "y8int: the end" 60 ;;
    y8aa)      # AppArmor новых систем (Ubuntu 26.04): выходы WireGuard и AmneziaWG, клиент WireGuard; FROMV=26 — то же на 1.26.0
      if [ "${FROMV:-27}" = 26 ]; then install_from_rel; k=1.26.0; else install_from "$LOGS/br.tgz"; k=1.27.0; on_new; fi; wait_panel "$k" 120 >/dev/null
      . /etc/os-release; res "y8aa: $PRETTY_NAME $(uname -r), apparmor $(dpkg-query -W -f='${Version}' apparmor 2>/dev/null), profiles for wg: $(ls /etc/apparmor.d 2>/dev/null | grep -E 'wg|awg' | tr '\n' ' '), the panel's profile: $(docker exec awg-router cat /proc/self/attr/current 2>/dev/null), the panel $(ver)"
      y8_ex() { api GET state | jqp 'json.dumps([(u.get("name"), (u.get("status") or u).get("state"), (u.get("status") or u).get("error")) for u in d.get("upstreams") or d.get("exits") or []])' 2>/dev/null | cut -c1-400; }
      pp=$(docker exec awg-router awg genkey); ap=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
      python3 - "$pp" "$ap" >"$LOGS/ex.json" <<'PY'
import json, sys
c = f"[Interface]\nPrivateKey = {sys.argv[1]}\nAddress = 10.99.0.2/32\n%s\n[Peer]\nPublicKey = {sys.argv[2]}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n"
print(json.dumps({"name": "ex-wg", "config": c % "", "fallback": "block"})); print(json.dumps({"name": "ex-awg", "config": c % "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 20\nS2 = 30\nH1 = 11111\nH2 = 22222\nH3 = 33333\nH4 = 44444\n", "fallback": "block"}))
PY
      while IFS= read -r w; do api POST upstreams "$w" | cut -c1-200; done <"$LOGS/ex.json"; sleep 25
      res "y8aa: exits (plain WireGuard, AmneziaWG): $(y8_ex)"; res "y8aa: a WireGuard client is made: $(api POST users '{"name": "aa-wg", "proto": "wg"}' | sed -E 's/"(public_key|conf)": "[^"]*"/"\1": …/g' | cut -c1-300)"; res "y8aa: an AmneziaWG client is made: $(api POST users '{"name": "aa-awg"}' | sed -E 's/"(public_key|conf)": "[^"]*"/"\1": …/g' | cut -c1-200)"
      journalctl -k --no-pager 2>/dev/null | grep -i 'apparmor="DENIED"' | sed 's/^.*audit/audit/' | sort | uniq -c | sort -rn | cut -c1-300 | head -12 | sed 's/^/denied: /'
      docker logs awg-router 2>&1 | grep -iE "denied|error" | sort | uniq -c | sort -rn | head -8 | cut -c1-260 | sed 's/^/panel log: /'
      # какие программы образа попадают под чужие профили системы
      docker exec awg-router sh -c 'ls -d /bin/* /sbin/* /usr/bin/* /usr/sbin/* /usr/local/bin/* 2>/dev/null' | sort -u >"$LOGS/bins"; python3 - "$LOGS/bins" <<'PY'
import glob, re, sys
bins = open(sys.argv[1]).read().split(); hit = {}
for f in glob.glob("/etc/apparmor.d/*"):
    try: t = open(f, errors="replace").read()
    except OSError: continue
    for m in re.finditer(r"^\s*(?:profile\s+(\S+)\s+)?(\"?/[^\s{]*(?:\{[^}]*\}[^\s{]*)*)\s*(?:xattrs=\S+\s*)?(?:flags=\(([^)]*)\))?\s*\{", t, re.M):
        pat = m[2].strip('"'); fl = m[3] or ""
        rx = re.sub(r"@\{\w+\}", ".*", pat); rx = re.escape(rx).replace(r"\.\*", ".*").replace(r"\*\*", ".*").replace(r"\*", "[^/]*").replace(r"\{", "(?:").replace(r"\}", ")").replace(",", "|")
        for b in bins:
            if re.fullmatch(rx, b): hit.setdefault((f.split("/")[-1], fl), []).append(b)
for k, v in sorted(hit.items()): print("RESULT y8aa profile", k[0], f"({k[1] or 'enforce'})", "takes the panel's", " ".join(v)[:200])
PY
      docker exec awg-router sh -c 'printf "[Interface]\nPrivateKey = %s\n" "$(awg genkey)" >/tmp/t.conf; ip link add aat type wireguard; /usr/bin/wg setconf aat /tmp/t.conf; echo "RESULT y8aa: /usr/bin/wg setconf: rc=$?"; mkdir -p /opt/x; cp /usr/bin/wg /opt/x/wg; /opt/x/wg setconf aat /tmp/t.conf; echo "RESULT y8aa: the same program from /opt/x/wg: rc=$?"; /usr/bin/wg setconf aat /dev/stdin </tmp/t.conf; echo "RESULT y8aa: through /dev/stdin: rc=$?"; /usr/bin/wg show aat >/dev/null; echo "RESULT y8aa: wg show: rc=$?"; echo x | /usr/bin/wg pubkey; echo "RESULT y8aa: wg pubkey: rc=$?"; ip link del aat' 2>&1 | cut -c1-200
      if [ -f /etc/apparmor.d/wg ]; then mkdir -p /etc/apparmor.d/disable; ln -sf /etc/apparmor.d/wg /etc/apparmor.d/disable/wg; apparmor_parser -R /etc/apparmor.d/wg; sleep 70; res "y8aa: the system's profile of wg taken off by hand: exits: $(y8_ex)"; res "y8aa: then a WireGuard client: $(api POST users '{"name": "aa-wg2", "proto": "wg"}' | sed -E 's/"(public_key|conf)": "[^"]*"/"\1": …/g' | cut -c1-200)"; fi ;;
    y8base)    # установка со всеми входами и клиентами, без вопросов (до обрывов)
      rm -f "$LOGS/prep-done" "$LOGS/wgpk" "$LOGS/next"; y8_up || return 1; ss_on; sleep 5; hm_view "y8base" ;;
    y8dpkg) dpkg --configure -a 2>&1 | tail -5; res "y8dpkg: dpkg --configure -a done, dpkg --audit: $(dpkg --audit | wc -l) lines" ;;
    y8addenv) echo "ACME_HTTP_PORT=80" >>"$DIR/.env"; sync; res "y8addenv: a line the installer only carries over: $(tail -n 1 "$DIR/.env"); fix in the archive: $(tar -xzOf "$LOGS/br.tgz" awg-router/install.sh | grep -c '^sync "$ENV_FILE"')" ;;
    y8base26)  # до обрыва — 1.26.0; следующее обновление — на этот код (образ новый целиком)
      rm -f "$LOGS/prep-done" "$LOGS/wgpk" "$LOGS/next"; install_from_rel; prep 1.26.0; echo br >"$LOGS/next"; res "y8base26: the panel $(ver), Docker $(docker version -f '{{.Server.Version}}'), storage $(docker info -f '{{.Driver}}'), fix in the archive: $(tar -xzOf "$LOGS/br.tgz" awg-router/install.sh | grep -c 'sync # 8a')" ;;
    y8img)     # после обрыва питания: целы ли файлы образа панели; лечит ли та же команда; лечит ли удаление образа
      y8_iz() { local z=/root/zero.txt; docker run --rm --network none --entrypoint python3 awg-router:latest -c 'import os
n = z = 0
for d, ds, fs in os.walk("/"):
    ds[:] = [x for x in ds if os.path.join(d, x) not in ("/proc", "/sys", "/dev")]
    for f in fs:
        p = os.path.join(d, f)
        if os.path.islink(p) or not os.path.isfile(p): continue
        n += 1
        b = open(p, "rb").read()
        if not b or not b.strip(b"\0"): z += 1; print("Z", len(b), p)
print("N", n, z)' >"$z" 2>&1; res "y8img $1: files in the image: $(tail -n 1 "$z" | cut -c1-200); empty of ours: $(grep '^Z.*/opt/awg-router' "$z" | wc -l): $(grep '^Z.*/opt/awg-router' "$z" | head -5 | tr '\n' ' ' | cut -c1-300)"; }
      for t in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
      res "y8img: Docker $(docker version -f '{{.Server.Version}}'), storage $(docker info -f '{{.Driver}}'), names: $(docker images --format '{{.Repository}}:{{.Tag}}={{.ID}}' | grep -i awg | tr '\n' ' ' | cut -c1-300)"; y8_iz "after the power loss"; y8_cs "y8img: after the power loss"
      res "y8img: the panel says: $(docker logs --tail 4 awg-router 2>&1 | tr '\n' '|' | cut -c1-300)"
      cmd=$(cat "$LOGS/cut-cmd")
      for k in "1 the same command" "2 once more"; do timeout 2400 bash -c "$cmd" </dev/null >"$LOGS/img.log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$LOGS/img.log" | tail -n 9 | sed "s/^/img says: /"; res "y8img $k: rc=$rc, the panel: $(wait_panel 1.27.0 30 >/dev/null; ver 2>/dev/null || echo NONE), $(docker ps -a --format '{{.Names}}={{.Status}}' | grep awg-router | tr '\n' ' ')"; y8_iz "$k"; [ "$rc" = 0 ] && break; done
      [ "$rc" = 0 ] && { t=$(wait_s2 60) && res "y8img: the client reaches S2 (${t}s)" || res "y8img: the client: no answer from S2 in 60s (a new install has no client yet)"; return 0; }
      [ -f "$LOGS/prep-done" ] && { t=$(wait_s2 60) && res "y8img: the panel does not start, the client reaches S2 (${t}s)" || res "y8img: the panel does not start, the client does NOT reach S2"; sleep 30; win "y8img: the panel does not start"; y8_cs "y8img: the panel does not start"; }
      docker ps -aq --filter name=awg | xargs -r docker rm -f >/dev/null 2>&1; docker images -q | sort -u | xargs -r docker image rm -f >/dev/null 2>&1; res "y8img: the image removed by hand: $(docker images -q | wc -l) left"
      timeout 2400 bash -c "$cmd" </dev/null >"$LOGS/img.log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$LOGS/img.log" | tail -n 9 | sed "s/^/img says: /"; res "y8img 3 after the image was removed: rc=$rc, the panel: $(wait_panel 1.27.0 30 >/dev/null; ver 2>/dev/null || echo NONE)"; y8_iz "3 after the image was removed" ;;
    y8heal)    # питание пропало посреди скачивания образа: порваны ли слои и что их лечит — от мягкого к сильному
      for t in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done; w=$PANEL_REF
      y8_ok() { k=$(docker run --rm --network none --entrypoint python3 "$w" -c 'import os
n = z = e = 0
for d, ds, fs in os.walk("/"):
    ds[:] = [x for x in ds if os.path.join(d, x) not in ("/proc", "/sys", "/dev")]
    for f in fs:
        p = os.path.join(d, f)
        if os.path.islink(p) or not os.path.isfile(p): continue
        n += 1
        try: b = open(p, "rb").read()
        except OSError: e += 1; continue
        if b and not b.strip(b"\0"): z += 1
        if not b and f != "__init__.py" and os.path.getsize(p) == 0: z += 0
print("files", n, "zeros", z, "unreadable", e)' 2>&1 | tail -n 1 | cut -c1-200); res "y8heal $1: $k"; case "$k" in "files "*" zeros 0 unreadable 0") return 0 ;; *) return 1 ;; esac; }
      y8_ls() { ctr -n moby leases ls 2>&1 | sed 's/^/lease: /' | cut -c1-260 | head -8; docker image ls -a --no-trunc --format '{{.Repository}} {{.ID}}' | cut -c1-100 | sed 's/^/image: /'; }
      res "y8heal: Docker $(docker version -f '{{.Server.Version}}'), storage $(docker info -f '{{.Driver}}') [$(docker info -f '{{.DriverStatus}}' | cut -c1-80)], root $(findmnt -no FSTYPE /)"; y8_ls
      docker pull "$w" 2>&1 | tail -n 12 | sed 's/^/pull: /'; sync; y8_ok "0 pulled again" && return 0; y8_ls
      docker image rm -f "$w" 2>&1 | tail -n 3 | sed 's/^/rm: /'; docker pull -q "$w" >/dev/null; sync; y8_ok "1 image rm" && return 0
      docker image rm -f "$w" >/dev/null 2>&1; docker image prune -f 2>&1 | tail -n 2 | sed 's/^/prune: /'; docker pull -q "$w" >/dev/null; sync; y8_ok "2 image rm, image prune" && return 0; y8_ls
      docker image rm -f "$w" >/dev/null 2>&1; systemctl restart docker; sleep 3; docker pull -q "$w" >/dev/null; sync; y8_ok "3 image rm, Docker restarted" && return 0
      docker image rm -f "$w" >/dev/null 2>&1; docker image prune -a -f 2>&1 | tail -n 1; docker pull -q "$w" >/dev/null; sync; y8_ok "4 image rm, image prune -a" && return 0
      docker image rm -f "$w" >/dev/null 2>&1; ctr -n moby leases ls | grep gc.expire | awk '{print $1}' | xargs -r ctr -n moby leases rm --sync; docker pull -q "$w" >/dev/null; sync; y8_ok "5 image rm, leases with a term removed" && return 0; y8_ls
      docker image rm -f "$w" >/dev/null 2>&1; docker system prune -a -f 2>&1 | tail -n 1; docker pull -q "$w" >/dev/null; sync; y8_ok "6 system prune -a" && return 0
      docker image rm -f "$w" >/dev/null 2>&1; ctr -n moby snapshots ls | awk 'NR > 1 {print $1}' | tac | xargs -r -n1 ctr -n moby snapshots rm; docker pull -q "$w" >/dev/null; sync; y8_ok "7 snapshots removed by hand"; return 0 ;;
    y8empty)   # после обрыва обновления с 1.26.0: пустой ли код в папке панели и что отвечают команды
      for t in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
      res "y8empty: install.sh $(stat -c %s "$DIR/install.sh") bytes, docker-compose.yml $(stat -c %s "$DIR/docker-compose.yml") bytes, IMAGES $(stat -c %s "$DIR/IMAGES" 2>&1), helper $(stat -c %s /usr/local/bin/awg-router) bytes, empty files in app/: $(find "$DIR/app" -name '*.py' -size 0 | wc -l) of $(find "$DIR/app" -name '*.py' | wc -l), the panel $(ver)"
      for k in info "2fa-off" "update" "reconfigure" "logs" "uninstall"; do timeout 600 bash -c "AWGR_SRC_URL=file://$LOGS/br.tgz awg-router $k" </dev/null >"$LOGS/e.log" 2>&1; rc=$?; hide_secrets "$DIR"; res "y8empty: awg-router $k: rc=$rc, says $(wc -l <"$LOGS/e.log") lines: $(y8_nc "$LOGS/e.log" | tail -n 2 | tr '\n' '|' | cut -c1-200); the panel $(ver)"; [ "$rc" = 0 ] && [ "$k" = update ] && [ "$(ver)" = 1.27.0 ] && return 0; done
      timeout 2400 bash -c "cat /root/src/install.sh | env AWGR_SRC_URL=file://$LOGS/br.tgz bash" </dev/null >"$LOGS/e.log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$LOGS/e.log" | tail -n 12 | sed 's/^/empty says: /'; wait_panel 1.27.0 30 >/dev/null; res "y8empty: the README command again: rc=$rc, the panel $(ver), install.sh $(stat -c %s "$DIR/install.sh") bytes"; t=$(wait_s2 60) && res "y8empty: the client reaches S2 (${t}s)" || res "y8empty: the client does NOT reach S2" ;;
    y8dl) docker ps -a --format '{{.ID}} names=[{{.Names}}] {{.State}} project={{.Label "com.docker.compose.project"}} oneoff={{.Label "com.docker.compose.oneoff"}}' | sed 's/^/RESULT y8dl: /' ;;
    y8dead)    # после обрыва удаления и самого удаления: что за контейнер без имени мешает новой установке и как его убрать
      y8_dl() { docker ps -a --no-trunc --format '{{.ID}} names=[{{.Names}}] {{.State}} / {{.Status}} project={{.Label "com.docker.compose.project"}} oneoff={{.Label "com.docker.compose.oneoff"}}' | cut -c1-12,65-260 | sed "s/^/RESULT y8dead $1: /"; [ -n "$(docker ps -aq)" ] || echo "RESULT y8dead $1: docker ps -a is empty"; }
      y8_in() { mkdir -p "$DIR"; tar -xzf "$LOGS/br.tgz" --strip-components=1 -C "$DIR"; env AWGR_INSTALL="$([ "$MODE" = host ] && echo host || echo container)" AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/dead.log" 2>&1; rc=$?; hide_secrets "$DIR"; res "y8dead $1: a new install: rc=$rc: $(y8_nc "$LOGS/dead.log" | grep -vE '^ +(Show|2\)|1\))' | tail -n 3 | tr '\n' '|' | cut -c1-330)"; }
      res "y8dead: Docker $(docker version -f '{{.Server.Version}}'), storage $(docker info -f '{{.Driver}}')"; y8_dl "after the removal"; k=$(docker ps -a --no-trunc --format '{{.ID}} [{{.Names}}]' | sed -n 's/ \[\]$//p' | head -1); res "y8dead: a container without a name: ${k:-none}; its folder: $(ls -la "/var/lib/docker/containers/$k" 2>&1 | tail -n +2 | awk '{print $5, $9}' | tr '\n' ' ' | cut -c1-200)"
      y8_in "1 as it is"; [ "$rc" = 0 ] && return 0; y8_dl "after the failed install"
      y8_in "2 the same command again"; [ "$rc" = 0 ] && return 0
      if [ -n "$k" ]; then res "y8dead: docker rm -f of it: $(docker rm -f "$k" 2>&1 | cut -c1-160)"; docker ps -a --format '{{.Names}}' | grep -E '^[0-9a-f]{12}_awg-router$' | xargs -r docker rm -f 2>&1 | sed 's/^/rm: /'; y8_in "3 after docker rm -f"; [ "$rc" = 0 ] && return 0; fi
      res "y8dead: docker container prune: $(docker container prune -f 2>&1 | tr '\n' ' ' | cut -c1-200)"; y8_in "4 after prune"; [ "$rc" = 0 ] && return 0
      systemctl restart docker; sleep 5; y8_dl "Docker restarted"; y8_in "5 after a restart of Docker"; [ "$rc" = 0 ] && return 0
      systemctl stop docker docker.socket; [ -n "$k" ] && mv "/var/lib/docker/containers/$k" /root/dead-container; systemctl start docker.socket docker; sleep 5; y8_dl "its folder taken away"; y8_in "6 its folder taken away" ;;
    y8look)    # взгляд без клиентов: после обрыва новой установки или удаления
      for t in $(seq 1 45); do docker ps >/dev/null 2>&1 && break; sleep 1; done; sleep 20; y8_cs "$VAR: before anybody"
      res "$VAR: units [$(ls /etc/systemd/system 2>/dev/null | grep -E '^(awg-router|awg-quick)' | tr '\n' ' ')] links [$(ls /sys/class/net | grep -E '^awg' | tr '\n' ' ')] host config $([ -f "$HOSTCONF" ] && echo yes || echo no) dpkg: $(dpkg --audit 2>&1 | wc -l) lines of trouble; zero-length files: $(find "$DIR" -maxdepth 3 -type f -size 0 -not -name '*.lock' -not -path '*/static/*' -not -name '__init__.py' 2>/dev/null | sed "s,$DIR/,," | tr '\n' ' ')" ;;
    y8after)   # $VAR — метка: после настоящей загрузки
      sysctl -qw net.netfilter.nf_log_all_netns=1 2>/dev/null; for t in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
      res "$VAR: containers without a name: $(docker ps -a --format '{{.ID}} [{{.Names}}] {{.State}} project={{.Label "com.docker.compose.project"}} oneoff={{.Label "com.docker.compose.oneoff"}}' | grep '\[\]' | tr '\n' ';')"
      res "$VAR: up $(cut -d. -f1 /proc/uptime)s, boot problems: $(systemctl list-units --failed --no-legend | awk '{print $1, $2}' | tr '\n' ' '), module $(cat /sys/module/amneziawg/version 2>/dev/null || echo none)"; y8_cs "$VAR: before anybody"
      res "$VAR: files of zero length in the panel's folder: $(find "$DIR" -maxdepth 3 -type f -size 0 -not -name '*.lock' -not -path '*/static/*' -not -name '__init__.py' 2>/dev/null | sed "s,$DIR/,," | tr '\n' ' ')"
      for k in "$DIR/.env" "$DIR/.env.bak"; do res "$VAR: $(basename "$k"): $([ -e "$k" ] && echo "$(stat -c '%s bytes, inode %i, changed %y' "$k" | cut -c1-70), lines $(wc -l <"$k"), zero bytes $(tr -dc '\000' <"$k" | wc -c), has: $(grep -oE '^(PANEL_PASSWORD|PANEL_ACCESS|PANEL_PORT|AWG_MODE)=.' "$k" | cut -d= -f1 | tr '\n' ' ')" || echo MISSING)"; done
      res "$VAR: the root file system: $(findmnt -no FSTYPE,OPTIONS -T "$DIR" | cut -c1-80)"
      renet; pkill -f 'probe' ; sleep 1; client_up; [ -f "$LOGS/wgpk" ] && wg_client; c5_after "$VAR" 200; y8_cs "$VAR"
      [ "$VAR" = reboot ] && upd bpx 1.27.0 ;;
    y8cutvm)   # CUT — шаг, VAR — команда: обрыв питания; дальше — y8after и y8again
      case "${VAR:-upd}" in upd) cmd="env AWGR_SRC_URL=file://$LOGS/$(cat "$LOGS/next" 2>/dev/null || echo bpx).tgz awg-router update" ;; rb) cmd="env AWGR_SRC_URL=$REL_URL awg-router update" ;; tohost) cmd="env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure" ;;
        tocont) cmd="env AWGR_MODE=container AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure" ;; new) cmd="cat /root/src/install.sh | env AWGR_SRC_URL=file://$LOGS/br.tgz AWGR_INSTALL=$([ "$MODE" = host ] && echo host || echo container) AWGR_ACCESS=ssh AWGR_ENGINE=${ENGINE:-go} bash" ;;
        un) cmd="bash $HERE/st.sh fn y8_un" ;; esac
      echo "$cmd" >"$LOGS/cut-cmd"; log="$LOGS/cutvm.log"; [ "${VAR:-}" = un ] && log="$LOGS/un.log"; [ -f "$DIR/.env" ] && { cp "$DIR/.env" "/root/env.before"; base; wgbase; }; sync
      setsid bash -c "$cmd" </dev/null >"$LOGS/cutvm.log" 2>&1 &
      python3 "$HERE/cut.py" "${CUT:-u2}" power $! "$log" 1500; res "y8cutvm ${VAR:-upd} ${CUT:-u2}: rc=$? NOT cut"; tail -n 5 "$log" ;;
    y8again)   # та же команда после обрыва
      cmd=$(cat "$LOGS/cut-cmd"); log="$LOGS/again.log"; timeout 2400 bash -c "$cmd" </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 24 | sed 's/^/again says: /'; [ "${VAR:-}" = un ] && y8_nc "$LOGS/un.log" | tail -n 16 | sed 's/^/again says: /'
      docker images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.Size}}' | grep -iE 'awg|amnezia|none' | sed 's/^/image: /' | head -12
      if [ "$rc" != 0 ]; then
        sed 's/^/up.log: /' "$DIR/data/up.log" | tail -n 12; docker ps -a --format '{{.Names}} {{.Status}}' | grep awg-router | sed 's/^/now: /'; res "again ${VAR:-upd}: rc=$rc the FIRST time"; y8_cs "again ${VAR:-upd}: after the first"
        t=$(date +%s); timeout 2400 bash -c "$cmd" </dev/null >"$log" 2>&1; rc=$?; y8_nc "$log" | tail -n 5 | sed 's/^/second again says: /'; res "again ${VAR:-upd}: the SECOND time: rc=$rc in $(( $(date +%s) - t ))s"
      fi
      res "again ${VAR:-upd}: rc=$rc"; [ "${VAR:-}" = un ] && { y8_cs "again un"; return 0; }
      if [ "${VAR:-}" = new ]; then for k in iptables nftables conntrack wireguard-tools; do dpkg -s "$k" >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$k" >/dev/null 2>&1; done; prep 1.27.0; wg_up; return 0; fi
      t=$(wait_panel "$([ "${VAR:-}" = rb ] && echo 1.26.0 || echo 1.27.0)" 150); c5_after "again ${VAR:-upd}" 150; y8_cs "again ${VAR:-upd}"
      res "again ${VAR:-upd}: .env lost or changed: $(diff <(grep -vE '^#|AWG_MODE|AWG_INIT' "/root/env.before" | sort) <(grep -vE '^#|AWG_MODE|AWG_INIT' "$DIR/.env" | sort) | tr '\n' '|' | sed -E 's/=[^|]*/=…/g' | cut -c1-200)"; c4_ctl "again ${VAR:-upd}"
      case "$cmd" in *bpx.tgz*) echo br >"$LOGS/next" ;; *) echo bpx >"$LOGS/next" ;; esac      # следующее обновление — на другой образ
      [ "${VAR:-}" = rb ] && { upd br 1.27.0; echo bpx >"$LOGS/next"; } ;;
    y8gone)    # «убрать всё» и сравнение с чистой системой
      y8_un; rc=$?; y8_nc "$LOGS/un.log" | tail -n 24 | sed 's/^/uninstall says: /'
      res "y8gone: rc=$rc"; pkill -f 'f2-awg-go|probe|site.py' ; for k in ucli uwg usite; do ip netns del "$k" 2>/dev/null; done; for k in uc0 usite0 uw0; do ip link del "$k" 2>/dev/null; done; nft delete table inet f2diag 2>/dev/null
      y8_snap "$LOGS/sys-after"; diff "$LOGS/sys-before" "$LOGS/sys-after" | grep '^[<>]' | grep -vE '/usr/local/bin/f2-|DOCKER|docker0|usite|uc0|uw0|ss[ab]|/etc/(cloud|netplan)|/var/lib/dpkg' >"$LOGS/sys-diff"
      res "y8gone: left after «remove everything» (> — new, < — gone): $(wc -l <"$LOGS/sys-diff") lines"; cut -c1-160 "$LOGS/sys-diff" | sed 's/^/diff: /' | head -n 150 ;;
    *) echo "no chain $1"; return 2 ;;
  esac
}
