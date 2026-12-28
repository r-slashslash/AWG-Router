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
y8_up() { install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; appkey >"$LOGS/hostkey"; }
y8_cs() { res "$1: containers=[$(docker ps -a --format '{{.Names}}={{.State}}' 2>/dev/null | grep -E 'awg|amnezia' | sort | tr '\n' ' ')] policy: panel=$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' awg-router 2>/dev/null) marks=[$(ls "$DIR/data" 2>/dev/null | grep -xE 'mode-from|host-move|port-change.json|installing|old-images' | tr '\n' ' ')] mode=$(envget AWG_MODE) helper=$([ -x /usr/local/bin/awg-router ] && echo yes || echo no) panel=$(ver 2>/dev/null)"; }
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
      timeout 900 $cmd </dev/null >/run/y8.fifo 2>&1; rc=$?; wait "$rd"; hide_secrets "$DIR"; y8_nc "$log" | tail -n 6 | sed 's/^/says: /'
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
      y8_up || return 1; k=$(pgrep -x dockerd | head -1)
      for w in "awg-router info" "env AWGR_SRC_URL=file://$LOGS/bpx.tgz awg-router update" "awg-router restart" "awg-router logs"; do
        log="$LOGS/y8mute.log"; kill -STOP "$k"; n0=$(date +%s)
        # shellcheck disable=SC2086
        timeout -k 5 240 $w </dev/null >"$log" 2>&1; rc=$?; kill -CONT "$k"; hide_secrets "$DIR"
        res "y8mute: Docker hangs: «${w##*awg-router }»: rc=$rc after $(( $(date +%s) - n0 ))s (124 — still waiting at 240 s); the last words: $(y8_nc "$log" | tail -n 2 | tr '\n' '|' | cut -c1-200)"; pkill -9 -f install.sh; sleep 8
      done
      kill -STOP "$k"; n0=$(date +%s); timeout -k 5 240 python3 "$HERE/ptyrun.py" "$LOGS/y8mute-un.log" 230 "awg-router uninstall" 'Type yes: =>yes\n' 'Enter a number \[1\]: =>1\n'; rc=$?; kill -CONT "$k"; pkill -9 -f install.sh
      res "y8mute: Docker hangs: uninstall: rc=$rc after $(( $(date +%s) - n0 ))s; says: $(y8_nc "$LOGS/y8mute-un.log" | tail -n 2 | tr '\n' '|' | cut -c1-200)"
      sleep 10; c5_after "y8mute: Docker answers again" 90; y8_cs "y8mute: end" ;;
    y8env)
      truncate -s 90M /root/panel.img; mkfs.ext4 -q -F /root/panel.img; mkdir -p "$DIR"; mount -o loop /root/panel.img "$DIR"      # lost+found остаётся: установщику он не мешает
      y8_up || return 1; printf 'EXIT_ENGINE=go\nSNI_PROXY_PORT=10444\nACME_HTTP_PORT=8080\n' >>"$DIR/.env"; cp "$DIR/.env" "$LOGS/env.before"
      dd if=/dev/zero of="$DIR/fill" bs=4k 2>/dev/null; cat /dev/zero >>"$DIR/fill" 2>/dev/null; df -Pk "$DIR" | tail -1; log="$LOGS/y8env.log"
      y8_gone() { for k in EXIT_ENGINE SNI_PROXY_PORT ACME_HTTP_PORT; do grep -q "^$k=" "$DIR/.env" || printf '%s ' "$k"; done; }
      c5_run "$log" env AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh"; rc=$?; y8_nc "$log" | tail -n 25 | sed 's/^/says: /'
      res "y8env: the panel's disk is full, the installer again: rc=$rc; .env $(stat -c %s "$LOGS/env.before") → $(stat -c %s "$DIR/.env") bytes, .env.bak $(stat -c %s "$DIR/.env.bak" 2>/dev/null) bytes; written by hand and gone: [$(y8_gone)]; other lines changed: $(diff <(grep -v '^#' "$LOGS/env.before" | sort) <(grep -v '^#' "$DIR/.env" | sort) | grep -cE '^[<>] (PANEL|PUBLIC|AWG)')"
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
      res "y8nat: the address sites are closed; this machine's own address is private: $(hostip | sed -E 's/\.[0-9]+\.[0-9]+$/.x.x/'); .env PUBLIC_HOST=$(grep '^PUBLIC_HOST=' "$DIR/.env" | cut -d= -f2 | sed -E 's/\.[0-9]+\.[0-9]+$/.x.x/'); a warning: $(y8_nc "$LOGS/install.log" | grep -ciE 'private|could not detect|check the address')"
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
        timeout 20 awg-router $w </dev/null >"$LOGS/y8cmd.log" 2>&1; rc=$?; res "y8cmd: «$w»: rc=$rc: $(y8_nc "$LOGS/y8cmd.log" | tail -n 2 | tr '\n' '|' | cut -c1-200)"; done
      k=$(envget PANEL_PASSWORD); docker stop awg-router >/dev/null; awg-router info >"$LOGS/y8cmd.log" 2>&1; res "y8cmd: info, the panel stopped: rc=$?: $(y8_nc "$LOGS/y8cmd.log" | tr '\n' '|' | cut -c1-200)"
      systemctl stop docker docker.socket; for w in info password restart logs; do timeout 60 awg-router "$w" >"$LOGS/y8cmd.log" 2>&1 </dev/null; rc=$?; hide_secrets "$DIR"; res "y8cmd: Docker stopped: $w: rc=$rc: $(y8_nc "$LOGS/y8cmd.log" | tail -n 4 | tr '\n' '|' | cut -c1-260)"; done
      res "y8cmd: the password in .env after it: $([ "$k" = "$(envget PANEL_PASSWORD)" ] && echo the same || echo NEW)"; systemctl start docker.socket docker; sleep 5; docker start awg-router >/dev/null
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
    y8snap)
      y8_nodocker; for k in /usr/libexec/docker /usr/local/lib/docker /home/runner/.docker /root/.docker; do [ -e "$k" ] && mv "$k" "$k.away"; done
      snap install docker 2>&1 | tail -1; sleep 10; hash -r; res "y8snap: docker is $(command -v docker), server $(docker version -f '{{.Server.Version}}' 2>&1 | tail -1 | cut -c1-60)"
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
    # ------------------------------------------------------------ виртуальные машины (audit/ya8a/vm.sh)
    y8clean)   # MODE own|host; ENGINE kernel|go: команда из README, ответы — в терминале
      k=1; [ "$MODE" = host ] && k=2; w=1; [ "${ENGINE:-kernel}" = go ] && w=2
      y8_snap "$LOGS/sys-before"; free -m | sed -n 2p; df -Pm / | tail -1; log="$LOGS/clean.log"; n0=$(date +%s)
      python3 "$HERE/ptyrun.py" "$log" 2400 "cat /root/src/install.sh | AWGR_SRC_URL=file://$LOGS/br.tgz bash" "Where should the tunnels run\\?(?s:.*)Enter a number \\[1\\]: =>$k\\n" 'How will you open the panel\?(?s:.*)Enter a number \[1\]: =>2\n' \
        "Which AmneziaWG engine(?s:.*)Enter a number \\[1\\]: =>$w\\n" 'Panel port \[[0-9]*\]: =>\n'; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | sed 's/^/says: /' | head -n 110
      . /etc/os-release; res "y8clean: $PRETTY_NAME, kernel $(uname -r): rc=$rc in $(( $(date +%s) - n0 ))s; Docker $(docker version -f '{{.Server.Version}}' 2>/dev/null), Compose $(docker compose version --short 2>/dev/null), python $(/usr/bin/python3 -V 2>&1 | cut -d' ' -f2), bash $BASH_VERSION, module $(cat /sys/module/amneziawg/version 2>/dev/null || echo none), warnings: $(y8_nc "$log" | grep -E '^ *! ' | tr '\n' '|' | cut -c1-500)"
      res "y8clean: strange words of the programs: $(y8_nc "$log" | grep -iE 'command not found|unrecognized|invalid option|unexpected argument|syntax error|No such file' | tr '\n' '|' | cut -c1-300)"
      free -m | sed -n 2p; df -Pm / | tail -1; systemctl list-units --failed --no-legend | sed 's/^/failed unit: /'
      for k in iproute2 iptables nftables conntrack; do dpkg -s "$k" >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq "$k" >/dev/null 2>&1; done
      [ "$rc" = 0 ] || return 1; prep 1.27.0 || return 1; wg_up; ss_on; sleep 5; hm_view "y8clean" ;;
    y8arm)     # ARM целиком: установка с модулем ядра, все входы, обновление, переход, «убрать всё»
      y8_snap "$LOGS/sys-before"; ENGINE=kernel install_from "$LOGS/br.tgz"; y8_nc "$LOGS/install.log" | sed 's/^/says: /' | head -n 60; prep 1.27.0 || return 1; wg_up; ss_on; hm_view "y8arm"
      upd bpx 1.27.0; k=container; [ "$MODE" = own ] && k=host
      c5_run "$LOGS/arm.log" env AWGR_MODE=$k AWGR_MOVE=yes AWGR_ACCESS=ssh bash "$DIR/install.sh" --reconfigure; res "y8arm: the switch to $k rc=$?"; c5_after "y8arm: switched"; reboot_emu
      y8_un; res "y8arm: remove everything rc=$?"; y8_nc "$LOGS/un.log" | tail -n 16 | sed 's/^/uninstall says: /' ;;
    y8base)    # установка со всеми входами и клиентами, без вопросов (до обрывов)
      rm -f "$LOGS/prep-done" "$LOGS/wgpk" "$LOGS/next"; y8_up || return 1; ss_on; sleep 5; hm_view "y8base" ;;
    y8look)    # взгляд без клиентов: после обрыва новой установки или удаления
      for t in $(seq 1 45); do docker ps >/dev/null 2>&1 && break; sleep 1; done; sleep 20; y8_cs "$VAR: before anybody"
      res "$VAR: units [$(ls /etc/systemd/system 2>/dev/null | grep -E '^(awg-router|awg-quick)' | tr '\n' ' ')] links [$(ls /sys/class/net | grep -E '^awg' | tr '\n' ' ')] host config $([ -f "$HOSTCONF" ] && echo yes || echo no) dpkg: $(dpkg --audit 2>&1 | wc -l) lines of trouble; zero-length files: $(find "$DIR" -maxdepth 3 -type f -size 0 -not -name '*.lock' -not -path '*/static/*' -not -name '__init__.py' 2>/dev/null | sed "s,$DIR/,," | tr '\n' ' ')" ;;
    y8after)   # $VAR — метка: после настоящей загрузки
      sysctl -qw net.netfilter.nf_log_all_netns=1 2>/dev/null; for t in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
      res "$VAR: up $(cut -d. -f1 /proc/uptime)s, boot problems: $(systemctl list-units --failed --no-legend | awk '{print $1, $2}' | tr '\n' ' '), module $(cat /sys/module/amneziawg/version 2>/dev/null || echo none)"; y8_cs "$VAR: before anybody"
      res "$VAR: files of zero length in the panel's folder: $(find "$DIR" -maxdepth 3 -type f -size 0 -not -name '*.lock' -not -path '*/static/*' -not -name '__init__.py' 2>/dev/null | sed "s,$DIR/,," | tr '\n' ' ')"
      renet; pkill -f 'probe' ; sleep 1; client_up; [ -f "$LOGS/wgpk" ] && wg_client; c5_after "$VAR" 200; y8_cs "$VAR"
      [ "$VAR" = reboot ] && upd bpx 1.27.0 ;;
    y8cutvm)   # CUT — шаг, VAR — команда: обрыв питания; дальше — y8after и y8again
      case "${VAR:-upd}" in upd) cmd="env AWGR_SRC_URL=file://$LOGS/$(cat "$LOGS/next" 2>/dev/null || echo bpx).tgz awg-router update" ;; rb) cmd="env AWGR_SRC_URL=$REL_URL awg-router update" ;; tohost) cmd="env AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure" ;;
        tocont) cmd="env AWGR_MODE=container AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure" ;; new) cmd="env AWGR_SRC_URL=file://$LOGS/br.tgz AWGR_INSTALL=$([ "$MODE" = host ] && echo host || echo container) AWGR_ACCESS=ssh AWGR_ENGINE=${ENGINE:-go} bash /root/src/install.sh --update" ;;
        un) cmd="bash $HERE/st.sh fn y8_un" ;; esac
      echo "$cmd" >"$LOGS/cut-cmd"; log="$LOGS/cutvm.log"; [ "${VAR:-}" = un ] && log="$LOGS/un.log"; [ -f "$DIR/.env" ] && { cp "$DIR/.env" "$LOGS/env.before"; base; wgbase; }; sync
      setsid bash -c "$cmd" </dev/null >"$LOGS/cutvm.log" 2>&1 &
      python3 "$HERE/cut.py" "${CUT:-u2}" power $! "$log" 1500; res "y8cutvm ${VAR:-upd} ${CUT:-u2}: rc=$? NOT cut"; tail -n 5 "$log" ;;
    y8again)   # та же команда после обрыва
      cmd=$(cat "$LOGS/cut-cmd"); log="$LOGS/again.log"; timeout 2400 bash -c "$cmd" </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"; y8_nc "$log" | tail -n 24 | sed 's/^/again says: /'; [ "${VAR:-}" = un ] && y8_nc "$LOGS/un.log" | tail -n 16 | sed 's/^/again says: /'
      res "again ${VAR:-upd}: rc=$rc"; [ "${VAR:-}" = un ] && { y8_cs "again un"; return 0; }
      if [ "${VAR:-}" = new ]; then for k in iptables nftables conntrack wireguard-tools; do dpkg -s "$k" >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$k" >/dev/null 2>&1; done; prep 1.27.0; wg_up; return 0; fi
      t=$(wait_panel "$([ "${VAR:-}" = rb ] && echo 1.26.0 || echo 1.27.0)" 150); c5_after "again ${VAR:-upd}" 150; y8_cs "again ${VAR:-upd}"
      res "again ${VAR:-upd}: .env lost or changed: $(diff <(grep -vE '^#|AWG_MODE|AWG_INIT' "$LOGS/env.before" | sort) <(grep -vE '^#|AWG_MODE|AWG_INIT' "$DIR/.env" | sort) | tr '\n' '|' | sed -E 's/=[^|]*/=…/g' | cut -c1-200)"; c4_ctl "again ${VAR:-upd}"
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
