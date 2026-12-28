"""Держит ли тест: по одной поломке на защиту части 8а (установщик). python3 -I mut8a.py <код> <потоков> <файл итога> [--all] [--shard=k/n] [имена]"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST)
I="install.sh"
M=[
 ("КОНТРОЛЬ",I,"KERNEL_MIN=3\n","KERNEL_MIN=3   \n"),
 # --- замок и скачивание
 ("lock-busy",I,"      echo \"Another AWG Router installer is running: nothing was changed. Run the same command again when it ends.\" >&2\n      exit 1\n","      :\n"),
 ("lock-live",I,"[ \"$(basename \"$(readlink \"/proc/$pid/exe\")\")\" = bash ]; then","true; then"),
 ("lock-pid",I,"  echo \"$$\" >\"$INSTALL_LOCK\"\n",""),
 ("lock-export",I,"  export AWGR_LOCKED=\"$$\"\n",""),
 ("fetch-sum",I,"      if [ -z \"$sum\" ] || ! echo \"$sum  $tmp/src.tgz\" | sha256sum -c --status 2>/dev/null \\\n","      if false \\\n"),
 ("fetch-not404",I,"    elif [ \"$code\" != 404 ]; then\n","    elif false; then\n"),
 ("fetch-api200",I,"-o \"$tmp/src.tgz\" \"$api_url\" 2>/dev/null)\" = 200 ]; then","-o \"$tmp/src.tgz\" \"$api_url\" 2>/dev/null)\" != 000 ]; then"),
 ("fetch-api-sum",I,"        code=200; sum_url=\"$api_sum_url\"\n","        code=200\n"),
 ("fetch-src-sum",I,"     && [ \"${BASH_REMATCH[1],,}\" = \"${REPO,,}\" ]; then","     && false; then"),
 ("fetch-src-case",I,"[ \"${BASH_REMATCH[1],,}\" = \"${REPO,,}\" ]","[ \"${BASH_REMATCH[1]}\" = \"$REPO\" ]"),
 ("fetch-old-warn",I,"      echo \"Warning: the installer of AWG Router $v updates Docker Compose and buildx to unchecked latest versions from GitHub.\"\n","      :\n"),
 ("fetch-broken-rm",I,"  [ \"$rc\" = 0 ] && return 0\n  rm -rf \"${1:?}\"\n","  [ \"$rc\" = 0 ] && return 0\n"),
 ("fetch-unpack-rc",I,"  rm -rf \"$tmp\"\n  [ \"$rc\" = 0 ] && return 0\n","  rm -rf \"$tmp\"\n  return 0\n"),
 ("put-hup",I,"    trap '' HUP INT TERM                        #","    :                        #"),
 ("put-sync",I,"    sync -f \"$1\" 2>/dev/null || sync            #","    :            #"),
 ("put-app-whole",I,"      mv \"$to/app\" \"$from.app\" || exit 1\n      mv app \"$to/app\" || { mv \"$from.app\" \"$to/app\"; exit 1; }\n      rm -rf \"${from:?}.app\"\n","      cp -r app/. \"$to/app/\"; rm -rf app\n"),
 ("put-last",I,"! -path ./docker-compose.yml ! -path ./IMAGES ! -path ./install.sh \\\n","\\\n"),
 ("put-images",I,"    [ -f IMAGES ] || rm -f \"$to/IMAGES\"\n",""),
 ("arm-note",I,"  echo \"Note: AWG Router $v has no AmneziaWG server image for ARM: the AmneziaWG container stays as it is.\"\n","  :\n"),
 ("app-back-left",I,"      left=1\n","      :\n"),
 ("app-back-keep",I,"  [ \"$left\" = 1 ] || [ \"${2:-}\" = keep ] || rm -f \"$f\"\n","  [ \"$left\" = 1 ] || rm -f \"$f\"\n"),
 ("image-digest",I,"    | grep -E '^[a-z0-9][a-z0-9./_-]*@sha256:[0-9a-f]{64}$' || true","    | grep . || true"),
 ("image-build",I,"  [ \"${AWGR_BUILD:-}\" = 1 ] && return 0\n  local f=","  local f="),
 ("pull-fg",I,"  timeout --foreground 5 true 2>/dev/null && fg=(--foreground)\n",""),
 ("pull-gone",I,"      kill -0 \"$$\" 2>/dev/null || cut=1       #","      :       #"),
 ("pull-gone2",I,"  trap - INT\n  kill -0 \"$$\" 2>/dev/null || cut=1\n","  trap - INT\n"),
 ("pull-130",I,"  [ \"$cut\" = 0 ] && [ \"$rc\" != 130 ] || return 130\n",""),
 ("pull-lock",I,">\"$3\" 2>&1 9>&-; rc=$?; fi      #",">\"$3\" 2>&1; rc=$?; fi      #"),
 ("pull-fast",I,"    [ $(( SECONDS - t1 )) -lt \"${AWGR_PULL_FAST:-10}\" ] && grep","    grep"),
 ("pull-space",I,"    grep -iE \"no matching manifest|no space left|cannot connect to the docker daemon\" \"$3\" >/dev/null && break\n",""),
 ("pull-arch",I,"  if [ -n \"$got\" ] && [ \"$got\" != \"$want\" ]; then","  if false; then"),
 ("old-img-stop",I,"try again later.\" >&2\n    return 1\n  done\n  rm -f \"$log\"","try again later.\" >&2\n    return 0\n  done\n  rm -f \"$log\""),
 ("old-img-cancel",I,"    if [ \"$rc\" = 130 ]; then echo \"Cancelled: nothing was changed.\" >&2; return 1; fi\n",""),
 ("old-img-own",I,"         | grep -x \"$1/awg-server/data\" >/dev/null; then continue; fi\n    [ \"$n\" = 0 ]","         | grep . >/dev/null; then continue; fi\n    [ \"$n\" = 0 ]"),
 # --- откат ниже 1.27.0
 ("has-link",I,"      || [ -f \"$1/data/link.json\" ] || docker container inspect awg-router-wg"," || docker container inspect awg-router-wg"),
 ("has-wg",I," || docker container inspect awg-router-wg >/dev/null 2>&1; then\n    return 0","; then\n    return 0"),
 ("has-socks-host",I,"    [ \"${2:-}\" = container ] \\\n      && [","    false \\\n      && ["),
 ("has-near",I," || ip rule show 2>/dev/null | grep -E \"$near\" >/dev/null \\\n"," \\\n"),
 ("has-rexit",I,"      || { command -v iptables >/dev/null 2>&1 && iptables -S INPUT 2>/dev/null | grep -- '--comment awgr-rexit-' >/dev/null; } \\\n",""),
 ("has-inports",I,"      || { command -v nft >/dev/null 2>&1 && nft list table inet awgr_in >/dev/null 2>&1; }; }","      ; }"),
 ("rb-docker",I,"  if ! start_daemon; then\n    echo \"Nothing was changed: the Docker service does not start (see the lines above). Run the same command again when it works.\" >&2\n    return 1\n  fi\n",""),
 ("rb-cutmode",I,"  if [ -f \"$1/data/mode-from\" ] || [ -f \"$1/data/host-move\" ]; then\n    echo \"Nothing","  if false; then\n    echo \"Nothing"),
 ("rb-images",I,"  old_images \"$1\" \"${2:-}\" \"${3:-$1}\" || return 1\n",""),
 ("rb-hup",I,"  trap '' HUP\n  command -v setsid","  command -v setsid"),
 ("rb-setsid",I,"  command -v setsid >/dev/null 2>&1 && sid=(setsid -w)\n",""),
 ("rb-always",I,"    docker update --restart always awg-router >/dev/null 2>&1\n    docker stop -t 20","    docker stop -t 20"),
 ("rb-unless",I,"  docker update --restart unless-stopped awg-router >/dev/null 2>&1\n",""),
 ("rb-fail",I,"  if [ \"$rc\" != 0 ]; then\n    docker start awg-router >/dev/null 2>&1\n","  if false; then\n    docker start awg-router >/dev/null 2>&1\n"),
 ("rb-dirs",I," -e \"AWGR_WG_HOST_DIR=$1/awg-server/wg\" -e \"AWGR_SOCKS_HOST_DIR=$1/awg-server/socks\" \\\n"," \\\n"),
 ("rb-dns-line",I,"        && echo \"  ! Version $2 makes","        && : \"  ! Version $2 makes"),
 ("rb-hide",I,"  export PATH=\"$d:$PATH\"\n",""),
 # --- слова и первая половина
 ("words-list",I,"    [[ \"$v\" =~ ^($list)?$ ]] || {","    true || {"),
 ("words-case",I,"v=\"${v,,}\"\n    if","\n    if"),
 ("words-move",I,"     if [ \"${AWGR_MOVE:-}\" = yes ] && [ \"${AWGR_MODE:-}\" != host ]; then","     if false; then"),
 ("first-root",I,"    [ \"$(id -u)\" = 0 ] || { echo \"Run as root: sudo -i, then the same command again\" >&2; exit 1; }\n",""),
 ("first-own",I,"        exec bash \"$_target/install.sh\" \"$@\" </dev/null\n","        :\n"),
 ("first-lock",I,"*) install_lock; rm -rf \"${_target:?}\"/.new-[0-9]* ;; esac","*) rm -rf \"${_target:?}\"/.new-[0-9]* ;; esac"),
 ("first-left",I,"*) install_lock; rm -rf \"${_target:?}\"/.new-[0-9]* ;; esac","*) install_lock ;; esac"),
 ("first-trap",I,"    trap 'rm -rf \"${_new:?}\"' EXIT\n",""),
 ("first-leave",I,"      if ! ver_ge \"$_v\" 1.27.0; then leave_router \"$_target\" \"$_v\" \"$_new\" || exit 1; _left=1; fi\n","      if [ \"$_update\" = 1 ] && ! ver_ge \"$_v\" 1.27.0; then leave_router \"$_target\" \"$_v\" \"$_new\" || exit 1; _left=1; fi\n"),
 ("first-126",I,"      if ! ver_ge \"$_v\" 1.26.0; then\n","      if false; then\n"),
 ("first-restart",I,"      [ \"$_left\" = 0 ] || docker start awg-router >/dev/null 2>&1       #","      :       #"),
 ("first-hide",I,"    if [ \"$_had\" = 1 ] && [ -n \"$_v\" ] && ! ver_ge \"$_v\" 1.27.0; then hide_stopped \"$_target\"; fi\n",""),
 ("first-drain",I,"    # Not from a terminal: under bash -c \"$(curl ...)\" there is no pipe, and cat would wait for input\n    [ -n \"$_src\" ] || [ -t 0 ] || cat >/dev/null\n","    # Not from a terminal: under bash -c \"$(curl ...)\" there is no pipe, and cat would wait for input\n"),
 ("die-panel",I," [ \"${PANEL_PAUSED:-0}\" != 1 ] || docker start \"$NAME\" >/dev/null 2>&1; exit 1; }"," exit 1; }"),
 # --- порты
 ("port-zero",I,"  if ! [[ \"$p\" =~ ^[1-9][0-9]*$ ]] || [ \"$p\" -gt 65535 ]; then\n    echo \"A number from 1 to 65535 is required\"\n  elif [ \"$p\" = \"${2:-}\" ]","  if ! [[ \"$p\" =~ ^[0-9]+$ ]] || [ \"$p\" -gt 65535 ]; then\n    echo \"A number from 1 to 65535 is required\"\n  elif [ \"$p\" = \"${2:-}\" ]"),
 ("port-80",I,"  elif [ \"$p\" = 80 ]; then\n    echo \"Port 80","  elif false; then\n    echo \"Port 80"),
 ("port-unsafe",I,"  elif unsafe_port \"$p\"; then\n","  elif false; then\n"),
 ("port-sni",I,"  elif [ \"$p\" = \"${SNI_PORT:-10443}\" ]; then\n","  elif false; then\n"),
 ("port-socks",I,"  elif [ \"$p\" = \"$(conf_port \"${SOCKS_DATA:-}/socks.conf\")\" ]; then\n    echo \"Port $p is the SOCKS5 server's, pick another\"\n  elif if","  elif false; then :\n  elif if"),
 ("port-443",I,"if [ \"$p\" = 443 ]; then tcp_busy \"$p\"; else port_busy \"$p\"; fi","port_busy \"$p\""),
 ("awgport-53",I,"  elif [ \"$p\" = 53 ]; then\n","  elif false; then\n"),
 ("awgport-wg",I,"  elif [ \"$p\" = \"$(conf_port \"${WG_DATA:-}/awgw0.conf\")\" ]; then\n","  elif false; then\n"),
 ("awgport-udp",I,"  elif udp_busy \"$p\" && ! replaced_port \"$p\"; then","  elif port_busy \"$p\" && ! replaced_port \"$p\"; then"),
 ("awgport-replaced",I," && ! replaced_port \"$p\"; then","; then"),
 ("awg-avoid",I,"[[ \"$AWG_AVOID\" == *\" $1 \"* ]] && echo avoided || awg_port_problem \"$1\"","awg_port_problem \"$1\""),
 ("info-8443",I,"    lport=\"$port\"; [ \"$port\" -ge 1024 ] 2>/dev/null || {","    lport=\"$port\"; true || {"),
 # --- модуль ядра
 ("k-virt",I,"  if [ -n \"$virt\" ] && [ \"$virt\" != none ]; then","  if false; then"),
 ("k-panic-own",I,"  [ \"$(sysctl -n kernel.panic 2>/dev/null || echo 1)\" = 0 ] || return 0\n",""),
 ("k-ppa-fpr",I," \\\n     || ! gpg --batch --show-keys --with-colons \"$tmp/key.gpg\" 2>/dev/null | grep \"^fpr:::::::::$fp:\" >/dev/null; then","; then"),
 ("k-apt-again",I,"  [ -n \"${KERNEL_APT:-}\" ] || return 1\n  sleep 30; kernel_apt_update\n  apt-get install","  return 1\n  apt-get install"),
 ("k-block",I,"  rm -f \"$MODBLOCK\"          #","  :          #"),
 ("k-old-loaded",I,"  if [ -n \"$v\" ] && module_new_enough \"$v\"; then\n    ok \"Already loaded","  if [ -n \"$v\" ]; then\n    ok \"Already loaded"),
 ("k-stale",I,"  kernel_stale || return 1\n",""),
 ("k-newer",I,"    kernel_newer \"$cur\" \"$(kernel_of \"$k\")\" && LC_ALL=C","    LC_ALL=C"),
 ("k-sim",I," && LC_ALL=C apt-get install -s -y \"linux-image-$k\" \"linux-headers-$k\" >/dev/null 2>&1 && {"," && {"),
 ("k-build-rm",I,"    apt-get remove -y -qq \"$pkg\" -o DPkg::Lock::Timeout=300 >/dev/null 2>&1   #","    :   #"),
 ("k-reinstall",I,"\"$pkg\" --reinstall -o","\"$pkg\" -o"),
 ("k-load-rm",I,"  if ! modprobe amneziawg 2>/dev/null; then\n    apt-get remove -y -qq \"$pkg\" -o DPkg::Lock::Timeout=300 >/dev/null 2>&1\n","  if ! modprobe amneziawg 2>/dev/null; then\n"),
 ("k-ppa-old",I,"      rmmod amneziawg 2>/dev/null; apt-get remove","      apt-get remove"),
 ("k-kind",I,"    || apt-get install -y -qq \"linux-headers-$kind\" -o","    || true apt-get install -y -qq \"linux-headers-$kind\" -o"),
 ("k-autoload",I,"  module_autoload && ok \"Loaded at boot too ($MODLOAD)\"\n  kernel_panic_reboot\n  kernel_next\n}","  kernel_panic_reboot\n  kernel_next\n}"),
 # --- сервер на хосте, переносы, обрывы
 ("aside-other",I,"  if [ ! -e \"$1\" ] && ! compgen -G \"$d/*.conf\" | grep -vxF \"$HOSTCONF\" >/dev/null; then","  if [ ! -e \"$1\" ]; then"),
 ("unit-link",I,"    ip link del \"$2\" >/dev/null 2>&1\n    # nothing","    # nothing"),
 ("unit-kill",I,"    [ \"$hung\" = 0 ] || ${t[@]+\"${t[@]}\"} systemctl kill","    true || ${t[@]+\"${t[@]}\"} systemctl kill"),
 ("unit-nat",I,"  [ -z \"$net\" ] || iptables -t nat -S","  true || iptables -t nat -S"),
 ("unit-timeout",I,"  command -v timeout >/dev/null && t=(timeout 15)\n",""),
 ("retire-back",I,"    systemctl start awg-quick@awg0 >/dev/null 2>&1\n    die \"Could not move","    die \"Could not move"),
 ("retire-disable",I,"  systemctl disable awg-quick@awg0 >/dev/null 2>&1\n  ok \"The old AmneziaWG server is stopped","  ok \"The old AmneziaWG server is stopped"),
 ("hsb-both",I,"    [ ! -f \"$HOSTCONF\" ] || return 0\n    mkdir -p \"$d\"","    mkdir -p \"$d\""),
 ("hsb-on",I,"  [ \"$on\" != on ] || systemctl enable --now awg-quick@awg0 >/dev/null 2>&1\n  ok \"The AmneziaWG server that was","  systemctl enable --now awg-quick@awg0 >/dev/null 2>&1\n  ok \"The AmneziaWG server that was"),
 ("pause-always",I,"  docker update --restart always \"$NAME\" >/dev/null 2>&1\n",""),
 ("runtime-own",I,"  grep -q \"(AWG Router)\" \"$HOST_UNIT\" 2>/dev/null || return 0\n",""),
 ("off-last",I,"        rec[\"last\"] = re.sub(","        rec[\"was\"] = re.sub("),
 ("off-fsync",I,"    os.fsync(f.fileno())\n",""),
 ("rm-untouched",I,"    [ -n \"$pol\" ] || return 0                 #","    :                 #"),
 ("rm-enabled",I,"[ \"$(awg_off_mode)\" = host ] || systemctl is-enabled --quiet awg-quick@awg0 2>/dev/null; }; then","true; }; then"),
 ("rm-up",I,"        ip link show awg0 >/dev/null 2>&1 && n=0 || n=1\n","        n=0\n"),
 ("rm-name-die",I,"      || die \"Could not give container $moved its name $c back","      || warn \"Could not give container $moved its name $c back"),
 ("rm-off",I,"  if [ \"$(awg_off_mode)\" = \"container:$c\" ]; then\n    ok \"A move","  if false; then\n    ok \"A move"),
 ("rm-gate",I,"python3 -m app.leave --start \"$c\" >>\"$DIR/data/router.log\" 2>&1 </dev/null\n  else                                        #","true >>\"$DIR/data/router.log\" 2>&1 </dev/null; docker start \"$c\"\n  else                                        #"),
 ("rc-aside",I,"    { [[ \"$aside\" == \"$d\".moved-* ]] && [ -f \"$aside/$(basename \"$HOSTCONF\")\" ]; } || aside=\"\"\n","    aside=\"\"\n"),
 ("rc-peer",I,"      if [ -f \"$HOSTCONF\" ] && grep -iE '^[[:space:]]*#?[[:space:]]*\\[Peer\\]' \"$HOSTCONF\" >/dev/null 2>&1; then","      if false; then"),
 ("rc-our",I,"      our_container \"$SRV_NAME\" && docker rm -f \"$SRV_NAME\" >/dev/null 2>&1\n      router_made_go","      docker rm -f \"$SRV_NAME\" >/dev/null 2>&1\n      router_made_go"),
 ("rc-hostmoved",I,"      HOST_MOVED=1\n      sed -i","      sed -i"),
 ("rc-new",I,"    sed -i \"s/^AWG_MODE=.*/AWG_MODE=/\" \"$ENV_FILE\" 2>/dev/null     #","    :     #"),
 ("rc-mode",I,"    sed -i \"s/^AWG_MODE=.*/AWG_MODE=$from/\" \"$ENV_FILE\" 2>/dev/null\n",""),
 ("rc-two",I,"  if [ \"$seen\" = 0 ] && [ \"$from\" = host ] && [ ! -f \"$HOSTCONF\" ] && our_container \"$SRV_NAME\"; then from=container; HOST_MOVED=1; fi\n",""),
 # --- удаление
 ("sd-fwd",I,"    while iptables -C FORWARD -i awgs0 -j ACCEPT 2>/dev/null; do iptables -D FORWARD -i awgs0 -j ACCEPT || break; done\n",""),
 ("sd-sport",I,"  command -v nft >/dev/null 2>&1 && nft delete table inet awgr_sport >/dev/null 2>&1\n",""),
 ("sd-input",I,"grep -- '--comment awgr-socks-' | sed","grep -- '--comment awgr-none-' | sed"),
 ("wd-wants",I,"      rm -f \"$(dirname \"$wgu\")/multi-user.target.wants/awg-router-wg.service\"\n",""),
 ("wd-refused",I,"    if host_unit_off awg-router-wg awgw0 \"$wgd/awgw0.conf\"; then","    if host_unit_off awg-router-wg awgw0 \"$wgd/awgw0.conf\" || true; then"),
 ("ed-inports",I,"  command -v nft >/dev/null 2>&1 && nft delete table inet awgr_in >/dev/null 2>&1\n",""),
 ("ed-rexit",I,"grep -- '--comment awgr-rexit-' | sed 's/^-A /-D /'","grep -- '--comment awgr-none-' | sed 's/^-A /-D /'"),
 ("ed-rexit-link",I," && ip link del \"$i\" 2>/dev/null\n"," && true\n"),
 ("ed-rexit-only",I,"        [[ \"$i\" =~ ^awgr[0-9]+$ ]] || continue\n",""),
 ("ed-near",I,"while read -r r; do ip rule del priority 19990 to \"$r\" lookup main 2>/dev/null; done","while read -r r; do ip rule del priority 19990 2>/dev/null; done"),
 ("ed-local",I,"    ip route del local default dev lo table \"$n\" 2>/dev/null\n","    :\n"),
 ("ed-dns",I,"          iptables -D INPUT -i \"$i\" -p \"${r% *}\" --dport \"${r#* }\" -j ACCEPT || break\n","          break\n"),
 ("rd-stopped",I,"  for c in $(docker ps -aq --filter network=awgr-link","  for c in $(docker ps -q --filter network=awgr-link"),
 ("rd-gate",I,"  command -v nft >/dev/null 2>&1 && nft delete table inet awgr_gate >/dev/null 2>&1\n",""),
 ("gd-hold",I,"(umask 077; closed_table awg0 >\"$SRV_DATA/awgr-hold-awg0.nft.tmp\" && mv","(umask 077; : >\"$SRV_DATA/awgr-hold-awg0.nft.tmp\" && mv"),
 ("gd-closed-first",I,"    printf \"%s\\n\" \"$T4\" | sed \"s/@IF@/$i/\" | nft -f - || exit 1\n",""),
 ("ug-mark",I,"comment '$UFW_MARK'\\$/\\1/p\")","comment '.*'\\$/\\1/p\")"),
 ("ug-busy",I,"if tcp_busy \"$p\"; then kept+=(\"$p\"); continue; fi ;; esac","if false; then kept+=(\"$p\"); continue; fi ;; esac"),
 ("uw-mark",I,"  ufw show added 2>/dev/null | grep -E \"^ufw allow $1/tcp( comment .*)?\\$\" >/dev/null || ufw_allow \"$1/tcp\"\n","  ufw_allow \"$1/tcp\"\n"),
 ("hostdir",I,"    was_before module || rmdir \"$d\" 2>/dev/null\n","    rmdir \"$d\" 2>/dev/null\n"),
 ("img-used",I,"  [ -z \"$(docker ps -aq --filter \"ancestor=$1\" 2>/dev/null)\" ] || return 0\n",""),
 ("sp-time",I,"    [[ \"$c\" =~ \\.(removed|moved)-[0-9]{8}-[0-9]{6}$ ]] && [ -d \"$c\" ] || continue\n","    [ -d \"$c\" ] || continue\n"),
 ("sp-names",I,"'^amnezia-awg2?-(moved|app|old|prev|empty|next)-[0-9]{8}-[0-9]{6}$'); do\n    img","'^amnezia-awg2?-(moved|app|prev)-[0-9]{8}-[0-9]{6}$'); do\n    img"),
 ("other-conf",I,"  compgen -G \"$(dirname \"$HOSTCONF\")/*.conf\" >/dev/null && return 0\n  ip -o","  ip -o"),
 ("other-iface",I,"  ip -o link show type amneziawg 2>/dev/null | grep . >/dev/null && return 0\n",""),
 ("before-once",I,"  [ ! -f \"$BEFORE\" ] || [ ! -f \"$ENV_FILE\" ] || return 0       #","  :       #"),
 ("before-sync",I," && sync \"$BEFORE\" 2>/dev/null      #","      #"),
 ("ppa-before",I,"  if was_before source; then ok \"The Amnezia source of packages (PPA) stays: it was on the server before the panel\"; return 0; fi\n",""),
 ("mod-before",I,"  if was_before module; then\n    ok","  if false; then\n    ok"),
 ("mod-tools",I," && apt-mark showauto 2>/dev/null | grep -x amneziawg-tools >/dev/null && pk+=(amneziawg-tools)"," && pk+=(amneziawg-tools)"),
 ("un-docker",I,"  if command -v docker >/dev/null 2>&1; then ensure_daemon \"Nothing was changed: run the same command again when it works\"; fi\n",""),
 ("un-recover",I,"  recover_cut              #","  :              #"),
 ("un-yes",I,"  [ \"$REPLY\" = yes ] || die \"Cancelled: nothing was changed.\"\n  local drop=0","  local drop=0"),
 ("un-keys-named",I,"    else what=\"$what, the AmneziaWG server's keys and clients kept in $SRV_DATA\"; fi\n","    fi\n"),
 ("un-hup",I,"  trap '' HUP\n  cd \"$DIR\" || exit 1\n","  cd \"$DIR\" || exit 1\n"),
 ("un-rc-stop",I,"      app_autostart_back \"$DIR\" keep          #","      :          #"),
 ("un-rc",I,"    if [ \"$rc\" != 0 ] && [ ! -f \"$failed\" ]; then","    if false; then"),
 ("un-mark",I,"  rm -f \"${HOST_MOVE_MARK:-}\"\n  app_autostart_back","  app_autostart_back"),
 ("un-hold",I,"  rm -f \"$SRV_DATA\"/awgr-hold-*.nft \"$SRV_DATA\"/awgr-hold6-*.nft \"$SRV_DATA\"/awgr-guard-*.nft","  : \"$SRV_DATA\"/awgr-hold-*.nft \"$SRV_DATA\"/awgr-hold6-*.nft \"$SRV_DATA\"/awgr-guard-*.nft"),
 ("un-stopmark",I,"  if [ \"$srv\" = host ] && [ \"$drop\" = 0 ] && [ -f \"$(dirname \"$HOSTCONF\")/$HOST_STOP_MARK\" ]; then","  if false; then"),
 ("un-all",I,"  [ \"$all\" = 1 ] && system_gone","  system_gone"),
 ("un-compose",I,"    if [ -n \"$DIR\" ] && [ \"$DIR\" != / ] && [ -f \"$DIR/docker-compose.yml\" ]; then\n      cd / && rm -rf \"$DIR\"","    if [ -n \"$DIR\" ]; then\n      cd / && rm -rf \"$DIR\""),
 ("im-mark",I,"            our_container \"$SRV_NAME\" && docker container inspect -f '{{.Image}}' \"$SRV_NAME\" 2>/dev/null\n","            docker container inspect -f '{{.Image}}' \"$SRV_NAME\" 2>/dev/null\n"),
 ("im-names",I,"      [ \"$(docker image inspect -f '{{.Id}}' \"$n\" 2>/dev/null)\" != \"$id\" ] || docker image rm \"$n\" >/dev/null 2>&1\n","      :\n"),
 # --- система, найденный сервер
 ("sys-installing",I,"  date +%s > \"$DIR/data/installing\"; trap 'rm -f \"$DIR/data/installing\"' EXIT\n","  :\n") if False else ("sys-installing",I,"date +%s > \"$DIR/data/installing\"; trap 'rm -f \"$DIR/data/installing\"' EXIT\n","trap 'rm -f \"$DIR/data/installing\"' EXIT\n"),
 ("apt-pipe",I,"  [[ \"$(LC_ALL=C apt-cache policy \"$1\" 2>/dev/null)\" == *\"Candidate: \"${2:-[0-9]}* ]]","  LC_ALL=C apt-cache policy \"$1\" 2>/dev/null | grep -q \"Candidate: ${2:-[0-9]}\""),
 ("plug-pinned",I,"  [[ \"${5:-}\" =~ ^[0-9a-f]{64}$ ]] || { GH_WHY=\"no pinned sha256 for $3\"; return 1; }   #","  :   #"),
 ("plug-sum",I,"  elif ! echo \"$5  $tmp/bin\" | sha256sum -c --status 2>/dev/null; then","  elif false; then"),
 ("foreign-ours",I,"  [[ \"${AWGR_REPLACE:-}\" =~ ^[Yy] ]] && return 0\n  [ \"$FOREIGN_YES\" != \"$1\" ] || return 0\n","  return 0\n"),
 ("look-off",I,"  _look=0\n  ! [[","  ! [["),
 ("stopped-off",I,"  if [ -n \"$STOPPED\" ] && [ \"$STOPPED\" = \"$(awg_off_name)\" ]; then\n","  if false; then\n"),
 ("stopped-hand",I,"  elif [ -n \"$STOPPED\" ] && has_1270 \"$DIR\" router; then\n","  elif false; then\n"),
 ("exec-3",I,"      { [ \"$_rc\" = 0 ] || [ \"$_rc\" = 3 ]; } && break\n","      break\n"),
 ("exec-die",I,"  elif [ \"$_rc\" != 0 ]; then\n    die \"Could not look into container $AMN (docker exec failed: $_rc): nothing was changed, run the same command again\"\n","  elif [ \"$_rc\" != 0 ]; then\n    BROKEN=\"$AMN\"; AMN=\"\"\n"),
 ("ask-fresh",I,"  if [ \"$how\" = container ] && [ \"${PREV_AWG_MODE:-}\" = host ]; then keep=\"\"; SRV_FRESH=1; fi\n",""),
 ("ask-foreign",I,"    foreign_yes \"$SRV_NAME\" \"has the name the new one needs\"\n","    :\n"),
 ("app-move-tty",I,"    *) if [ \"${AWG_APP:-}\" != keep ] && have_tty; then","    *) if [ \"${AWG_APP:-}\" != keep ]; then"),
 ("app-keep",I,"    *) if [ \"${AWG_APP:-}\" != keep ] && have_tty; then","    *) if have_tty; then"),
 ("nft-disable",I,"  systemctl is-enabled --quiet nftables 2>/dev/null && systemctl disable nftables >/dev/null 2>&1\n",""),
 ("newoff",I,"new_install_off\n[ \"${NEW_INSTALL:-0}\" = 1 ] && before_panel\n","[ \"${NEW_INSTALL:-0}\" = 1 ] && before_panel\n"),
 ("newoff-pruned",I,"elif [ \"$INSTALL_AWG\" = container ] && panel_awg_off; then\n  AWG_OFF_NEW=1\n","elif false; then\n  AWG_OFF_NEW=1\n"),
 # --- доступ, .env
 ("acc-hand",I,"  old=\"$(envget TLS_MODE)\"; [[ \"$old\" =~ ^(selfsigned|off)$ ]] && TLS_MODE=\"$old\"\n",""),
 ("dom-valid",I,"  [ -z \"$PANEL_DOMAIN\" ] || valid_domain \"$PANEL_DOMAIN\" || die","  true || die"),
 ("cli-host",I,"  printf '%s\\n%s\\n' \"$OLD_PUBLIC_HOST\" \"$PUBLIC_HOST\" > \"$DIR/data/client-host\"\n","  :\n"),
 ("hup-main",I,"# for everyone until the next update. Output to a closed terminal is just lost.\ntrap '' HUP\n","# for everyone until the next update. Output to a closed terminal is just lost.\n"),
 ("env-modefrom",I,"; sync \"$MODE_FROM\" 2>/dev/null\nfi\nHAD_ENV=0","\nfi\nHAD_ENV=0"),
 ("env-600",I,"chmod 600 \"$ENV_FILE\"; [ -f \"$ENV_FILE.bak\" ] && chmod 600 \"$ENV_FILE.bak\"   #",":   #"),
 ("env-keep",I,"if [ \"$HAD_ENV\" = 1 ]; then keep_env \"$ENV_FILE.bak\" \"$ENV_FILE\"; fi\n",""),
 ("env-last-wins",I,"  done < <(tac \"$1\")","  done < <(cat \"$1\")"),
 # --- образ
 ("bl-had",I,"    ids=\"$(comm -13 <(printf '%s\\n' \"$1\") <(nameless_images))\"\n","    ids=\"$(nameless_images)\"\n"),
 ("bi-room",I,"  if [[ \"$free\" =~ ^[0-9]+$ ]] && [ \"$free\" -lt \"$need\" ]; then","  if false; then"),
 ("bi-known",I,"  [ \"$known\" = 0 ] || build_leftovers \"$was\"\n","  build_leftovers \"$was\"\n"),
 ("bi-force",I,"  [ -n \"$(buildx_ver)\" ] || force=(--force-rm)\n",""),
 ("img-die",I,"|| { tail -n 25 \"$LOG\"; die \"Build failed, see $LOG\"; }","|| tail -n 25 \"$LOG\""),
 ("img-oldmark",I,"\nold_images_mark\nLOG=","\nLOG="),
 # --- свой контейнер и переносы
 ("sc-entry",I,"      --entrypoint dumb-init --no-healthcheck \\\n","      --entrypoint dumb-init \\\n"),
 ("sc-rp",I," --sysctl net.ipv4.conf.all.rp_filter=2 ${v6"," ${v6"),
 ("sc-v6",I,"    && v6=(--sysctl net.ipv6.conf.all.disable_ipv6=0)\n","    && v6=()\n"),
 ("sc-link",I,"    docker network connect --ip \"$ip\" \"$LINK_NET\" \"$name\" \\\n","    true \\\n"),
 ("sc-nets",I,"    docker network connect \"$n\" \"$name\" || echo","    true || echo"),
 ("rg-pause",I,"  panel_pause\n  retire_broken\n","  retire_broken\n"),
 ("tn-wg",I,"  for f in \"$WG_DATA/awgw0.conf\" \"$SOCKS_DATA/socks.conf\"; do\n    sed","  for f in \"$SOCKS_DATA/socks.conf\"; do\n    sed"),
 ("in-record-first",I,"    awg_off_to_container \"$SRV_NAME\"\n    SRV_POLICY=no; SRV_START=0\n","    SRV_POLICY=no; SRV_START=0\n"),
 ("in-guard",I,"  [ -f \"$SRV_DATA/awgr-guard-awg0.nft\" ] || (umask 077; printf '# awgr-guard iface=awg0\\n' >\"$SRV_DATA/awgr-guard-awg0.nft\")\n",""),
 ("ma-port",I,"  if [ -z \"$port\" ] || [ \"$pub\" != \"$port\" ]; then","  if [ -z \"$port\" ]; then"),
 ("ma-aside",I,"  if [ -n \"$(ls -A \"$SRV_DATA\" 2>/dev/null)\" ]; then   # an own server's files left from earlier","  if false; then   # an own server's files left from earlier"),
 ("ma-back-name",I,"    [ \"${1:-}\" = renamed ] && docker rm -f \"$SRV_NAME\" >/dev/null 2>&1\n","    docker rm -f \"$SRV_NAME\" >/dev/null 2>&1\n"),
 ("ma-link",I,"  docker network disconnect -f \"$LINK_NET\" \"$c\" >/dev/null 2>&1   # its address in the link is the input's\n",""),
 ("ma-line",I,"if isinstance(d, dict) and d.pop(n, None) is not None:","if False:"),
 ("mh-busy",I,"  if [ -z \"$new\" ] && udp_busy \"$port\"; then move_host_back","  if false; then move_host_back"),
 ("mh-policy",I,"  SRV_POLICY=no; SRV_START=1; [ ${#off[@]} = 0 ] || SRV_START=0\n","  SRV_POLICY=always; SRV_START=1; [ ${#off[@]} = 0 ] || SRV_START=0\n"),
 ("mh-mark2",I,"  printf '%s\\n' \"$aside\" >>\"$HOST_MOVE_MARK\"; sync \"$HOST_MOVE_MARK\" 2>/dev/null\n",""),
 ("mh-rnew",I,"    [ \"$rnew\" = 1 ] && router_made_go\n","    router_made_go\n"),
 ("ro-mark",I,"    (umask 077; printf '{\"old\": \"%s\"}\\n' \"$prev\" >\"$DIR/data/port-change.json\"); sync \"$DIR/data/port-change.json\" 2>/dev/null\n    if docker rename","    if docker rename"),
 ("rs-hand",I,"  if [ \"${AMN_STOPPED:-}\" = hand ]; then\n    ok \"The AmneziaWG container $AMN keeps","  if false; then\n    ok \"The AmneziaWG container $AMN keeps"),
 ("rs-mark",I,"  (umask 077; printf '{\"old\": \"%s\"}\\n' \"$prev\" >\"$DIR/data/port-change.json\"); sync \"$DIR/data/port-change.json\" 2>/dev/null\n  docker update --restart no \"$AMN\"","  docker update --restart no \"$AMN\""),
 ("rs-back",I,"    docker rename \"$prev\" \"$SRV_NAME\" >/dev/null 2>&1\n    docker update --restart always \"$SRV_NAME\"","    docker update --restart always \"$SRV_NAME\""),
 ("ms-line2",I,"  [ -f \"${MODE_FROM:-}\" ] && printf '%s %s\\n' \"$c\" \"$pol\" >>\"$MODE_FROM\" && sync \"$MODE_FROM\" 2>/dev/null\n",""),
 ("ms-hostmark",I,"  rm -f \"${HOST_MOVE_MARK:-}\"\n  # cut off from here on","  # cut off from here on"),
 ("ms-ufw",I,"      ufw_allow \"$p/udp\" && ok \"Firewall: UDP $p allowed\"\n    fi\n    warn \"If this server","      :\n    fi\n    warn \"If this server"),
 ("ms-undo",I,"  mover undo >/dev/null 2>&1\n",""),
 ("hm-guardfiles",I,"  rm -f \"$SRV_DATA\"/awgr-guard-*.nft \"$SRV_DATA\"/awgr-guard6-*.nft 2>/dev/null\n  router_down\n  ok \"Done\"","  router_down\n  ok \"Done\""),
 ("cm-wgunit",I,"  wg_host_down && ok \"Done\"\n","  ok \"Done\"\n"),
 ("cm-socks",I,"  socks_down\n  echo \"--- $(date -u '+%F %T') app.leave --host\"","  echo \"--- $(date -u '+%F %T') app.leave --host\""),
 ("cm-fallback",I,"    host_unit_off awg-quick@awg0 awg0 \"$HOSTCONF\" || rm -f /etc/systemd/system/multi-user.target.wants/awg-quick@awg0.service\n",""),
 # --- запуск
 ("st-init",I,"  printf 'want %s\\n' \"$AWG_INIT_PORT\" >\"$DIR/data/init-server\"\n",""),
 ("st-marks",I,"rm -f \"${HOST_MOVE_MARK:-}\" \"${MODE_FROM:-}\"\necho",": \necho"),
 ("st-back",I,"    if docker tag \"$OLD_IMAGE_ID\" \"$IMAGE\" >/dev/null 2>&1; then","    if false; then"),
 ("st-leave",I,"    if [ \"$(old_panel_router)\" = no ] && has_1270 \"$DIR\"; then","    if false; then"),
 ("st-guard",I,"      elif guard_down \"$OLD_IMAGE_ID\"; then","      elif false; then"),
 ("st-wgdown",I,"        exits_down\n        wg_host_down\n","        exits_down\n"),
 ("oi-byid",I,"    for id in $(old_inputs | cut -d' ' -f1); do docker rm -f \"$id\" >/dev/null 2>&1; done\n","    docker rm -f awg-router-wg awg-router-socks >/dev/null 2>&1\n"),
 ("ws-runs",I,"  if ! wg_runs; then          #","  if false; then          #"),
 ("help-exec",I,"  update)      exec bash","  update)      bash"),
 ("help-mv",I,"cat > \"$HELPER.new\" <<EOF && chmod 755 \"$HELPER.new\" && mv -f \"$HELPER.new\" \"$HELPER\" ||","cat > \"$HELPER\" <<EOF && chmod 755 \"$HELPER\" ||"),
]
FIRST = "ch4b ch4 ch3 ch3b movehost p5 p6 p62 rm kold oneimage2 sh1 f2 ts2 installer newinstall v120 v120d v119 v121f v122 v125 v125_fix v125_z v126_l v126_l2 v126_l3 v126_t v126_u v1105 v1106 v117 v118 v14 kh wg3c socks3 socks4 s31h s31l s42 ch8 ch9 f awgoff away client_host rules texts s52 env shch3 s51 s51b".split()
files = []
for t in FIRST:
    for f in (f"tests/test_v127_{t}.py", f"tests/test_{t}.py"):
        if os.path.exists(f"{CODE}/{f}") and f not in files: files.append(f)
if "--rest" in REST: files = sorted(f"tests/{x}" for x in os.listdir(f"{CODE}/tests") if x.startswith("test_") and x.endswith(".py") and f"tests/{x}" not in files); REST.remove("--rest"); ONLY = set(REST)
if ALL:
    files += sorted(f"tests/{x}" for x in os.listdir(f"{CODE}/tests") if x.startswith("test_") and x.endswith(".py") and f"tests/{x}" not in files)
KILL = collections.Counter()
def one(m):
    name, f, old, new = m
    src = open(f"{CODE}/{f}", encoding="utf-8").read()
    if src.count(old) != 1: return name, f, f"ОШИБКА: место встречается {src.count(old)} раз", ""
    d = tempfile.mkdtemp(prefix="mut-"); os.chmod(d, 0o755)
    try:
        c = d + "/c"
        shutil.copytree(CODE, c, ignore=shutil.ignore_patterns(".git", "audit"), symlinks=True)
        open(f"{c}/{f}", "w", encoding="utf-8").write(src.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "py_compile", f"{c}/{f}"] if f.endswith(".py") else ["node", "--check", f"{c}/{f}"] if f.endswith(".js") else ["bash", "-n", f"{c}/{f}"], capture_output=True, text=True)
        if r.returncode: return name, f, "ОШИБКА: не собирается", r.stderr[-200:].replace("\n", " ")
        for t in sorted(files, key=lambda t: (-KILL[t], files.index(t))):
            env = {**os.environ, "AWGR_PREV_SRC": os.environ.get("PREV", "/home/claude/v126")}
            try: r = subprocess.run([sys.executable, "-m", "unittest", "-f", t.replace("/", ".")[:-3]], cwd=c, capture_output=True, text=True, timeout=600, env=env)
            except subprocess.TimeoutExpired: return name, f, "красный (не кончился)", t
            if r.returncode:
                w = [x for x in r.stderr.splitlines() if x.startswith(("FAIL:", "ERROR:"))]
                sure = True
                for where, want in ((c, True), (CODE, False)):       # не случайность ли: ещё раз на сломанном и на целом коде
                    try: rr = subprocess.run([sys.executable, "-m", "unittest", "-f", t.replace("/", ".")[:-3]], cwd=where, capture_output=True, text=True, timeout=600, env=env)
                    except subprocess.TimeoutExpired: sure = False; break
                    if bool(rr.returncode) != want: sure = False; break
                if not sure:
                    print(f"note mut {name}: {t} red not because of it: {w[:1]}", flush=True); continue
                KILL[t] += 1
                w = [x for x in r.stderr.splitlines() if x.startswith(("FAIL:", "ERROR:"))]
                return name, f, "красный", f"{t}: {w[0] if w else r.stderr[-150:]}".replace("\n", " ")
        return name, f, "ЗЕЛЁНЫЙ", f"{len(files)} файлов"
    finally: shutil.rmtree(d, ignore_errors=True)
if "--apply" in REST:       # поставить одну поломку прямо в код (сетевые тесты)
    for n, f, o, w in M:
        if n in ONLY:
            s = open(f"{CODE}/{f}", encoding="utf-8").read(); assert s.count(o) == 1, n
            open(f"{CODE}/{f}", "w", encoding="utf-8").write(s.replace(o, w)); print("applied", n, f)
    sys.exit()
if "--places" in REST:
    for n, f, o, w in M:
        c = open(f"{CODE}/{f}", encoding="utf-8").read().count(o)
        if c != 1: print(n, f, c)
    print(len(M), "поломок"); sys.exit()
DONE = {x.split("\t")[0] for x in open(OUT, encoding="utf-8")} if os.path.exists(OUT) else set()
todo = [m for i, m in enumerate([m for m in M if not ONLY or m[0] in ONLY]) if i % SHARD[1] == SHARD[0] and m[0] not in DONE]
with cf.ThreadPoolExecutor(J) as p, open(OUT, "a", encoding="utf-8") as o:
    for r in p.map(one, todo):
        print("\t".join(r), file=o, flush=True); print("RESULT mut\t" + "\t".join(r), flush=True)
