# check.sh <номер прогона> — каждое задание стенда по его словам, а не по цвету: «зелёным» GitHub показывал и установку, которая отказала (2027-01-01)
R=$1; D=/tmp/stlog/$R; mkdir -p $D; bad=0
ok() { f=$1; shift; for w in "$@"; do grep -qF -- "$w" "$D/$f" || { echo "BAD  $f: нет «$w»"; bad=1; }; done; }
no() { if grep -a "^RESULT" "$D/$1" | grep -aE -- "$2" >/dev/null; then echo "BAD  $1: есть «$2»"; bad=1; fi; }
gh run view $R --json jobs -q '.jobs[] | select(.name|test("images|matrix")|not) | "\(.databaseId) \(.name) \(.status)"' >$D/list
while read -r j n st; do [ "$st" = completed ] || { echo "WAIT $n"; continue; }; [ -s $D/$n ] || gh api repos/r-slashslash/AWG-Router/actions/jobs/$j/logs 2>/dev/null | sed 's/^[0-9T:.-]*Z //' >$D/$n; [ -s $D/$n ] || { echo "WAIT $n"; continue; }
case $n in
 info-*) ok $n "info [works]: rc=0" "info [stopped]: rc=0" "«The panel is not running (exited). To start it: docker start awg-router»" "is taken by python3»" "info [Docker hangs]: rc=0 in 10s: «Docker does not answer. Look" "info [Docker stopped]: rc=0" "info [during an update, the panel away]: rc=0 in 0s: «An install or an update" "«The panel's container is gone. To make it again: awg-router update»" "«update --help»: rc=1" "the command it printed: rc=0, the panel 1.26.0" "after it the AmneziaWG client reaches S2"
   grep -aE "info \[(works|restart|the advice done at once|the port free again|Docker started|after it|during an update, the panel up)\]" $D/$n | grep -av "«AWG Router is ready»; address 1" && { echo "BAD  $n"; bad=1; }; no $n "the port taken.*ready|stopped\]:.*ready|«\?» [1-9]" ;;
 roll-*) ok $n "roll silent: rc=0" "the panel 1.26.0" "fetch [504, a rollback]: rc=0" "fetch [sum, a rollback]: rc=0" "did not serve the checksum of the release (HTTP 504)" "fetch [cut, a rollback]: rc=0" "bytes remaining to read" "fetch [stall, a rollback]: rc=0" "fetch [both silent]: rc=1" "There is no such release" "no DNS: rc=1" "Could not resolve host: github.com"; no $n "does NOT reach" ;;
 btn-ok-*) ok $n "update=done to=1.26.0 exit=None" "update=done to=1.26.0 exit=0"; grep -a "sees:.*panel 1.27.0.*update=running" $D/$n && { echo "BAD  $n: новая панель говорит «идёт»"; bad=1; } ;;
 btn-two-*) ok $n 'err.update_running' '"to": "1.26.0"}] units:'; no $n "update.json=\[\{\}\]" ;;
 btn-oom1-*) ok $n "the unit got 12M" "the client: S2"; grep -aE "update=(done|failed) to=1.26.0 exit=(0|1|137)" $D/$n >/dev/null || { echo "BAD  $n"; bad=1; } ;;
 btn-oom-*) ok $n "the unit got 2M" "update=failed to=1.26.0 exit=None" 'press again: {"state": "running"' "the client: S2" ;;
 btn-mute-*) ok $n '"err.github_silent"' "after 16s" ;; btn-fail-*) ok $n "update=failed to=1.26.0 exit=1" '"update": {"state": "done", "to": "1.26.0", "from": "1.25.9"' ;;
 vm-btn-*) ok $n '"state": "failed", "to": "1.26.0"' 'press «Update» again: {"state": "running"' "two minutes later: {\"state\": \"done\"" ;;
 mod-oom*) ok $n "OOMPolicy=continue" "mod: failed in" 'press again: {"state": "running"' "the AmneziaWG client reaches S2" ;;
 black-c) ok $n "y8black [no Compose here, github.com silent]: rc=0" "trying api.github.com" ;; sur-dns) ok $n "Could not resolve host" ;;
 snap) ok $n "✗ Docker from snap can't see" "y8snap: rc=1" "y8snap: containers=[]" ;;
 podman) ok $n "✗ The docker command here is podman" "y8podman: rc=1" ;;
 dir-sp) ok $n "can't be /opt/my panel" "rc=1; containers:  mounts:" ;; dir-ru) ok $n "can't be /opt/панель" "rc=1; containers:  mounts:" ;; dir-in) ok $n "/opt/mine is not empty" "others' files: 3" ;;
 dir-rel|dir-lnk|dir-sl) ok $n "]: rc=0; containers: awg-router=running" "update rc=0" "remove everything rc=0" ;;
 dir-up) ok $n "installed: 1.26.0 in [/opt/my panel]" "update rc=0: the panel 1.27.0" ;;
 path-*) ok $n "ufw: 2 of 2 rules for the panel; from outside the panel's port is open" "remove everything rc=0; left: ufw rules of ours 0" ;;
 ora-said-*) ok $n "from outside: the panel closed, port 80 closed" "commands from the screen done: rc=0" "after the commands the client reaches S2" "from outside: the panel open; lines" "as after a reboot: the client reaches S2" "reconfigure rc=0: words about the firewall: 0" ;;
 oracle-*) ok $n "own firewall" "rc=0" ;;
 nat-c) ok $n "a warning: 1, a tick next to it: 0" ;; deb11) ok $n "✗ Failed to install Docker: Debian 11 is no longer supported" ;;
 rec-h) ok $n "after: AWG_MODE=host PANEL_ACCESS=ssh" "the AmneziaWG client reaches S2" "the WireGuard client reaches S2" ;; rec-app) ok $n "after: AWG_APP=keep PANEL_ACCESS=ssh" "the client reaches S2" ;;
 pw-new-*) ok $n "lines of trouble" "again new: rc=0" "prep: the client reaches S2"; grep -q "the FIRST time" $D/$n && { echo "BAD  $n: не с первого раза"; bad=1; } ;;
 nocli-d13) ok $n "before: the docker command []" "y8nocli: rc=0; the docker command [/usr/bin/docker]" "prep: the client reaches S2" ;;
 torn-*) ok $n ": rc=0; docker [/usr/bin/docker]" "prep: the client reaches S2" ;;
 pipe-3) ok $n "the installer rc=141" "the same command again rc=0" ;;    # до последнего вопроса: ничего не менялось, помогает та же команда
 pipe-*) ok $n "the installer rc=0 (141" "right after: containers=" "the same command again rc=0"; no $n "the AmneziaWG client does NOT reach" ;;
 ssh-*) ok $n "the connection dropped at" "the same command again rc=0"; no $n "does NOT reach"; [ $n = ssh-2 ] || grep -aE "image now ([0-9a-f]{12}), wanted \1" $D/$n >/dev/null || { echo "BAD  $n: образ панели не новый"; bad=1; } ;;
 mute-*) ok $n "Docker does not answer: restarting it" "«update»: rc=0" "«restart»: rc=1 after 2" "«logs»: rc=1 after 2" "uninstall: rc=0" "after the update: the AmneziaWG client reaches S2" "after the update: the WireGuard client reaches S2"; no $n "rc=124" ;;
 env-*) ok $n "the installer again: rc=1" "Could not write the settings" "gone: []; other lines changed: 0" "room again, the installer again rc=0; by hand and gone: []" ;;
 nopy-26*) ok $n "y8nopy from 1.26.0: rc=1; the panel now: 1.26.0" "the previous one is started again" "after a reboot: S2 (" "panel=1.26.0" ;; nopy-27*) ok $n "y8nopy from 1.27.0: rc=1; the panel now: 1.27.0" "the previous one is started again" "after a reboot: S2 (" ;;
 two-*) ok $n "the installer is held" "«awg-router password» during an update: rc=1: An install or an update" "«awg-router restart» during an update: rc=1: An install or an update" "the update itself rc=0" "opens the panel: True" "the same command again rc=0" ;;
 cmd-c) ok $n "not root: 2fa-off: rc=1 0s: Run as root" "not root: password: rc=1 0s: Run as root" "not root: restart: rc=1 0s: Run as root" "STILL THERE" "Docker stopped: password: rc=1: The password was not changed" "after it: the same" "no .env: password: rc=1" ;;
 ans-c) ok $n "← «Yes»: rc=254" "← «YES»: rc=254" "← «y»: rc=1" "installer rc=0" ;;
 int-*) ok $n "try 1: rc=0" "the AmneziaWG client reaches S2"; case $n in *-int) no $n "the panel NONE" ;; esac ;;      # убит (kill -9) — панели нет до той же команды
 dock-*) ok $n "y8dock: the update rc=0" "the same command again rc=0" ;;
 late-*) ok $n "the service is activating" "y8late: the update rc=0" "restarted by the installer: 0" "the AmneziaWG client reaches S2" ;;
 num-c) ok $n "«RECONCILE_INTERVAL=0»: the panel 1.27.0" "«ACME_HTTP_PORT=»: the panel 1.27.0" "10 is used" "auto is used" "8080 is used"; no $n "restarts 9" ;;
 leave-h) ok $n "could not be: rc=1" "after: awg0 down, its port 0, off mark there, the WireGuard service active" "then the rollback rc=0: awg0 up" ;;
 pw-pull-rb*) ok $n "power lost at pl" "again rb: rc=0" "again rb: the AmneziaWG client reaches S2"; no $n "the FIRST time" ;;
 pw-pull-*|pw-img-*) ok $n "power lost at" "the same command: rc=0, the panel: 1.27.0"; no $n "once more" ;;
 pw-code-*) ok $n "empty files in app/: 1 of 95" "awg-router update: rc=0" "the panel 1.27.0" ;;      # один — app/__init__.py, он и должен быть пуст
 pw-un-c|pw-un-h) ok $n "again un: rc=0" ;; pw-un-mod) ok $n "power lost at rs3" "power lost at rs4" "again un: rc=0" "helper=yes"; no $n "the FIRST time" ;;      # второе и третье удаление pw-un-c — Я8а.35 (после выпуска)
 pw-*) ok $n "power lost at" "again" "zero bytes 0"; no $n "the FIRST time"; no $n "zero bytes [1-9]"; no $n "lost or changed: [^ ]"; no $n "did NOT boot"; no $n "again [a-z]*: the AmneziaWG client does NOT" ;;
 *) echo "?? $n"; bad=1 ;; esac; done <$D/list
echo "заданий $(wc -l <$D/list), bad=$bad"
