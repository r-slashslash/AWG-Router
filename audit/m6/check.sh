# check.sh <номер прогона> — каждое задание стенда по его словам, а не по цвету: «зелёным» GitHub показывал и установку, которая отказала (2027-01-01)
R=$1; D=/tmp/stlog/$R; mkdir -p $D; bad=0
ok() { f=$1; shift; for w in "$@"; do grep -qF -- "$w" "$D/$f" || { echo "BAD  $f: нет «$w»"; bad=1; }; done; }
gh run view $R --json jobs -q '.jobs[] | select(.name|test("images|matrix")|not) | "\(.databaseId) \(.name) \(.status)"' >$D/list
while read -r j n st; do [ "$st" = completed ] || { echo "WAIT $n"; continue; }; [ -s $D/$n ] || gh api repos/r-slashslash/AWG-Router/actions/jobs/$j/logs 2>/dev/null | sed 's/^[0-9T:.-]*Z //' >$D/$n; [ -s $D/$n ] || { echo "WAIT $n"; continue; }
case $n in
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
 *) echo "?? $n"; bad=1 ;; esac; done <$D/list
echo "заданий $(wc -l <$D/list), bad=$bad"
