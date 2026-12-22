S="ssh -i key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ServerAliveInterval=15 root@127.0.0.1"
if [ "$1" = setup ]; then
  set -e
  $S 'mkdir -p /root/src'
  tar --exclude=./disk.img --exclude=./seed.img --exclude=./.git -cf - . | $S 'tar -C /root/src -xf -'
fi
if [ "$1" = reboot ]; then
  $S 'systemctl reboot' || true
  sleep 15
  bash audit/kold/up.sh; exit $?
fi
$S "REC=${REC:-on} META=${META:-yes} bash /root/src/audit/kold/vm.sh $1 ${2:-}"
