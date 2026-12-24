S="ssh -i key -p 2222 -o StrictHostKeyChecking=no -o LogLevel=ERROR -o ServerAliveInterval=15 root@127.0.0.1"
if [ "$1" = setup ]; then
  set -e
  $S 'mkdir -p /root/out /root/src; tar -C /root/out -xf -' < out.tar
  tar --exclude=./out.tar --exclude=./disk.img --exclude=./seed.img --exclude=./.git -cf - . | $S 'tar -C /root/src -xf -'
fi
$S "bash /root/src/audit/kern/vm.sh $1"
