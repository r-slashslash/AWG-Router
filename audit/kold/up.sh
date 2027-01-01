# ждать, пока ВМ ответит по ssh (после запуска и после перезагрузки)
for i in $(seq 100); do
  if ssh -i key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 -o LogLevel=ERROR root@127.0.0.1 \
       'cloud-init status --wait >/dev/null 2>&1; uname -r'; then exit 0; fi
  sleep 3
done
tail -50 serial.log; exit 1
