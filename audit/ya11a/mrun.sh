#!/bin/bash
# mrun.sh <порт> моки… — вкладки (и нужные окна) каждого подменённого состояния ×4 языка, 1280 и 375
P=$1; shift
for m in "$@"; do
  o='tab*'
  case $m in addrs*) o='tab*,addr*,client-awg-connect,exit-new-reverse,exit-edit,rule-new,add-client';; tls*) o='tab-system,tab-overview,tls*';; onlyawg|noclients|noexits|exits) o='tab*,rule-new,exit-new,add-client,client-rule-new';; longnames) o='tab*,client-awg-manage,client-awg-route,exit-delete-used,rule-edit,exit-edit,device-add-from';; ssh) o='tab-system,app-phone,client-awg-connect';; esac
  timeout 900 python3 crawl.py http://127.0.0.1:$P/p m/$m --mock base+$m --only "$o" > m/$m.log 2>&1
  echo "$m $(tail -1 m/$m.log | cut -c1-80)" >> m/done.txt
done
