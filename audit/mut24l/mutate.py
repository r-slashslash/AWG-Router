"""Сетевые поломки этапа 2.4, части 4в (копии с пользователями SOCKS5): одна замена — ровно один раз, иначе ошибка."""
import sys

B = "app/api/backup.py"
M = {
    # другая подсеть из копии — вход не делается заново (страж и маршрут local прежней подсети остаются в нём)
    "n-no-recreate": [(B, "            socksbox.recreate()             # _socks_now", "            pass             # _socks_now")],
    # файл стража прежней подсети остаётся (новый вход запустится со стражем чужой подсети)
    "n-guard-kept": [(B, '        socksbox.put_files(hd, sc.render(), sx["table"], moved)',
                      '        socksbox.put_files(hd, sc.render(), sx["table"], False)')],
    # «Принимать подключения» из копии не берётся (остаётся то, что было после копии)
    "n-accept-dropped": [(B, '''    if "accept" in own and w.get("accept") is not None:
        acc = at(f"{path}.accept", lambda: users.check_socks_accept(w["accept"]))
        if not all(acc.values()):
            out["accept"] = acc
''', "")],
    # вход и его файрвол — не сразу, а следующим проходом
    "n-no-now": [(B, "    _socks_now(store.snapshot())\n    engine.applied_hash = None", "    engine.applied_hash = None")],
    # копия без раздела server_socks
    "n-no-section": [(B, '"server_socks": socks_section()}', '"server_socks": None}')],
    # режим хоста: кабель, пересылка и NAT прежней подсети не убираются до записи файла
    "h-no-hostdown": [(B, '''        if moved and sx["host"] and old is not None:
            for line in socksbox.host_down(t.native, hd):
                log.info("SOCKS5 input after a restore: %s", line)
''', "")],
}

for path, old, new in M[sys.argv[1]]:
    s = open(path).read()
    if s.count(old) != 1:
        sys.exit(f"{path}: anchor found {s.count(old)} times")
    open(path, "w").write(s.replace(old, new))
    print("broken:", path)
