#!/usr/bin/env python3
"""Сетевые поломки части 3б этапа 2.5: правка кода ветки перед tests/e2e/restart.sh (ломка должна дать FAIL)."""
import sys

M = {
    "none": [],
    # панель не берёт файл новой установки (первое состояние — как раньше)
    "panel-noseed": [("app/store.py", "            off = Store.new_install_off(self.state, os.path.dirname(path))\n",
                      "            off = []\n")],
    # установщик не пишет файл новой установки
    "inst-noseed": [("install.sh", "\nnew_install_off\n", "\n")],
    # часть 3в: выключенные WireGuard и SOCKS5 без своих файлов (как до неё)
    "panel-nofiles": [("app/engine/server.py", "        if protos.section(st, proto).get(protos.switch_key(proto)) is not False:\n            return\n",
                       "        return\n")],
}
name = sys.argv[1]
for f, a, b in M[name]:
    s = open(f).read()
    assert s.count(a) == 1, (name, f, s.count(a))
    open(f, "w").write(s.replace(a, b))
print("mutation", name, "applied")
