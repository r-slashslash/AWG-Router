"""Сетевые поломки этапа 2.4, части 3в (временная ветка audit-tmp-24h-mut): одна поломка в коде ветки перед
container_e2e.py router (откат с входом SOCKS5 — socks_leave). mutate.py <имя>"""
import sys

R, L, B = "app/routernet.py", "app/leave.py", "app/socksbox.py"
M = {
    # откат о входе SOCKS5 не знает (как до части 3в): ни app.leave, ни dismantle его не убирают
    "keeps": [(L, '    for remove, what in ((socksbox.remove, f"The SOCKS5 input ({config.SOCKS_NAME})"),\n'
                  '                         (wginput.remove, f"The WireGuard server ({config.WG_NAME})")):',
               '    for remove, what in ((wginput.remove, f"The WireGuard server ({config.WG_NAME})"),):'),
              (R, '    for remove, what in ((socksbox.remove, f"the SOCKS5 input {config.SOCKS_NAME}"),\n'
                  '                         (wginput.remove, f"the WireGuard input {config.WG_NAME}")):',
               '    for remove, what in ((wginput.remove, f"the WireGuard input {config.WG_NAME}"),):')],
    # контейнер уходит, а файл стража остаётся
    "guard-kept": [(B, "        try:\n            os.unlink(guard_path(d))\n", "        try:\n            pass\n")],
    # с контейнером уходят и пользователи (файл панели)
    "users-gone": [(B, "        try:\n            os.unlink(guard_path(d))\n",
                    "        try:\n            os.unlink(_panel(d, CONF_NAME))\n            os.unlink(guard_path(d))\n")],
    # остановленный вход не убирается (урок «остановленный — тоже»)
    "stopped-skipped": [(B, "    info = _inspect()\n    if not info:\n        return []\n    recreate()\n",
                         "    info = _inspect()\n    if not info or not (info.get(\"State\") or {}).get(\"Running\"):\n"
                         "        return []\n    recreate()\n")],
}
for path, old, new in M[sys.argv[1]]:
    s = open(path).read()
    assert s.count(old) == 1, (path, s.count(old))
    open(path, "w").write(s.replace(old, new))
print("mutated:", sys.argv[1])
