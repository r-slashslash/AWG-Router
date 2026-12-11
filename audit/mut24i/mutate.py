"""Сетевые поломки этапа 2.4, части 3в2 (вход SOCKS5 в режиме хоста): одна замена — ровно один раз, иначе ошибка."""
import sys

M = {
    # правила хоста не знают кабель, а кабель, страж и порт — всё равно (как будто «сначала правила» нет)
    "h-norules": [
        ("app/system.py", 'if host and isinstance(getattr(t, "socks_net", None), str) and t.socks_net and config.SOCKS_IFACE not in names:',
         "if False:"),
        ("app/engine/server.py", '        if config.SOCKS_IFACE not in getattr(self, "_applied_ifaces", ()):\n            return                  # правила с кабелем',
         "        if False:\n            return                  # правила с кабелем"),
        ("app/engine/server.py", '        if t.kind == "host":\n            if config.SOCKS_IFACE not in getattr(self, "_applied_ifaces", ()):\n                return',
         '        if t.kind == "host":\n            if False:\n                return'),
    ],
    # страж выпускает пользователей в кабель к любому следующему шагу
    "h-guard-any": [("app/routernet.py", '           f\'\\t\\tip saddr {subnet} oifname "{link}" rt ip nexthop {ready} accept\',',
                     '           f\'\\t\\tip saddr {subnet} oifname "{link}" accept\',')],
    # взгляд раз в минуту не смотрит пересылку входа
    "h-watch": [("app/engine/__init__.py", 'if getattr(t, "socks", None) is not None and getattr(t, "socks_net", None) and \\',
                 'if False and getattr(t, "socks", None) is not None and getattr(t, "socks_net", None) and \\')],
    # выключатель не убирает кабель и пересылку
    "h-off": [("app/engine/server.py", "            done = socksbox.host_down(t.native)\n            self._socks_host_checked, self._socks_hooks_key = True, None",
               "            done = []\n            self._socks_host_checked, self._socks_hooks_key = True, None")],
    # DNS на сервере и посредник не слушают адрес хоста в кабеле
    "h-dns": [("app/engine/sni.py", 'for proto, ifn in (("awg", t.iface), ("wg", config.WG_IFACE), ("socks", config.SOCKS_IFACE)):',
               'for proto, ifn in (("awg", t.iface), ("wg", config.WG_IFACE)):')],
    # удаление в режиме хоста не убирает пересылку и NAT входа
    "h-uninstall": [("app/uninstall.py", "        for line in socksbox.remove(host=True):", "        for line in socksbox.remove(host=False):")],
    # панель не ставит пересылку и NAT подсети пользователей
    "h-hooks": [("app/socksbox.py", '    return (native(["bash", "-c", script], check=False, timeout=30).stdout or "").count("AWGR_BACK")',
                 "    return 0")],
}

for path, old, new in M[sys.argv[1]]:
    s = open(path).read()
    if s.count(old) != 1:
        sys.exit(f"{path}: anchor found {s.count(old)} times")
    open(path, "w").write(s.replace(old, new))
    print("broken:", path)
