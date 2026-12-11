"""Сетевые поломки этапа 2.4, части 3б и 3б2 (временная ветка audit-tmp-24g-mut): одна поломка в коде ветки перед
container_e2e.py router (вход SOCKS5 и его пользователи). mutate.py <имя>"""
import sys

R, S, E, I, Y = "app/routernet.py", "app/socksstart.py", "app/engine/server.py", "app/socksinput.py", "app/system.py"
M = {
    # страж ничего не держит: первая строка исходящего — пропустить всё
    "guard-off": [(R, '    out = ["\\t\\tmeta nfproto ipv6 drop",', '    out = ["\\t\\taccept", "\\t\\tmeta nfproto ipv6 drop",')],
    # страж без «только на адрес готовности»
    "no-nexthop": [(R, 'f\'\\t\\tip saddr {subnet} oifname "{link}" rt ip nexthop {ready} accept\',',
                    'f\'\\t\\tip saddr {subnet} oifname "{link}" accept\',')],
    # программа входа — от root
    "root": [(S, "    drop_privileges(UID)\n    os.execv(", "    os.execv(")],
    # порт программе — и без стража панели
    "port-early": [(E, 'if srv is None or getattr(self, "_socks_guarded", None) != srv.key:', "if srv is None:")],
    # в файле настроек программы (в контейнере) — и пароли
    "passwords": [(I, '        out[login] = dict(h, addr=u["addr"])', '        out[login] = dict(h, addr=u["addr"], password=pw)')],
    # пользователи — программе только проходом (без sync работающего входа): выключенный и удалённый — без обрыва сразу
    "no-sync": [(Y, "        файлом настроек программы и её reload, без перезапуска: обрываются соединения только того, кого это касается.\"\"\"\n"
                    "        from . import socksbox\n        socksbox.apply_users(self.hd, sc)\n",
                 "        файлом настроек программы и её reload, без перезапуска: обрываются соединения только того, кого это касается.\"\"\"\n"
                    "        return\n")],
}
for path, old, new in M[sys.argv[1]]:
    s = open(path).read()
    assert s.count(old) == 1, (path, s.count(old))
    open(path, "w").write(s.replace(old, new))
print("mutated:", sys.argv[1])
