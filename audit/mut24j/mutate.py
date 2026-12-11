"""Сетевые поломки этапа 2.4, части 4 (поля сервера SOCKS5 и файрвол его порта): одна замена — ровно один раз, иначе
ошибка."""
import sys

M = {
    # таблицы файрвола нет никогда: одна «Из локальной сети» снаружи не молчит (отказ программы виден сканеру)
    "fw-none": [("app/socksbox.py", '''    if accept.get("internet") and accept.get("local"):
        return None
    verdict''', '''    return None
    verdict''')],
    # выключатель оставляет правила INPUT и таблицу
    "fw-off-kept": [("app/engine/server.py", '''        if getattr(self, "_socks_fw_key", None) is None and getattr(self, "_socks_fw_checked", False):
            return''', '''        return''')],
    # откат (socksbox.remove) не убирает файрвол порта
    "remove-no-fw": [("app/socksbox.py", '''    done += fw_drop(native)
    return done''', '''    return done''')],
    # смена галочек через API — только следующим проходом (программа и файрвол не сразу)
    "accept-no-sync": [("app/users.py", '''if t is not None and callable(sync) and (patch or port or net or "on" in body):''',
                        '''if t is not None and callable(sync) and "on" in body:''')],
    # смена подсети без нового входа (страж и маршрут local прежней подсети)
    "subnet-no-recreate": [("app/users.py", "                    socksbox.recreate()             # страж", "                    pass  # ")],
    # правил INPUT нет: при ufw порт закрыт для всех
    "h-fw-no-input": [("app/socksbox.py", '''        out[tool] = [f"{src}-p {proto} --dport {int(port)} -m comment --comment {tag} -j ACCEPT"
                     for src in srcs for proto in ("tcp", "udp")]''', '''        out[tool] = []''')],
    # правила INPUT — только при смене порта или галочек, не по факту
    "h-fw-no-recheck": [("app/engine/server.py", '''now < getattr(self, "_socks_fw_at", 0) and \\''', '''True and \\''')],
}

for path, old, new in M[sys.argv[1]]:
    s = open(path).read()
    if s.count(old) != 1:
        sys.exit(f"{path}: anchor found {s.count(old)} times")
    open(path, "w").write(s.replace(old, new))
    print("broken:", path)
