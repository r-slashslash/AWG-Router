"""Пробы исправлений части 7: копия кода с правками. python3 fix7.py <код> <куда> <имя>[,<имя>…]"""
import os, shutil, sys
FIX = {
 # Г2: к клиенту — bbr, как у программы выходов: панель (у неё есть право) ставит на слушающий сокет, принятые наследуют
 "bbr": [("app/socksinput.py", "        s.bind((host, int(port)))\n", "        s.bind((host, int(port)))\n        if typ == socket.SOCK_STREAM:\n            try:\n                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b\"bbr\")\n            except OSError:\n                pass\n")],
 # Г1: взгляд раз в минуту — и на сторону, которая своё уже закрыла: ядро узнало, что её нет
 "half": [("app/socksinput.py", "if p.blocked and s.lost is None and _dead(p.src):", "if (p.blocked or p.eof) and s.lost is None and _dead(p.src):")],
 # Г3: порт из запроса не пришёл — как «с любого порта» (один логин на этом месте)
 "cport": [("app/socksinput.py", "            free = [y for y in w if y.cport == 0]\n", "            free = [y for y in w if y.cport == 0] or [y for y in w if y.bind is None]\n")],
}
src, dst, names = sys.argv[1], sys.argv[2], sys.argv[3].split(",")
shutil.rmtree(dst, ignore_errors=True); shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", "docs"))
for n in names:
    for f, a, b in FIX[n]:
        p = os.path.join(dst, f); s = open(p).read(); assert s.count(a) == 1, (n, s.count(a)); open(p, "w").write(s.replace(a, b))
print("пробы:", ", ".join(names), "→", dst)
