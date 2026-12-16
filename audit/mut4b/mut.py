"""ВРЕМЕННО (решения Ч, часть 4б): ломает дерево перед E2E «next» — задание должно стать красным. none — контроль, зелёный."""
import sys
def sub(f, a, b):
    s = open(f).read(); assert s.count(a) == 1, (f, s.count(a), a); open(f, "w").write(s.replace(a, b))
def fn(name):               # функция установщика ничего не делает
    s = open("install.sh").read(); i = s.index(f"\n{name}() {{"); j = s.index("\n", i + 1); open("install.sh", "w").write(s[:j] + "\n  return 0" + s[j:])
m = sys.argv[1]
if m == "build":            # образ не собирается
    open("Dockerfile", "a").write("\nRUN false\n")
elif m == "rollback":       # откат не убирает нового устройства
    fn("leave_router")
elif m == "images":         # удаление оставляет образы
    fn("image_gone")
elif m == "port":           # обновлённый контейнер AmneziaWG — без порта наружу
    sub("install.sh", '      -p "$AWG_PORT:$AWG_PORT/udp" -v /lib/modules', '      -v /lib/modules')
elif m == "wgsvc":          # служба WireGuard режима хоста остаётся после отката
    fn("wg_host_down")
    sub("app/wginput.py", "\ndef remove_host(", "\ndef remove_host(*a, **k):\n    return []\n\n\ndef _remove_host(")
elif m != "none" and m != "digest":
    sys.exit("no such breakage")
