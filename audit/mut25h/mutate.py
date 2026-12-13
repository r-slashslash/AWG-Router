"""ВРЕМЕННЫЙ стенд этапа 2.5, часть 4б: сетевые поломки защит новой установки (части 3б и 3в) на настоящем установщике — каждая
должна дать FAIL в цепочке стенда (audit/m6/ni.sh). Удалить с веткой audit-tmp-25h.
    mutate.py <имя>    (none — ничего)"""
import sys

MUT = {
    # запись выключателя своего контейнера — после docker create (обрыв n2: контейнер есть, записи нет — панель его включает)
    "m-recafter": (
        '  if [ "${AWG_OFF_NEW:-0}" = 1 ]; then\n    awg_off_to_container "$SRV_NAME"\n    SRV_POLICY=no; SRV_START=0\n  fi\n',
        '  if [ "${AWG_OFF_NEW:-0}" = 1 ]; then\n    SRV_POLICY=no; SRV_START=0\n  fi\n',
        '    docker container inspect "$SRV_NAME" >/dev/null 2>&1 \\\n      || { cat "$DIR/data/awg-run.log"; die "Failed to make the AmneziaWG container"; }\n',
        '    docker container inspect "$SRV_NAME" >/dev/null 2>&1 \\\n      || { cat "$DIR/data/awg-run.log"; die "Failed to make the AmneziaWG container"; }\n'
        '    awg_off_to_container "$SRV_NAME"\n'),
    # файл новой установки — после запуска панели (первое состояние панели — без него: WireGuard включён, на хосте и AmneziaWG)
    "m-seedlate": (
        "\nnew_install_off\n", "\n",
        '  [ -f "$DIR/data/status.json" ] && break\n  sleep 1\ndone\n',
        '  [ -f "$DIR/data/status.json" ] && break\n  sleep 1\ndone\nnew_install_off\n'),
}
PANEL = {
    # панель без файлов выключенных WireGuard и SOCKS5 (часть 3в): порта и подсети до включения нет
    "m-nofiles": ("app/engine/server.py",
                  "        if protos.section(st, proto).get(protos.switch_key(proto)) is not False:\n            return\n        seen = ",
                  "        return\n        seen = "),
}
name = sys.argv[1]
if name == "none":
    sys.exit(0)
if name in PANEL:
    p, old, new = PANEL[name]
    pairs = (old, new)
else:
    p, pairs = "install.sh", MUT[name]
t = open(p).read()
for old, new in zip(pairs[::2], pairs[1::2]):
    assert t.count(old) == 1, (name, old)
    t = t.replace(old, new)
open(p, "w").write(t)
print(f"mutation {name}: applied to {p}")
