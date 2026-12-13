"""ВРЕМЕННЫЙ стенд этапа 2.5, часть 4: сетевые поломки защит одного образа в установщике (install.sh) — каждая должна дать FAIL
в цепочке стенда (audit/m6/oi.sh). Удалить с веткой audit-tmp-25g.
    mutate.py <имя>    (none — ничего)"""
import sys

MUT = {
    # свой контейнер без своей точки входа и команды — запускает то, что у образа (панель): клиенты без VPN (IMG-ENTRY)
    "m-noentry": ('      --entrypoint dumb-init --no-healthcheck \\\n', "      --no-healthcheck \\\n",
                  '      "$SRV_NAME" /opt/amnezia/start.sh || return 1\n', '      "$SRV_NAME" || return 1\n'),
    # прежний образ после обновления не убирается (IMG-PREV-LEFT)
    "m-oldimg": ("\nold_image_gone\n", "\n"),
    # имя amnezia-awg2 — образу панели всегда, и рядом с контейнером не панелью (APP-IMG)
    "m-tagapp": ('  docker tag "$IMAGE" "$ROUTER" >/dev/null 2>&1 || die "Could not tag the image as $ROUTER: nothing was changed"\n',
                 '  docker tag "$IMAGE" "$ROUTER" >/dev/null 2>&1 || die "Could not tag the image as $ROUTER: nothing was changed"\n'
                 '  docker tag "$IMAGE" "$SRV_NAME" >/dev/null 2>&1\n'),
    # удаление «оставить» — образ по Id с -f, как до части 3 (у работающего своего контейнера — отказ: имя панели остаётся)
    "m-gonef": ('  docker image rm "$IMAGE" >/dev/null 2>&1\n  image_gone "$i"\n', '  docker image rm -f "$i" >/dev/null 2>&1\n'),
    # свой контейнер не делается заново на новом образе (IMG-SPLIT)
    "m-norefresh": ("refresh_own_server() {\n", "refresh_own_server() {\n  return 0\n"),
}
name = sys.argv[1]
if name == "none":
    sys.exit(0)
p = "install.sh"
t = open(p).read()
pairs = MUT[name]
for old, new in zip(pairs[::2], pairs[1::2]):
    assert t.count(old) == 1, (name, old)
    t = t.replace(old, new)
open(p, "w").write(t)
print(f"mutation {name}: applied")
