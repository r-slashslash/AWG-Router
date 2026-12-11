"""Сетевые поломки части 5б этапа 2.4 (вход SOCKS5 на путях установщика): каждая должна быть поймана стендом audit/m6/ss.sh.
    mutate.py <имя> — правит копию кода в этой папке (якорь — ровно один раз; иначе ошибка)."""
import sys

NAME = sys.argv[1]
MUTS = {
    "none": [],
    # вход SOCKS5 не убирается никем из панели (откат, удаление, переход режима): остаётся только оболочка установщика
    "n-remove-noop": [("app/socksbox.py",
                       '    if host is None:\n        host = config.AWG_MODE == "host" or os.path.isdir(f"/sys/class/net/{config.SOCKS_IFACE}")\n    info = _inspect()\n',
                       '    return []  # mut\n    if host is None:\n        host = config.AWG_MODE == "host" or os.path.isdir(f"/sys/class/net/{config.SOCKS_IFACE}")\n    info = _inspect()\n')],
    # файрвол порта не убирается панелью (выключатель, откат, удаление): таблица и правила INPUT остаются у прежней версии
    "n-fw-drop": [("app/socksbox.py",
                   '    ждёт). → что сделано, строками для установщика."""\n    done = []\n',
                   '    ждёт). → что сделано, строками для установщика."""\n    return []  # mut\n    done = []\n')],
    # обновление не убирает вход SOCKS5 на прежнем образе панели (выключенный — прежний образ остаётся на диске)
    "n-oldimg": [("install.sh",
                  """  [ "$(docker container inspect -f '{{.Image}}' awg-router-socks 2>/dev/null)" = "$OLD_IMAGE_ID" ] \\\n    && docker rm -f awg-router-socks >/dev/null 2>&1\n""",
                  "")],
    # удаление «оставить» уносит пользователей SOCKS5
    "n-keep-users": [("install.sh",
                      '  if [ "$drop" = 1 ] && [ "$socks" = 1 ] && [ -n "$DIR" ]',
                      '  if [ "$socks" = 1 ] && [ -n "$DIR" ]')],
    # оболочка установщика не убирает вход SOCKS5 (без образа панели — единственный слой)
    "n-sockdown-noop": [("install.sh", "socks_down() {\n  local t r\n", "socks_down() {\n  return 0\n  local t r\n")],
}
for f, a, b in MUTS[NAME]:
    t = open(f).read()
    assert t.count(a) == 1, f"{NAME}: anchor {t.count(a)} times in {f}"
    open(f, "w").write(t.replace(a, b))
print(f"mutation {NAME}: {len(MUTS[NAME])} change(s)")
