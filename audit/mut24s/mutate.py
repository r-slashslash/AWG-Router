"""Сетевые поломки стенда этапа 2.4, часть 6б2 (удаление «убрать всё»): ломает защиту в рабочей копии; задание коммитит её
локально (archives() берёт git archive HEAD) и ставит ветку без IMAGES — образы собирает установщик на машине, так поломка
модуля удаления доходит и до образа панели. Каждая поломка должна краснеть своей проверкой стенда.
    python3 audit/mut24s/mutate.py <имя>
  none        — контроль: ничего не ломать;
  m-h21       — прежний порядок Н21: модуль удаления не останавливает сервер хоста до правил (его останавливает оболочка позже);
  m-offstart  — выключенный в панели AmneziaWG запускается и при «убрать» (awg_left как до части 6б);
  m-otherawg  — other_awg не видит контейнер AmneziaWG не панелью: модуль и источник уходят, хотя он остался;
  m-80        — правило ufw 80 уходит, даже когда на 80 кто-то слушает;
  m-h22       — свой контейнер при «убрать» перезапускается своим NAT, а не останавливается (как до исправления Н22);
  m-h23       — имена клиентов (clientsTable) сервера хоста остаются, а с ними и папка (как до исправления Н23);
  m-h24       — «убрать всё» в режиме контейнера не уносит программы и службу, оставшиеся от режима хоста (до Н24)."""
import sys

MUT = {
    "m-h21": ("app/uninstall.py",
              "    if dropping() and isinstance(eng.target, system.HostTarget):\n"
              "        stop_host_server(eng.target)        # Н21: сервер — раньше правил панели\n",
              ""),
    "m-offstart": ("app/uninstall.py",
                   "    if not dropping():\n        return system.awg_on_left()\n",
                   "    if True:\n        return system.awg_on_left()\n"),
    "m-otherawg": ("install.sh",
                   "  docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^amnezia-awg' >/dev/null && return 0\n",
                   ""),
    "m-h22": ("app/uninstall.py", ", restart=not dropping(), stop=dropping())", ")"),
    "m-h23": ("install.sh", ' "${d:?}/clientsTable" \\\n', " \\\n"),
    "m-h24": ("install.sh", '  compgen -G "$(dirname "$HOSTCONF")/*.conf" >/dev/null || remove_host_runtime\n', ""),
    "m-80": ("install.sh",
             '    if [ "$r" = "allow 80/tcp" ] && tcp_busy 80; then kept80=1; continue; fi\n',
             ""),
}

name = sys.argv[1]
if name == "none":
    print("mutation none: nothing changed")
    sys.exit(0)
path, old, new = MUT[name]
t = open(path, encoding="utf-8").read()
n = t.count(old)
if n != 1:
    print(f"mutation {name}: anchor found {n} times in {path}", file=sys.stderr)
    sys.exit(1)
open(path, "w", encoding="utf-8").write(t.replace(old, new, 1))
print(f"mutation {name}: {path} changed")
