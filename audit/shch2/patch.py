"""ВРЕМЕННЫЙ стенд проверки Щ, часть 2 (ветка audit-tmp-shch-1-net): на машине стенда — крючок в tests/container_e2e.py и
tests/host_e2e.py. С SHCH=<случай> тест готовит машину, как в net-tests (вход, маршрутизатор, клиенты AmneziaWG и WireGuard),
и вместо остального зовёт audit/shch2/shch2.py. Файлы в ветке не меняются: правка — только на машине стенда, перед запуском.
Запуск: python3 audit/shch2/patch.py tests/container_e2e.py tests/host_e2e.py"""
import sys

HOOKS = {
    "container_e2e.py": (
        "        # проверка Ф, Ф1-02: маршрутизатор пересылает без своих правил",
        "        if os.environ.get(\"SHCH\"):\n"
        "            sys.path.insert(0, os.path.join(ROOT, \"audit\", \"shch2\"))\n"
        "            import shch2\n"
        "            shch2.run_container(results, eng, passes, SITE_NS, SITE_IP,\n"
        "                                {\"awg\": (CLI_NS, \"awgc\"), \"wg\": (WCLI_NS, \"wgc\")}, kind, wg, SECOND)\n"
        "            return\n",
    ),
    "host_e2e.py": (
        "    # ---------------------------------------------------------------- 3а. «По умолчанию» и правила по протоколам (этап 3.1)",
        "    if os.environ.get(\"SHCH\") and os.environ.get(\"SHCH_AT\") != \"late\":\n"
        "        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), \"..\", \"audit\", \"shch2\"))\n"
        "        import shch2\n"
        "        shch2.run_host(check, eng, passes, SITE_NS, S_DIRECT, {\"awg\": (AC_NS, \"awgc\"), \"wg\": (WC_NS, \"wgc\")}, HOST2)\n"
        "        return\n",
    ),
}
# режим хоста, SHCH_AT=late: там же, где сценарии выходов в host_e2e.py (после выхода SOCKS5, ufw, сброса правил) — как в net-tests
LATE = ("    # ---------------------------------------------------------------- 5б. выходы WireGuard и AmneziaWG рядом (этап 3.1, часть 4)",
        HOOKS["host_e2e.py"][1].replace("!= \"late\"", "== \"late\""))

for path in sys.argv[1:]:
    name = path.rsplit("/", 1)[-1]
    anchor, hook = HOOKS[name]
    text = open(path, encoding="utf-8").read()
    assert text.count(anchor) == 1, f"{name}: anchor found {text.count(anchor)} times"
    text = text.replace(anchor, hook + anchor)
    if name == "host_e2e.py":
        assert text.count(LATE[0]) == 1, "host_e2e.py: the late anchor"
        text = text.replace(LATE[0], LATE[1] + LATE[0])
    open(path, "w", encoding="utf-8").write(text)
    print(f"{name}: hook in")
