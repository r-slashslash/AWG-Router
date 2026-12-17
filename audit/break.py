#!/usr/bin/env python3
"""1.34: сломать установщик так, как ломают его правки, — краснеет ли tests/e2e/upgrade.sh с E2E_BACK=1. break.py ИМЯ install.sh"""
import sys
name, path = sys.argv[1:3]
s = open(path, encoding="utf-8").read()


def body(fn, new, after="{"):
    """первая строка тела функции"""
    global s
    i = s.index(f"\n{fn}() {{"); j = s.index("\n", i + 1)
    assert s.count(f"\n{fn}() {{") == 1, fn
    s = s[:j] + "\n" + new + s[j:]


if name == "leave":                    # откат не возвращает маршрутизацию в контейнер AmneziaWG и ничего не убирает
    body("leave_router", "  return 0")
elif name == "wgkeys":                 # ключи и порт WireGuard не переживают отката
    body("router_down", '  rm -rf "${WG_DATA:-$DIR/awg-server/wg}"')
    body("leave_router", '  rm -f "$1/awg-server/wg/awgw0.conf"')
elif name == "oldimg":                 # прежний образ остаётся после обновления
    body("listed_images_gone", "  return 0")
elif name == "refresh":                # свой контейнер AmneziaWG не переходит на новый образ
    body("refresh_own_server", "  return 0")
elif name == "unimg":                  # «убрать всё» оставляет образ панели
    body("panel_image_gone", "  return 0")
elif name == "unserver":               # «убрать всё» оставляет службу и программы
    body("router_down", "  return 0")
elif name != "none":
    sys.exit(f"no break {name}")
open(path, "w", encoding="utf-8").write(s)
