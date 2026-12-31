"""Решение 1: личная страница, кнопки устройств."""
import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
import urllib.parse
tok = {}
for w in ("base", "proto"):
    a, D, mk = api(w)
    for x in a("GET","state")["clients"]:
        if x["name"].startswith("Ivan"): a("DELETE", "users/" + (x.get("client") or x["public_key"])); break
    st = a("GET", "state"); c = next(x for x in st["clients"] if x["name"].startswith("Anna"))
    # как у людей, на которых жаловались: первое устройство носит имя клиента
    dev = {x["name"]: x["public_key"] for x in st["clients"]}
    # клиент, заведённый с одним устройством: «Кухня» → потом добавили роутер и Telegram
    who = [x for x in st["clients"] if x["name"].startswith("Иван")]
    if not who:
        a("POST", "users", {"name": "Иван"})
        import time
        for _ in range(30):
            st = a("GET", "state"); m = [x for x in st["clients"] if x["name"] == "Иван"]
            if m: break
            time.sleep(.5)
        r = a("POST", "devices/" + urllib.parse.quote(m[0]["public_key"], safe=""), {"name": "Роутер", "proto": "wg"})
        a("POST", "devices/" + r["client"], {"name": "Телефон", "proto": "socks"})
        time.sleep(3); st = a("GET", "state"); who = [x for x in st["clients"] if x["name"].startswith("Иван")]
    cid = who[0]["client"]
    try: sh = a("POST", f"shares/{cid}", {})
    except SystemExit as e: print(e); sh = {}
    print(w, cid, [x["name"] for x in who], sh); tok[w] = sh
json.dump(tok, open("/home/claude/mock/tok.json", "w"))
