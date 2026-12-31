from shot6 import *
with sync_playwright() as pw:
    upd(pw, "base", "ru", 375, "upd-base-375-ru-keep", "keep"); 
    for wh in ("base", "proto"): exitw(pw, wh, "ru", 1280, wh)
