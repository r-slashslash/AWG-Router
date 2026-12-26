"""Высота строк «Клиентов» со скоростью и без неё: прежний код и прототип."""
import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
H = "() => [...document.querySelectorAll('#cl-rows tr')].map((r) => Math.round(r.getBoundingClientRect().height * 10) / 10)"
N = "() => [...document.querySelectorAll('#cl-rows tr')].map((r) => r.querySelector('.client-name').textContent + (r.querySelector('.cl-speed') ? ' (в сети)' : ''))"
with sync_playwright() as pw:
    for w in (1280, 375):
        for lang in ("ru", "en", "zh", "fa"):
            for which in ("base", "proto"):
                u = UI(pw, which, lang, w); u.tab("clients"); u.p.click("[data-exp]"); u.p.wait_for_timeout(200)
                on = u.p.evaluate(H); wd = u.wide(); u.clip(f"cl-{which}-{lang}-{w}", "#main .section-head", "#cl-rows tr")
                over = u.p.evaluate("() => [...document.querySelectorAll('.cl-speed')].filter((e) => e.scrollWidth > e.clientWidth + 1 || e.getBoundingClientRect().right > innerWidth || e.getBoundingClientRect().left < 0).length")
                u.p.evaluate("() => { S.speeds = {}; fillSpeeds(); }"); u.p.wait_for_timeout(100); off = u.p.evaluate(H)
                if lang == "ru": u.clip(f"cl0-{which}-{lang}-{w}", "#main .section-head", "#cl-rows tr"); print(u.p.evaluate(N))
                print(u.tag, "wide", wd, "speed-over", over, "\n   on ", on, "\n   off", off, "дёргается строк:", sum(a != b for a, b in zip(on, off)), u.errs[:2], flush=True)
                u.b.close()
