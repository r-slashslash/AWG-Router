"""GIF установки для README (docs/screenshots/install.gif): установщик в терминале, затем демо-панель.

    python3 tools/screenshots/gif.py            # docs/screenshots/install.gif
    python3 tools/screenshots/gif.py --out DIR  # в другую папку

Терминал — настоящий вывод install.sh: новая установка на Ubuntu 24.04 без Docker, на все вопросы Enter (снят 2026-12-26 на
машине GitHub; вместо сборки на месте — скачивание готового образа, как у людей). Адрес, порт, секретный путь, пароль и ядро
выдуманные. Вывод «проигрывается» строками, с паузами примерно там, где их делает установщик. Поменялся вывод install.sh —
поменяй INSTALL ниже: слова строк сверяет с install.sh tests/test_v127_s52.py (GifTest).

Панель — та же демо-панель, что у скриншотов (make.py), но новая: ни клиентов, ни выходов, все серверы выключены. Показ идёт по
«Первым шагам» README: вход; выход — конфиг со второго сервера; «Маршрутизация» → «Готовые правила» → «Применить для России»;
новый клиент, вместе с которым включается AmneziaWG, и его QR-код; «Обзор», где всё работает. Кадры снимаются по одному (не
видеозапись), у каждого своя длительность; указатель мыши дорисовывается поверх кадра; палитра общая на все кадры, поэтому цвета
не прыгают. Нужны Playwright и Pillow, как для make.py.
"""
from __future__ import annotations

import argparse
import base64
import html
import io
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make  # noqa: E402

W, H, BAR = 1100, 700, 38                 # кадр, полоса «окна» сверху
HOST, PORT, SECRET = "203.0.113.5", 8900, "5f2a9c01e7b4"
PASSWORD = "Q7mVx2LpR9tKw4Ns"
URL = f"https://{HOST}:{PORT}/{SECRET}/"
PROMPT = "root@server:~# "
COMMAND = "curl -fsSL https://raw.githubusercontent.com/r-slashslash/AWG-Router/main/install.sh | bash"
FONT = os.path.join(make.ROOT, "app", "static", "fonts", "JetBrainsMono.woff2")
TOAST = 3300                              # мс: всплывающее сообщение ушло
ARROW = [(0, 0), (0, 19), (5, 14.5), (8.5, 22), (12, 20.5), (8.5, 13), (14, 13)]   # указатель, остриё в (0, 0)

# (строка, пауза после неё в мс). Разметка: [b]жирный[/], [g]зелёный[/], [c]голубой жирный[/]. Вопрос (ASK) ждёт Enter
ASK, osname = "Enter a number [1]: ", "Ubuntu 24.04.5 LTS"
INSTALL = [
    ("Downloading AWG Router from github.com/r-slashslash/AWG-Router into /opt/awg-router …", 900),
    ("", 0), ("[b]▸ Checking the system[/]", 0),
    (f"  [g]✓[/] {osname}", 0),
    ("  [g]✓[/] Kernel module ifb (speed limits)", 0),
    ("  [g]✓[/] Docker will be installed after a few questions", 400),
    ("", 0), ("[b]AmneziaWG was not found on this server. Where should the tunnels run?[/]", 0),
    ("For AmneziaWG and WireGuard both.", 0),
    ("  1) In Docker containers (recommended)", 0),
    ("  2) Directly on the host — systemd services", 0),
    ("  3) No, exit", 0),
    (ASK, 1500),
    ("  [g]✓[/] AmneziaWG will be installed into container amnezia-awg2, switched off", 0),
    ("", 0), ("[b]How will you open the panel?[/]", 0),
    ("  1) In a browser over HTTPS with a Let's Encrypt certificate (recommended)", 0),
    ("  2) Only through an SSH tunnel — the panel is hidden from the internet", 0),
    (ASK, 1500),
    ("", 0), ("[b]Which AmneziaWG engine should the server use?[/]", 0),
    ("  1) The Linux kernel module (recommended)", 0),
    ("  2) amneziawg-go, a regular program", 0),
    (ASK, 1500),
    ("", 0), ("[b]▸ Preparing settings[/]", 0),
    (f"  [g]✓[/] Public address: {HOST}", 0),
    (f"Panel port [{PORT}]: ", 1000),
    (f"  [g]✓[/] Panel port: {PORT}", 0),
    ("", 0), ("[b]Panel domain[/] — only one that points to this server (an A record).", 0),
    (f"Domain (Enter — open the panel by IP {HOST}): ", 1300),
    (f"  [g]✓[/] Address in client configs: {HOST}", 300),
    ("", 0), ("[b]▸ Docker[/]", 0),
    ("  Installing Docker…", 900),
    ("  Installing Docker Compose 5.8.1…", 0),
    ("  Installing Docker buildx 0.39.1…", 500),
    ("  [g]✓[/] Docker 29.1.3, Compose 5.8.1, buildx 0.39.1", 0),
    ("", 0), ("[b]▸ Downloading the panel[/]", 1200),
    ("  [g]✓[/] Done", 0),
    ("", 0), ("[b]▸ AmneziaWG kernel module[/]", 0),
    ("  The module is built here for kernel 6.8.0-90-generic (a few minutes).", 0),
    ("  Building the module (amneziawg-dkms) …", 1400),
    ("  [g]✓[/] Kernel module loaded: version 3.1.20261113-02", 0),
    ("  [g]✓[/] Loaded at boot too (/etc/modules-load.d/amneziawg.conf)", 0),
    ("", 0), ("[b]▸ Installing AmneziaWG into container amnezia-awg2[/]", 500),
    ("  [g]✓[/] AmneziaWG: container amnezia-awg2, switched off", 0),
    ("", 0), ("[b]▸ Starting[/]", 0),
    ("  Waiting for start-up and the certificate (up to 5 minutes)…", 1800),
    ("  [g]✓[/] Off, no ports open until switched on in the panel: AmneziaWG, WireGuard, SOCKS5", 0),
    ("", 0), ("[g]" + "═" * 56 + "[/]", 0),
    ("[b]  AWG Router is ready[/]", 0),
    ("[g]" + "═" * 56 + "[/]", 0),
    (f"  Link:     [c]{URL}[/]", 0),
    (f"  Password: [b]{PASSWORD}[/]", 0),
    ("  Let's Encrypt certificate valid until 2027-01-02 07:40, renews automatically", 0),
    ("  Show this again: awg-router info", 0),
    ("", 0), (PROMPT, 4000),
]

TERM_PAGE = """<!doctype html><meta charset="utf-8"><style>
@font-face { font-family: jb; src: url("data:font/woff2;base64,%(font)s"); font-weight: 100 900; }
html, body { margin: 0; background: #0d1117; }
#t { box-sizing: border-box; width: %(w)dpx; height: %(h)dpx; padding: 18px 22px; overflow: hidden;
     font: 15px/1.38 jb, monospace; color: #e6edf3; white-space: pre-wrap; word-break: break-all; }
b { color: #fff; } .g { color: #3fb950; } .c { color: #39c5cf; font-weight: bold; }
.cur { background: #e6edf3; color: #0d1117; }
</style><div id="t"></div>"""


def line_html(s: str) -> str:
    # [b]…[/] закрывается </b>, остальные — </span>
    out, stack, i = [], [], 0
    s = html.escape(s)
    while i < len(s):
        for tag, open_, close in (("[b]", "<b>", "</b>"), ("[g]", '<span class="g">', "</span>"),
                                  ("[c]", '<span class="c">', "</span>")):
            if s.startswith(tag, i):
                out.append(open_); stack.append(close); i += len(tag); break
        else:
            if s.startswith("[/]", i):
                out.append(stack.pop()); i += 3
            else:
                out.append(s[i]); i += 1
    return "".join(out)


class Frames:
    def __init__(self):
        from PIL import Image, ImageDraw, ImageFont
        self.Image, self.Draw = Image, ImageDraw
        self.font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 14)
        self.items: list[tuple[object, int]] = []

    def window(self, shot: bytes, title: str, dark: bool, cursor: tuple[float, float] | None = None):
        """Кадр с полосой окна: у терминала — заголовок, у браузера — адресная строка; cursor — указатель
        мыши в точке страницы."""
        Image, Draw = self.Image, self.Draw
        im = Image.new("RGB", (W, H), "#1f2328" if dark else "#e9ebee")
        im.paste(Image.open(io.BytesIO(shot)).convert("RGB"), (0, BAR))
        d = Draw.Draw(im)
        for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840")):
            d.ellipse((16 + i * 20, 13, 28 + i * 20, 25), fill=c)
        if dark:
            d.text((W // 2, BAR // 2), title, fill="#9198a1", font=self.font, anchor="mm")
        else:
            d.rounded_rectangle((90, 7, W - 90, BAR - 7), 8, fill="#ffffff", outline="#d0d7de")
            d.text((106, BAR // 2), title, fill="#1f2328", font=self.font, anchor="lm")
        if cursor:
            x, y = cursor[0], cursor[1] + BAR
            d.polygon([(x + a * 1.15, y + b * 1.15) for a, b in ARROW], fill="#1f2328", outline="#ffffff", width=2)
        return im

    def add(self, im, ms: int) -> None:
        self.items.append((im, ms))

    def save(self, path: str) -> None:
        Image = self.Image
        # общая палитра из нескольких разных кадров
        picks = [self.items[i][0] for i in range(0, len(self.items), max(1, len(self.items) // 12))]
        sheet = Image.new("RGB", (W, H * len(picks)))
        for i, im in enumerate(picks):
            sheet.paste(im, (0, H * i))
        pal = sheet.quantize(255, method=Image.MEDIANCUT, dither=Image.NONE)
        frames = [im.quantize(palette=pal, dither=Image.NONE) for im, _ in self.items]
        frames[0].save(path, save_all=True, append_images=frames[1:], loop=0, optimize=True,
                       duration=[ms for _, ms in self.items], disposal=1)
        print(f"  {path}: {len(frames)} frames, {sum(ms for _, ms in self.items) / 1000:.1f} s, "
              f"{os.path.getsize(path) / 1e6:.2f} MB")


def terminal(b, fr: Frames) -> None:
    pg = b.new_page(viewport={"width": W, "height": H - BAR})
    pg.set_content(TERM_PAGE % {"font": base64.b64encode(open(FONT, "rb").read()).decode(), "w": W, "h": H - BAR})
    pg.evaluate("document.fonts.ready")
    pg.wait_for_timeout(300)
    title = "root@server: ~"

    def show(lines: list[str], ms: int) -> None:
        pg.evaluate("h => { const t = document.getElementById('t'); t.innerHTML = h; t.scrollTop = t.scrollHeight; }",
                    "\n".join(lines))
        fr.add(fr.window(pg.screenshot(), title, True), ms)

    cur = '<span class="cur"> </span>'
    show([html.escape(PROMPT) + cur], 700)
    for n in range(4, len(COMMAND) + 4, 4):        # набор команды
        show([html.escape(PROMPT + COMMAND[:n]) + cur], 45)
    show([html.escape(PROMPT + COMMAND) + cur], 600)
    done = [html.escape(PROMPT + COMMAND)]
    for text, ms in INSTALL:
        done.append(line_html(text))
        if ms:                                      # строка, которая кончается пробелом, ждёт человека: у неё курсор
            show(done[:-1] + [done[-1] + (cur if text.endswith(" ") else "")], ms)
    pg.close()


def panel(b, url: str, conf: str, fr: Frames) -> None:
    ctx = b.new_context(viewport={"width": W, "height": H - BAR}, locale="en-US", color_scheme="light",
                        timezone_id="UTC")
    pg = ctx.new_page()
    cur: list = [None]                              # где указатель мыши (точка страницы)

    def snap(ms: int) -> None:
        pg.evaluate(make.CLEAN)
        fr.add(fr.window(pg.screenshot(), URL, False, cur[0]), ms)

    def point(sel: str, ms: int) -> None:
        """Указатель плавно к середине элемента (кадры без наведения), затем кадр с наведением."""
        bb = pg.locator(sel).first.bounding_box()
        to = (bb["x"] + bb["width"] / 2, bb["y"] + bb["height"] / 2)
        if cur[0]:
            pg.evaluate(make.CLEAN)
            shot = pg.screenshot()
            for k in range(1, 6):
                f = k / 6
                fr.add(fr.window(shot, URL, False, (cur[0][0] + (to[0] - cur[0][0]) * f,
                                                    cur[0][1] + (to[1] - cur[0][1]) * f)), 40)
        pg.mouse.move(*to)
        cur[0] = to
        pg.wait_for_timeout(250)
        snap(ms)

    def click(sel: str, ms: int = 450) -> None:
        point(sel, ms)
        pg.mouse.click(*cur[0])

    def tab(name: str, ms: int) -> None:
        click(f"#tabs [data-tab={name}]", 300)
        pg.wait_for_timeout(900)
        snap(ms)

    def type_in(sel: str, text: str, ms: int, step: int = 1) -> None:
        for n in range(step, len(text) + step, step):
            pg.fill(sel, text[:n])
            snap(ms)

    pg.goto(url + "/")
    pg.wait_for_selector("#login-pass")
    pg.wait_for_timeout(500)
    snap(700)
    click("#login-pass", 300)
    type_in("#login-pass", PASSWORD, 60, 2)
    click("#login-form button[type=submit]", 400)
    pg.wait_for_selector("#brand-traffic b", timeout=15000)
    pg.wait_for_timeout(2000)
    snap(2200)                                      # «Обзор» новой установки: серверы выключены
    # выход: конфиг клиента со второго сервера
    tab("exits", 900)
    click("#main .btn.primary", 300)
    pg.wait_for_selector("#modal[open] #u-name", timeout=5000)
    pg.wait_for_timeout(500)
    snap(600)
    type_in("#u-name", "Netherlands", 60, 2)
    click("#modal #u-conf", 300)
    pg.fill("#modal #u-conf", conf)                 # вставили целиком
    pg.wait_for_timeout(300)
    snap(1600)
    click("#modal #u-save", 300)
    pg.wait_for_selector("#modal", state="hidden", timeout=15000)
    pg.locator("#main .dot.ok").first.wait_for(timeout=20000)
    pg.wait_for_timeout(TOAST)
    snap(2200)
    # «Готовые правила» → Россия
    tab("routing", 900)
    click("#main [data-ready]", 400)
    pg.wait_for_selector("#modal2[open] [data-cc=ru]", timeout=5000)
    pg.wait_for_timeout(500)
    snap(1800)
    click("#modal2 [data-cc=ru]", 400)
    pg.locator("#modal2 [data-cc=ru]", has_text="✓").wait_for(timeout=15000)
    pg.wait_for_timeout(TOAST)
    snap(1200)
    click("#modal2 .btn[data-close]", 300)
    pg.wait_for_selector("#modal2", state="hidden", timeout=5000)
    pg.wait_for_timeout(700)
    snap(2600)                                      # правила России в «Общих правилах»
    # клиент — и сервер вместе с ним: «Включить AmneziaWG» уже отмечено
    tab("clients", 700)
    click("#add-client", 300)
    pg.wait_for_selector("#n-name")
    pg.wait_for_timeout(400)
    type_in("#n-name", "Phone", 110)
    point("#modal [data-turn]", 1800)
    click("#n-save", 300)
    pg.wait_for_selector("#modal[open] .connect img.qr[src]", timeout=20000)
    pg.evaluate("document.querySelector('#modal .connect img.qr').scrollIntoView({ block: 'center' })")
    pg.wait_for_timeout(TOAST)
    snap(3500)
    pg.keyboard.press("Escape")
    # клиент в сети, и скорость уже есть (два замера счётчиков)
    pg.locator("#main [data-speed]:not(:empty)").first.wait_for(timeout=20000)
    pg.wait_for_timeout(500)
    snap(2200)
    tab("overview", 4500)                           # выход, правила, клиент — всё работает
    ctx.close()


def fresh(api: make.Api) -> str:
    """Новая установка: ни клиентов, ни выходов, все серверы выключены. → конфиг для выхода, «созданный на втором сервере»."""
    api("POST", "login", {"password": PASSWORD})
    pk = api("POST", "users", {"name": "exit"})["public_key"]
    q = lambda k: make.urllib.parse.quote(k, safe="")
    conf = make.awg_exit(api("GET", f"users/{q(pk)}/config")["conf"], "10.9.0.2/32", "203.0.113.10:47823")
    for _ in range(40):
        st = api("GET", "state")
        if any(c["public_key"] == pk for c in st["clients"]):
            break
        time.sleep(0.5)
    for c in st["clients"]:
        api("DELETE", f"users/{q(c['public_key'])}")
    api("PUT", "server", {"awg_on": False, "wg": {"on": False}})
    return conf


def main() -> None:
    ap = argparse.ArgumentParser(description="README install GIF")
    ap.add_argument("--out", default=os.path.join(make.ROOT, "docs", "screenshots"))
    a = ap.parse_args()
    from playwright.sync_api import sync_playwright

    make.PASSWORD, make.BASE_PATH = PASSWORD, "/" + SECRET
    os.makedirs(a.out, exist_ok=True)
    data_dir = tempfile.mkdtemp(prefix="awgr-gif-")
    pnl = make.Panel(data_dir, make.free_port())
    fr = Frames()
    try:
        print("demo panel:", data_dir)
        pnl.start()
        conf = fresh(make.Api(pnl.url))
        time.sleep(3)
        pnl.stop()                                  # журнал и трафик — с нуля, как у новой панели
        if os.path.exists(os.path.join(data_dir, "traffic.json")):
            os.remove(os.path.join(data_dir, "traffic.json"))
        pnl.start()
        time.sleep(8)
        with sync_playwright() as p:
            b = p.chromium.launch()
            terminal(b, fr)
            panel(b, pnl.url, conf, fr)
            b.close()
        fr.save(os.path.join(a.out, "install.gif"))
    finally:
        pnl.stop()


if __name__ == "__main__":
    main()
