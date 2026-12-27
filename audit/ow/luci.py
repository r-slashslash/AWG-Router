"""ВРЕМЕННЫЙ стенд: конфиг, который выдала панель, — в страницу роутера, как это делает человек: Network → Interfaces → Add new interface →
AmneziaWG VPN → Load configuration → вставить → Import settings → Save → Save & Apply.  luci.py <имя> <протокол> <файл конфига> <папка снимков>"""
import os
import sys
import time

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

NAME, PROTO, CONF, SHOTS = sys.argv[1], sys.argv[2], open(sys.argv[3]).read(), sys.argv[4]
os.makedirs(SHOTS, exist_ok=True)
o = Options()
for a in ("--headless=new", "--no-sandbox", "--window-size=1280,1400", "--lang=en", "--disable-dev-shm-usage"):
    o.add_argument(a)
drv = os.environ.get("CHROMEWEBDRIVER", "/usr/local/share/chromedriver-linux64")
b = webdriver.Chrome(options=o, service=Service(f"{drv}/chromedriver"))
n = 0


def shot(what):
    global n
    n += 1
    b.save_screenshot(f"{SHOTS}/{NAME}-{n:02d}-{what}.png")


def js(code, *a):
    return b.execute_script(code, *a)


def wait(code, what, secs=30, *a):
    end = time.time() + secs
    while time.time() < end:
        try:
            r = js(code, *a)
            if r:
                return r
        except Exception as e:  # noqa: BLE001
            print("  ", str(e)[:200])
        time.sleep(0.5)
    shot("no-" + what.replace(" ", "-")[:30])
    print(js("return document.body.innerText")[:3000])
    raise SystemExit(f"LUCI FAIL: {what}")


CLICK = """const re = new RegExp(arguments[0], 'i'); const all = [...document.querySelectorAll('button, input[type=submit], a.btn, .cbi-tabmenu a, ul.cbi-tabmenu li a, .cbi-dropdown li')];
const v = all.filter((x) => x.offsetParent && re.test((x.textContent || '') + (x.value || ''))); const x = arguments[1] === 'last' ? v[v.length - 1] : v[0]; if (!x || x.disabled) return false; x.click(); return true;"""


def click(text, last=False, secs=30):
    wait(CLICK, "button " + text, secs, text, "last" if last else "first")
    print("clicked:", text)


try:
    b.get("http://192.168.1.1/cgi-bin/luci/admin/network/network")
    time.sleep(3)
    if js("return !!document.querySelector('input[name=luci_password], #luci_password')"):
        shot("login")
        click("log ?in")
    wait("return /Add new interface/i.test(document.body.innerText)", "interfaces page", 60)
    shot("interfaces")
    click("Add new interface")
    wait("return !!document.querySelector('.modal input[type=text]')", "new interface window")
    js("""const i = document.querySelector('.modal input[type=text]'); i.value = arguments[0]; for (const e of ['input','keyup','change','blur']) i.dispatchEvent(new Event(e, { bubbles: true }));""", NAME)
    wait("""const s = [...document.querySelectorAll('.modal select')].find((x) => [...x.options].some((o) => o.value === arguments[0])); if (!s) return false;
        s.value = arguments[0]; s.dispatchEvent(new Event('change', { bubbles: true })); return true;""", "protocol in the list", 15, PROTO)
    shot("new")
    click("Create interface")
    wait("return /Load configuration/i.test(document.querySelector('.modal')?.innerText || '')", "interface window")
    shot("created")
    click("Load configuration")
    wait("return !!document.querySelector('.modal textarea') || [...document.querySelectorAll('textarea')].some((x) => x.offsetParent)", "config window")
    js("""const t = [...document.querySelectorAll('textarea')].filter((x) => x.offsetParent).pop(); t.value = arguments[0]; for (const e of ['input','change']) t.dispatchEvent(new Event(e, { bubbles: true }));""", CONF)
    shot("pasted")
    click("Import settings")
    time.sleep(4)
    shot("imported")
    err = js("return [...document.querySelectorAll('.alert-message')].filter((x) => x.offsetParent).map((x) => x.innerText).join(' | ')")
    print("LUCI messages:", err)
    if "Cannot parse" in (err or ""):
        raise SystemExit("LUCI FAIL: " + err)
    click("^\\s*Save\\s*$", last=True)
    time.sleep(3)
    shot("saved")
    click("Save & Apply")
    time.sleep(12)
    shot("applied")
    print("LUCI ok")
finally:
    b.quit()
