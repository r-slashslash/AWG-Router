"""Стенд этапа 2.5, часть 4: что видит Docker после шага (один образ на всё). Печатает строки для res (метку ставит оболочка):
у каждого контейнера панели — образ (Id), его имена, первый процесс, проверка здоровья, безымянные тома; имена образов
awg-router:latest, awg-router-net, amnezia-awg2; образы панели и выпусков без контейнера (что осталось на диске); висящие тома;
место образов. Строки «FAIL …» — то, чего на одном образе быть не должно:
  IMG-SPLIT   контейнер панели (маршрутизатор, вход WireGuard или SOCKS5, свой AmneziaWG) работает не на образе панели;
  IMG-ENTRY   у контейнера не его точка входа (сервер или маршрутизатор запустили панель — клиенты без VPN);
  IMG-PANEL   внутри контейнера сервера или маршрутизатора работает панель (app.main);
  IMG-HEALTH  проверка здоровья у кого-то, кроме панели;
  IMG-VOL     безымянный том у маршрутизатора или входа;
  APP-IMG     имя amnezia-awg2 у образа ушло с образа приложения, пока его контейнер стоит под этим именем.
    iview.py <версия панели> <Id образа приложения или ->"""
import http.client
import json
import re
import socket
import sys
import urllib.parse

VER = sys.argv[1] if len(sys.argv) > 1 else ""
APP_IMG = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] not in ("", "-") else ""
OURS = ("awg-router", "awg-router-net", "amnezia-awg2", "awg-router-wg", "awg-router-socks")
REPO = re.compile(r"^(awg-router|awg-router-net|amnezia-awg2|ghcr\.io/r-slashslash/awg-router)([:@]|$)")
ENTRY = {  # имя → (первый процесс, его первый аргумент)
    "awg-router-net": ("dumb-init", "/opt/amnezia/router.sh"),
    "awg-router-wg": ("dumb-init", "/opt/amnezia/start.sh"),
    "awg-router-socks": ("python3", "-m"),
}


class UConn(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=10)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect("/var/run/docker.sock")


def dget(path):
    try:
        c = UConn()
        c.request("GET", path)
        r = c.getresponse()
        body = r.read()
        c.close()
        return json.loads(body) if r.status == 200 else None
    except (OSError, ValueError, http.client.HTTPException):
        return None


def short(i):
    return (i or "").replace("sha256:", "")[:12] or "-"


out = []
fails = []
imgs = dget("/images/json?all=0") or []
names = {}          # Id → имена (теги и отпечатки)
size = {}
for im in imgs:
    tags = [t for t in (im.get("RepoTags") or []) if t != "<none>:<none>"]
    digs = [d for d in (im.get("RepoDigests") or []) if d != "<none>@<none>"]
    names[im["Id"]] = tags + [d.split("@")[0] + "@" + d.split("@")[1][7:19] for d in digs]
    size[im["Id"]] = im.get("Size", 0)


def tag_id(n):
    i = dget(f"/images/{urllib.parse.quote(n, safe='')}/json")
    return (i or {}).get("Id", "")


panel_img = tag_id("awg-router:latest")
net_img = tag_id("awg-router-net")
amn_img = tag_id("amnezia-awg2")
out.append(f"names latest={short(panel_img)} net={short(net_img)} amnezia-awg2={short(amn_img)}"
           + (f" app={short(APP_IMG)}" if APP_IMG else ""))

cs = dget("/containers/json?all=1") or []
used = set()
seen_app = False
for c in cs:
    used.add(c.get("ImageID", ""))
for c in sorted(cs, key=lambda x: (x.get("Names") or ["?"])[0]):
    name = (c.get("Names") or ["?"])[0].lstrip("/")
    if not (name in OURS or name.startswith("amnezia-awg2-") or name.startswith("amnezia-dns")):
        continue
    i = dget(f"/containers/{c['Id']}/json") or {}
    st = i.get("State") or {}
    cfg = i.get("Config") or {}
    img = i.get("Image", "")
    path = i.get("Path", "")
    args = i.get("Args") or []
    hc = (cfg.get("Healthcheck") or {}).get("Test")
    health = (st.get("Health") or {}).get("Status")
    anon = [m for m in (i.get("Mounts") or []) if m.get("Type") == "volume" and re.fullmatch(r"[0-9a-f]{64}", m.get("Name", ""))]
    app = bool(APP_IMG) and img == APP_IMG
    if app and name == "amnezia-awg2":
        seen_app = True
    procs = ""
    if st.get("Running"):
        top = dget(f"/containers/{c['Id']}/top?ps_args=-eo%20args") or {}
        procs = " | ".join(p[-1][:60] for p in (top.get("Processes") or [])[:6])
    run = " ".join([path] + args)[:70]
    out.append(f"c {name} {st.get('Status', '?')}/{(i.get('HostConfig') or {}).get('RestartPolicy', {}).get('Name', '?')} "
               f"img={short(img)}{' (app)' if app else ''} [{','.join(names.get(img, [])) or 'no name'}] run=[{run}] "
               f"hc={json.dumps(hc) if hc else '-'} health={health or '-'} anonvol={len(anon)}")
    if not VER.startswith("1.27") or app or name.startswith("amnezia-dns"):
        continue
    if name.startswith("amnezia-awg2-"):
        continue                   # копии, которые держит установщик (-prev-, -app-, -moved-): свой образ — их
    own = name == "amnezia-awg2"
    want = ENTRY.get(name) or (("dumb-init", "/opt/amnezia/start.sh") if own else None)
    if want and (path != want[0] or not args or args[0] != want[1]):
        fails.append(f"IMG-ENTRY {name}: runs [{run}] want [{' '.join(want)} …]")
    if name == "awg-router-socks" and "app.socksstart" not in " ".join(args):
        fails.append(f"IMG-ENTRY {name}: runs [{run}]")
    if name != "awg-router" and (health or (hc and hc != ["NONE"])):
        fails.append(f"IMG-HEALTH {name}: hc={hc} health={health}")
    if name != "awg-router" and anon:
        fails.append(f"IMG-VOL {name}: {len(anon)} anonymous volume(s)")
    if name != "awg-router" and "app.main" in procs:
        fails.append(f"IMG-PANEL {name}: the panel runs inside [{procs}]")
    if st.get("Running") and panel_img and img != panel_img:
        fails.append(f"IMG-SPLIT {name} runs on {short(img)} [{','.join(names.get(img, []))}], the panel on {short(panel_img)}")

if APP_IMG:
    if seen_app and amn_img != APP_IMG:
        fails.append(f"APP-IMG the name amnezia-awg2 is on {short(amn_img)} [{','.join(names.get(amn_img, []))}] while the app's "
                     f"container still runs on {short(APP_IMG)}")
    out.append(f"app image {short(APP_IMG)}: {'there' if APP_IMG in names else 'GONE'}, name amnezia-awg2 "
               f"{'its' if amn_img == APP_IMG else 'on ' + short(amn_img)}")

left = []
for iid, ns in names.items():
    ours = any(REPO.match(n) for n in ns) or not ns
    if not ours or iid in used or iid == panel_img or iid == APP_IMG:
        continue
    left.append(f"{short(iid)}[{','.join(ns) or 'dangling'}]={size.get(iid, 0) // 1048576}MB")
out.append(f"left without a container: {len(left)} {' '.join(left)}")
vols = dget("/volumes?filters=" + urllib.parse.quote(json.dumps({"dangling": ["true"]}))) or {}
df = dget("/system/df") or {}
out.append(f"dangling volumes={len(vols.get('Volumes') or [])} images on disk={len(names)} "
           f"layers={df.get('LayersSize', 0) // 1048576}MB")
for ln in out:
    print(ln)
for f in fails:
    print("FAIL " + f)
