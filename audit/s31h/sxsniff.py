"""Кто и какой дорогой шёл к сайту стенда мимо прокси: все интерфейсы хоста, пакеты к S3–S6 не с адреса прокси, и ход снятия.
    sxsniff.py <секунд> <адрес прокси> <адреса сайтов через запятую>   — печатает сводку: интерфейс, куда, откуда, сколько, первый и последний миг
Рядом — раз в 30 мс: таблица awgr_out на хосте, контейнеры (по pid), таблицы и NAT входа."""
import collections, json, socket, struct, subprocess, sys, threading, time
DUR, PX, SITES = float(sys.argv[1]), sys.argv[2], set(sys.argv[3].split(","))
T0 = time.time(); seen, first, last = collections.Counter(), {}, {}; log = []
def sh(*a):
    return subprocess.run(a, capture_output=True, text=True).stdout
def pid(n):
    v = sh("docker", "inspect", "-f", "{{.State.Pid}}", n).strip(); return v if v.isdigit() and v != "0" else ""
pids = {n: pid(n) for n in ("amnezia-awg2", "awg-router-net", "awg-router")}
def in_ns(p, *a): return sh("nsenter", "-t", p, "-n", "--", *a)
for n in ("amnezia-awg2", "awg-router-net"):
    if pids[n]: print(f"start {n}: nat [{' | '.join(x for x in in_ns(pids[n], 'iptables-save', '-t', 'nat').splitlines() if x.startswith('-A'))[:600]}] routes [{' | '.join(in_ns(pids[n], 'ip', 'route').splitlines())[:300]}] ")
def state():
    prev = None
    while time.time() < T0 + DUR:
        s = ["out=" + ("1" if "awgr_out" in sh("nft", "list", "tables") else "0")]
        for n, p in pids.items():
            alive = False
            try: alive = open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[0] != "Z" if p else False
            except OSError: pass
            s.append(f"{n}={'up' if alive else 'gone'}")
            if alive and n != "awg-router":
                s.append("[" + ",".join(x.split()[-1] for x in in_ns(p, "nft", "list", "tables").splitlines() if "awgr" in x) + "]")
        s = " ".join(s)
        if s != prev: print(f"state +{time.time() - T0:.2f} {s}", flush=True); prev = s
        time.sleep(0.03)
threading.Thread(target=state, daemon=True).start()
def events():
    p = subprocess.Popen(["docker", "events", "--format", "{{json .}}"], stdout=subprocess.PIPE, text=True)
    for l in p.stdout:
        e = json.loads(l); a = (e.get("Actor") or {}).get("Attributes") or {}
        if not str(e.get("Action")).startswith("exec"): print(f"event +{e['timeNano'] / 1e9 - T0:.2f} {e.get('Type')} {e.get('Action')} {a.get('name')} {a.get('container', '')[:12]}", flush=True)
threading.Thread(target=events, daemon=True).start()
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(3)); s.settimeout(0.5); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
while time.time() < T0 + DUR:
    try: b, a = s.recvfrom(200)
    except TimeoutError: continue
    if a[1] != 0x0800: continue
    src, dst = socket.inet_ntoa(b[12:16]), socket.inet_ntoa(b[16:20])
    if dst not in SITES or src == PX: continue
    k = (a[0], "out" if a[2] == 4 else "in", src, dst, {6: "tcp", 17: "udp"}.get(b[9], b[9])); t = time.time() - T0
    seen[k] += 1; first.setdefault(k, t); last[k] = t
for k in sorted(seen, key=lambda k: first[k]): print("pkt", *k, f"n={seen[k]} +{first[k]:.2f}..+{last[k]:.2f}")
