"""Часть 4а, выход «Подключаться с адреса» при Я5.06 и Я5.08 — сети прибора части 5 (lab5.py), в конце — выход с этого адреса. Прибор части 5: сеть хостера во всех видах (ip netns) и код панели как есть — режим хоста, сам процесс живёт в сети сервера.
  sudo python3 lab5.py            — все случаи;   lab5.py in <случай>  — внутри сети s.     Итог — строки RESULT.
Сети: s — сервер (wan — A1; wan2 — B2, второй провайдер), i — интернет: провайдеры выпускают только свои адреса; «сайты» 1.1.1.1 и 8.8.8.8 отвечают на 443
и на 7000 говорят, с какого адреса к ним пришли. c — клиент 203.0.113.77 за провайдером."""
import contextlib, json, os, socket, subprocess, sys, tempfile, threading, time
from unittest import mock
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.join(HERE, "..", "..")
A1, A2, B2, G1, G2, CL = "198.51.100.10", "198.51.100.20", "192.0.2.10", "198.51.100.1", "192.0.2.1", "203.0.113.77"
SITES = ("1.1.1.1", "8.8.8.8")
P = 47823


def sh(c, ns=None, check=True, inp=None):
    r = subprocess.run((["ip", "netns", "exec", ns] if ns else []) + ["sh", "-c", c], capture_output=True, text=True, input=inp, timeout=60)
    if check and r.returncode:
        raise RuntimeError(f"[{ns}] {c}: {(r.stderr or r.stdout).strip()[-300:]}")
    return r.stdout.strip()


def res(got, want, name, detail=""):
    print(f"RESULT {'note' if want is None else 'AS-EXPECTED' if got == want else 'UNEXPECTED'} [lab] {name} | {got}" + (f" | {detail}" if detail else ""), flush=True)


SITE = """
import socket,threading
def one(ip,port):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((ip,port)); s.listen(64)
    while True:
        c,a=s.accept()
        try:
            if port==443: c.recv(2000)
            c.sendall(a[0].encode()); c.close()
        except OSError: pass
for ip in %r:
    for p in (443,7000): threading.Thread(target=one,args=(ip,p)).start()
""" % (SITES,)


def lay(case):
    for n in ("s", "i", "c"):
        subprocess.run(["ip", "netns", "del", n], capture_output=True)
    for n in ("s", "i", "c"):
        sh(f"ip netns add {n}")
        sh("ip link set lo up; for f in all default; do echo 0 > /proc/sys/net/ipv4/conf/$f/rp_filter; done", n)
    for a, na, b, nb in (("wan", "s", "isp1", "i"), ("wan2", "s", "isp2", "i"), ("wup", "i", "e", "c")):
        sh(f"ip link add {a} netns {na} type veth peer name {b} netns {nb}")
        for d, n in ((a, na), (b, nb)):
            sh(f"echo 0 > /proc/sys/net/ipv4/conf/{d}/rp_filter; ip link set {d} up", n)
    wide = "32" if case == "onlink" else "24"
    sh(f"ip addr add {A1}/{wide} dev wan", "s")
    sh(f"ip addr add {G1}/24 dev isp1; ip addr add {G2}/24 dev isp2; ip addr add 203.0.113.1/24 dev wup; echo 1 > /proc/sys/net/ipv4/ip_forward", "i")
    for x in SITES:
        sh(f"ip addr add {x}/32 dev lo", "i")
    sh(f"ip addr add {CL}/24 dev e; ip route add default via 203.0.113.1", "c")
    # провайдер выпускает только свои адреса — и к «сайтам» на нём же
    sh("nft -f -", "i", inp="table ip isp {\n chain f {\n  type filter hook prerouting priority 0;\n  iifname \"isp1\" ip saddr != 198.51.100.0/24 counter drop\n  iifname \"isp2\" ip saddr != 192.0.2.0/24 counter drop\n }\n}\n")
    if case in ("two", "multipath"):
        sh(f"ip addr add {B2}/24 dev wan2; ip rule add from {B2} lookup 102 priority 1000; ip route add default via {G2} table 102", "s")
    if case == "onlink":
        sh(f"ip route add default via {G1} dev wan onlink", "s")
    elif case == "multipath":
        sh(f"ip route add default nexthop via {G1} dev wan weight 1 nexthop via {G2} dev wan2 weight 1", "s")
    else:
        sh(f"ip route add default via {G1}", "s")
    if case == "warp":      # VPN на самом сервере, как у wg-quick: всё, кроме своей метки, — в туннель; ответы с адреса карты — в карту (так советуют инструкции WARP)
        sh("ip link add warp type dummy; ip addr add 172.16.0.2/32 dev warp; ip link set warp up; ip route add default dev warp table 51820; "
           "ip rule add not fwmark 51820 lookup 51820 priority 32000; ip rule add lookup main suppress_prefixlength 0 priority 31999; "
           f"ip rule add from {A1} lookup main priority 31000", "s")
    subprocess.Popen(["ip", "netns", "exec", "i", sys.executable, "-c", SITE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)


def seen(src):
    """Что видит сайт, когда сокет сервера привязан к адресу src (как curl --interface)."""
    s = socket.socket(); s.settimeout(4)
    try:
        s.bind((src, 0)); s.connect(("1.1.1.1", 7000)); return s.recv(50).decode()
    except OSError as e:
        return f"нет ({type(e).__name__})"
    finally:
        s.close()


def marked(k):
    s = socket.socket(); s.settimeout(4); s.setsockopt(socket.SOL_SOCKET, 36, 0x2100 + k)
    try:
        s.connect(("1.1.1.1", 7000)); return s.recv(50).decode()
    except OSError as e:
        return f"нет ({type(e).__name__})"
    finally:
        s.close()


def inside(case):
    os.environ.update(DATA_DIR=tempfile.mkdtemp(), PANEL_PASSWORD="test-password", AWGR_S42_INNER="1", DRY_RUN="1")
    sys.path[:0] = [ROOT, ROOT + "/tests"]
    import test_v127_s42 as s42
    from app import awgconf, config, inaddr, nftgen, system, wginput
    from app.engine import Engine
    from app.store import Store
    e = Engine(Store(os.path.join(os.environ["DATA_DIR"], "state.json")))
    events = []
    e.event = lambda lv, m: events.append(getattr(m, "key", str(m)))
    e.public_v4, e.public_v4_state = A1, "ok"
    real = subprocess.run

    def run(cmd, input=None, check=True, timeout=30, **kw):
        c = cmd[5:] if cmd[:5] == ["nsenter", "-t", "1", "-n", "--"] else cmd
        r = real(c, input=input, capture_output=True, text=True, timeout=timeout)
        if check and r.returncode:
            raise system.SysError((r.stderr or r.stdout).strip())
        return r

    class T(s42.Target):
        def ns(self, cmd, **kw):
            return real(cmd, capture_output=True, text=True, timeout=kw.get("timeout") or 30, input=kw.get("input"))
    t = e.target = T("host")
    e.server_engine = "go"
    ps = [mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "run", run), mock.patch.object(awgconf, "resolve_many", lambda h, n: {}),
          mock.patch.object(e.srv, "server_port", side_effect=lambda p, srv=None: P if p == "awg" else None), mock.patch.object(e.srv, "_socks_port", return_value=None),
          mock.patch.object(wginput, "OWN_PORTS", {}), mock.patch.object(e, "link_engine", return_value="kernel")]
    for p in ps:
        p.start()
    out_ = B2 if case in ("two", "multipath") else A2
    t.wg = None
    e.store.mutate(lambda s: s["settings"].update(client_host=A1, out_hosts=[out_], extra_hosts=[A1, *([B2] if case in ("two", "multipath") else ["198.51.100.30"])], in_ports={A1: {"awg": 443}, **({B2: {"awg": 8443}} if case in ("two", "multipath") else {})}))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", P))      # сервер, как amneziawg-go: отвечает с адреса по выбору ядра

    def serve():
        while True:
            _, a = u.recvfrom(100)
            with contextlib.suppress(OSError):
                u.sendto(b"vpn", a)
    threading.Thread(target=serve, daemon=True).start()
    hist, sent = [], 0
    for i in range(40):
        st = e.store.snapshot()
        for f in (lambda: e._addr_tick(st), lambda: e._addr_pass(t, st), lambda: e._sync_in(t, st)):
            try:
                f()
            except Exception as x:  # noqa: BLE001
                hist.append(f"!{type(x).__name__}: {x}"[:120])
        live = getattr(e, "_addr_live", None) or {}
        real(["nft", "-f", "-"], input=nftgen.generate("awg0", {}, [], {"rules": [], "default": "direct"}, {}, None, addrs=live), text=True, capture_output=True)
        x = e.addr_rt().get(out_) or {}
        s_ = (x.get("state"), getattr(x.get("error"), "key", None), sorted(live))
        if not hist or hist[-1] != s_:
            hist.append(s_)
        for y in e.addr_rt().values():      # не ждать 60–900 с: срок прошёл
            y["at"] = 0 if y.get("state") != "bad" else y.get("at")
        time.sleep(0.4)
    k = e.addr_slots(e.store.snapshot()).get(out_)
    def call(addr, port):
        r = real(["ip", "netns", "exec", "c", sys.executable, "-c", f"import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2);s.connect(('{addr}',{port}))\nfor _ in range(3):\n  s.send(b'x')\n  try: print(s.recv(9));break\n  except OSError: pass"], capture_output=True, text=True)
        return "vpn" in r.stdout
    print("   _wan:", e._wan(), "| routes:", sh("ip route show default; ip route show table 2301").replace("\n", " ; "), "| events", events, "| history", hist, flush=True)
    print("   the table:", [ln.strip() for ln in inaddr.listing().splitlines() if "comment" in ln], "| errors", e.in_ports_view(e.store.snapshot()), flush=True)
    res([seen(out_), (e.addr_rt().get(out_) or {}).get("state"), marked(k)], [out_, "ok", out_], f"{case}: an outgoing address that works by itself (curl --interface) works as «Direct — address»")
    from app import srcaddr
    key = "aGVsbG8gaGVsbG8gaGVsbG8gaGVsbG8gaGVsbG8gMTI="
    e.store.mutate(lambda s: s["upstreams"].append({"id": "u1", "num": 1, "name": "from", "enabled": True, "fallback": "direct", "bind": out_, "config": f"[Interface]\nPrivateKey = {key}\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = 1.1.1.1:51820\nAllowedIPs = 0.0.0.0/0\n"}))
    st = e.store.snapshot(); u1 = st["upstreams"][-1]
    e.health = {"u1": {"state": "up", "healthy": True}}
    print(f"RESULT note [from] {case}: an exit that connects from {out_}: the address says {e.addr_state(out_)} after {len(range(40))} checks; seen by itself (curl --interface): {seen(out_)}; bind_ok {e.bind_ok(st, u1)}, bind_pending {e.bind_pending(st, u1)}; its clients go to: {e.resolve('up:u1', st)!r} (1 — the exit, 'direct' — its fallback, 'block'); mark {e.exit_mark(st, u1):#x}; a packet with this mark: {marked(k)}", flush=True)
    if case not in ("two", "multipath"):
        v = e.addr_rt().get("198.51.100.30") or {}
        res("198.51.100.30" in e._host_v4() or v.get("state") == "bad", True, f"{case}: a new incoming address is put on the server and judged", f"{v}")
    res(call(A1, 443), True, f"{case}: the own port of the main address, from the internet")
    if case in ("two", "multipath"):
        res(call(B2, 8443), True, f"{case}: the own port of the second provider's address, from the internet (amneziawg-go; known: no)")
    os._exit(0)


if __name__ == "__main__":
    if sys.argv[1:2] == ["in"]:
        inside(sys.argv[2])
    for c in sys.argv[1:] or ["plain", "onlink", "two"]:
        try:
            lay(c)
            r = subprocess.run(["ip", "netns", "exec", "s", sys.executable, os.path.abspath(__file__), "in", c], capture_output=True, text=True, timeout=400)
            print(r.stdout, "\n".join(x for x in r.stderr.splitlines()[-12:] if "WARN" not in x) if r.returncode else "", flush=True)
        except Exception as x:  # noqa: BLE001
            res("broke", "whole", c, str(x)[:300])
