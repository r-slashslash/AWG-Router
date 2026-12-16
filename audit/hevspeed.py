"""ВРЕМЕННЫЙ стенд решений Ч, часть 2 (Ч6.07): скорость выхода SOCKS5 под пределом у разных сборок hev при разной дороге до клиента и
до прокси. Обвязка — tests/domains_socks_e2e.py. hevspeed.py <папка сборок>: в ней <сборка>/hev-socks5-tunnel."""
import os, statistics, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))
import domains_socks_e2e as d  # noqa: E402
from app import shaping, socks  # noqa: E402

ROOT, RUNS = sys.argv[1], int(os.environ.get("RUNS", "5"))
VARS = os.environ.get("VARS", "old new nodelay v221").split()
ROADS = {k: v for k, v in {k: tuple(float(x) for x in k.split("/")) for k in os.environ.get("ROADS", "0/0").split()}.items() if k in os.environ.get("ROADS", k).split()}       # туда-обратно, мс: клиент — сервер / сервер — прокси


def netem(ns, dev, ms):
    d.sh(ns, "tc", "qdisc", "del", "dev", dev, "root")
    if ms:
        p = d.sh(ns, "tc", "qdisc", "add", "dev", dev, "root", "netem", "delay", f"{ms / 2}ms", "limit", "20000")
        assert p.returncode == 0, p.stderr


def cap(mbit):
    d.sh("amz", "tc", "qdisc", "del", "dev", "awgr1", "ingress")
    d.sh("amz", "ip", "link", "del", "awgq1")
    if not mbit:
        return
    d.sh("amz", "ip", "link", "add", "awgq1", "type", "ifb")
    d.sh("amz", "ip", "link", "set", "awgq1", "up")
    for cmds in (shaping.cap_tree("awgq1", mbit), shaping.redirect("awgr1", "awgq1")):
        path = os.path.join(d.TMP, "cap.batch")
        open(path, "w").write("\n".join(cmds) + "\n")
        p = d.sh("amz", "tc", "-batch", path)
        assert p.returncode == 0, p.stderr


procs = d.setup()
try:
    for rnd in range(2):
        for v in (VARS if rnd % 2 == 0 else VARS[::-1]):
            socks.HEV = f"{ROOT}/{v}/hev-socks5-tunnel"
            d.sh("amz", "ip", "rule", "del", "priority", str(d.config.RULE_PRIO_BASE + 1))
            h = d.start_hev()
            d.rules({"rules": [], "default": 1}, sniff=False)
            for road, (c, p, *site) in ROADS.items():
                for ns, dev, ms in (("cli", "c0", c), ("amz", "awg0", c), ("prx", "p0", p), ("inet", "i1", p), ("prx", "lo", site[0] if site else 0)):
                    netem(ns, dev, ms)
                fb = d.sh("cli", sys.executable, "-c", d.CLIENT_FIRST, "8.8.8.8", timeout=40).stdout.strip()
                for lim, secs in ((5, 20.0), (10, 20.0), (20, 8.0)):
                    cap(lim)
                    got = [d.speed("8.8.4.4", 5001, "-", secs=secs) for _ in range(RUNS)]
                    print(f"RESULT {v} road {road} cap {lim}, {secs:.0f} s: median {statistics.median(got):.1f} min {min(got):.1f} all {got}; first byte {fb} ms", flush=True)
                cap(0)
            h.terminate(); h.wait(5); time.sleep(1)
finally:
    for p in procs.values():
        p.kill()
