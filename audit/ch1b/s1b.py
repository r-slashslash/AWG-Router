"""Проверка Ч, часть 1б — сценарии режима хоста на обвязке tests/host_e2e.py (he.py зовёт main после подключения клиентов).

Свой «интернет»: D1 — первый из «Серверов DNS» (*.q.test и сигнал Firefox → 198.51.100.80), D2 — DNS, вписанный в устройство
(*.q.test и сигнал → 198.51.100.82). «По умолчанию» у клиентов — через выход: запрос к D1 не с адреса выхода (счётчик d1d), пока
панель работает, — имена мимо выхода. Пробы dq.py (новый сокет и один сокет), поток UDP раз в 2 мс одним сокетом к S_EXIT:7
(правило «через выход») и SYN к S_BLOCK — в сети клиента AmneziaWG. Строки итога — «RESULT …».

A (1б.01, 1б.15, 1б.21, 1б.23): остановка с «Вернуть всё напрямую» и запуск панели под пробами, по окнам;
B (1б.16): таблица «DNS без панели» поставлена при работающей панели — кто отвечает, кто её снимает;
C (1б.16, путь 1): гонка службы сервера и прохода панели — сколько раз таблица остаётся при правилах панели;
D (1б.23): сколько идёт остановка с «Вернуть всё напрямую» — под проходом и под нагрузкой процессора, по частям."""
import base64
import json
import os
import random
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
D1, D2 = "198.51.100.61", "198.51.100.62"
LOGS = os.environ.get("CH1B_LOGS", "/tmp/ch1b")
H = None                        # модуль he.py (обвязка host_e2e)


def res(text):
    print("RESULT " + text, flush=True)


def counters() -> dict:
    p = H.nx(H.SITE_NS, "nft", "-j", "list", "counters", "table", "inet", "ch1b", check=False)
    out = {}
    try:
        for x in json.loads(p.stdout or "{}").get("nftables", []):
            c = x.get("counter")
            if c:
                out[c["name"]] = c["packets"]
    except ValueError:
        pass
    return out


def delta(a: dict, b: dict) -> str:
    return " ".join(f"{k}={b.get(k, 0) - a.get(k, 0)}" for k in ("d1x", "d1d", "d2", "exx", "exd", "blk"))


def site_extra() -> list:
    for a in (D1, D2):
        H.nx(H.SITE_NS, "ip", "addr", "add", f"{a}/32", "dev", "awgrhs1", check=False)
    srv = os.path.join(H.ROOT, "tests", "e2e_servers.py")
    procs = [subprocess.Popen(["ip", "netns", "exec", H.SITE_NS, sys.executable, srv, "dns", ip, f"*.q.test={ans}",
                               f"{H.CANARY}={ans}"]) for ip, ans in ((D1, H.S_DIRECT), (D2, H.S_EXIT))]
    H.nx(H.SITE_NS, "nft", "-f", "-", input=f"""table inet ch1b {{
  counter d1x {{}}
  counter d1d {{}}
  counter d2 {{}}
  counter exx {{}}
  counter exd {{}}
  counter blk {{}}
  chain p {{
    type filter hook prerouting priority -301; policy accept;
    ip daddr {D1} udp dport 53 ip saddr {H.EXIT_OUT} counter name "d1x"
    ip daddr {D1} udp dport 53 ip saddr != {H.EXIT_OUT} counter name "d1d"
    ip daddr {D2} udp dport 53 counter name "d2"
    ip daddr {H.S_EXIT} ip saddr {H.EXIT_OUT} counter name "exx"
    ip daddr {H.S_EXIT} ip saddr != {H.EXIT_OUT} counter name "exd"
    ip daddr {H.S_BLOCK} counter name "blk"
  }}
}}
""")
    time.sleep(1)
    return procs


def start(ns, *args) -> subprocess.Popen:
    return subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, *args])


def rows(log: str):
    out = []
    try:
        with open(log) as f:
            for ln in f:
                p = ln.split()
                if len(p) == 5 and p[1] in ("fresh", "one"):
                    d = {}
                    for x in p[2:]:
                        k, v = x.split("=", 1)
                        a, ms = v.split("/")
                        d[k] = (a, int(ms))
                    out.append((float(p[0]), d))
    except OSError:
        pass
    return out


def window(log: str, t0: float, t1: float, label: str) -> None:
    rs = [(t, d) for t, d in rows(log) if t0 <= t < t1]
    if not rs:
        res(f"{label}: no probes")
        return
    summ = {}
    for k in ("srv", "can", "dev"):
        c = {}
        for _, d in rs:
            c[d[k][0]] = c.get(d[k][0], 0) + 1
        summ[k] = ",".join(f"{a}:{n}" for a, n in sorted(c.items()))
    gap, start, first_ok = 0.0, None, None
    for t, d in rs:
        if d["srv"][0] != "D":
            start = t if start is None else start
        else:
            first_ok = first_ok if first_ok is not None else t - t0
            if start is not None:
                gap, start = max(gap, t - start), None
    if start is not None:
        gap = max(gap, rs[-1][0] - start)
    slow = max((d["srv"][1] for _, d in rs), default=-1)
    res(f"{label}: n={len(rs)} srv[{summ['srv']}] can[{summ['can']}] dev[{summ['dev']}] srv_gap={gap:.1f}s "
        f"srv_first_ok=+{first_ok if first_ok is None else round(first_ok, 1)}s srv_max_ms={slow}")


def flows(log: str, t0: float, t1: float, label: str) -> None:
    sent = got = syn_ok = 0
    frm = {}
    oks = []
    try:
        with open(log) as f:
            for ln in f:
                p = ln.split()
                if len(p) < 3:
                    continue
                t = float(p[0])
                if not t0 <= t < t1:
                    continue
                if p[1] == "U":
                    kv = dict(x.split("=", 1) for x in p[2:])
                    sent += int(kv["sent"])
                    got += int(kv["got"])
                    for x in filter(None, kv["from"].split(",")):
                        a, n = x.rsplit(":", 1)
                        frm[a] = frm.get(a, 0) + int(n)
                elif p[1] == "S" and p[2] == "ok":
                    syn_ok += 1
                    oks.append(t)
    except OSError:
        pass
    res(f"{label}: udp sent={sent} echoed={got} from={frm} syn_to_block_ok={syn_ok}"
        + (f" last_syn_ok=+{oks[-1] - t0:.1f}s" if oks else ""))


class Watch:
    """Раз в 20 мс: стоят ли таблица панели (ip awgr) и «DNS без панели» (inet awgr_away)."""

    def __init__(self):
        self.rows, self.stop = [], threading.Event()
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        while not self.stop.is_set():
            p = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True)
            self.rows.append((time.time(), "table ip awgr" in p.stdout, "table inet awgr_away" in p.stdout))
            time.sleep(0.02)

    def done(self, t0: float, label: str) -> None:
        self.stop.set()
        self.th.join()
        gone = next((t - t0 for t, a, _ in self.rows if t >= t0 and not a), None)
        away = next((t - t0 for t, _, w in self.rows if t >= t0 and w), None)
        both = sum(1 for t, a, w in self.rows if t >= t0 and a and w)
        res(f"{label}: panel table gone at +{gone if gone is None else round(gone, 2)}s, away table at "
            f"+{away if away is None else round(away, 2)}s, polls with both={both}")


def timed(e, t0: float, parts: dict) -> None:
    """Части остановки — время начала и длительность (обёртки на экземпляре)."""
    for name in ("_stop_all", "_stop_sni", "_stop_dns", "_clear_shaping", "_drop_hold", "_away_host_on", "_input_rule"):
        orig = getattr(e, name, None)
        if orig is None:
            continue

        def wrap(*a, _o=orig, _n=name, **kw):
            s = time.time()
            try:
                return _o(*a, **kw)
            finally:
                parts.setdefault(_n, []).append((round(s - t0, 2), round(time.time() - s, 2)))
        setattr(e, name, wrap)


def shutdown_timed(e, label: str, before=None) -> float:
    parts: dict = {}
    w = Watch()
    t0 = time.time()
    timed(e, t0, parts)
    if before:
        before()
    e.shutdown()
    dur = time.time() - t0
    time.sleep(1.0)
    w.done(t0, label)
    res(f"{label}: shutdown took {dur:.2f}s; parts (start, seconds): " + "; ".join(f"{k}={v}" for k, v in parts.items()))
    return dur


def configs(eng, wpk, apk) -> None:
    for who, pk in (("AmneziaWG", apk), ("WireGuard", wpk)):
        cc = eng.srv.client_config(pk)
        line = [x for x in cc["conf"].splitlines() if x.startswith("DNS")]
        link = cc.get("link") or ""
        d12 = ""
        if link.startswith("vpn://"):
            try:
                import zlib
                raw = base64.urlsafe_b64decode(link[6:] + "=" * (-len(link[6:]) % 4))
                txt = zlib.decompress(raw[4:]).decode(errors="replace")
                j = json.loads(txt)
                d12 = f"dns1={j.get('dns1')} dns2={j.get('dns2')}"
            except Exception as ex:  # noqa: BLE001
                d12 = f"vpn:// not read ({type(ex).__name__})"
        res(f"1b.07 config {who}: {line} {d12}")


def main(h, eng, st, passes, wpk, apk, wip, aip, procs) -> None:
    global H
    H = h
    os.makedirs(LOGS, exist_ok=True)
    procs += site_extra()

    def prep(s):
        s["settings"].update({"panel_dns": True, "panel_dns_enc": "plain", "client_dns": [D1], "on_stop": "restore"})
        s["routing"]["default"] = "up:ue2e"
    st.mutate(prep)
    passes(4)
    aaddr, waddr = H.awg_addr(eng), H.wg_addr()
    res(f"setup: awg addr {aaddr}, wg addr {waddr}, kernel {os.uname().release}, cpus {os.cpu_count()}")
    configs(eng, wpk, apk)
    for who, ns, a in (("awg", H.AC_NS, aaddr), ("wg", H.WC_NS, waddr)):
        got = H.wait_probe(ns, lambda g: g == f"DNS rcode=0 {H.S_DIRECT}", "dns", a, "first.q.test", secs=30)
        res(f"setup {who}: first name via the server: {got}")
    c0 = counters()
    for who, ns in (("awg", H.AC_NS), ("wg", H.WC_NS)):
        got = H.probe(ns, "dns", D2, "dev.q.test")
        res(f"setup {who}: device DNS D2 with the panel: {got} (program answers {H.S_DIRECT}, D2 itself {H.S_EXIT})")
    res(f"setup counters: {delta(c0, counters())}")
    only = [x for x in os.environ.get("CH1B_ONLY", "").split(",") if x]
    if only:
        eng = round2(eng, st, passes, aaddr, waddr, only)
        st.mutate(lambda s: s["settings"].pop("on_stop", None))
        passes(2, e=eng)
        return

    # ---------------------------------------------------------------- A: остановка и запуск под пробами
    L = {k: os.path.join(LOGS, f"{k}.log") for k in ("awg-fresh", "awg-one", "wg-fresh", "wg-one", "flow-udp", "flow-syn")}
    for p in L.values():
        open(p, "w").close()
    t_pre, m_pre = time.time(), counters()
    dq = os.path.join(HERE, "dq.py")
    fl = os.path.join(HERE, "flow.py")
    run = [start(H.AC_NS, dq, "fresh", aaddr, D2, "0.1", "150", L["awg-fresh"]),
           start(H.AC_NS, dq, "one", aaddr, D2, "0.2", "150", L["awg-one"]),
           start(H.WC_NS, dq, "fresh", waddr, D2, "0.1", "150", L["wg-fresh"]),
           start(H.WC_NS, dq, "one", waddr, D2, "0.2", "150", L["wg-one"]),
           start(H.AC_NS, fl, "udp", H.S_EXIT, "7", "150", L["flow-udp"]),
           start(H.AC_NS, fl, "syn", H.S_BLOCK, "8080", "150", L["flow-syn"])]
    time.sleep(10)
    t_base, m_base = t_pre + 1, counters()
    t_sd = time.time()
    shutdown_timed(eng, "1b.23 A host shutdown, idle")
    time.sleep(25)
    t_up, m_away = time.time(), counters()
    eng3 = H.Engine(st)
    passes(4, e=eng3)
    t_up_end = time.time()
    res(f"A: panel started, 4 passes took {t_up_end - t_up:.1f}s")
    time.sleep(30)
    t_b1, m_b1 = time.time(), counters()
    time.sleep(30)
    t_b2, m_b2 = time.time(), counters()
    for p in run:
        p.wait(timeout=120)
    for tag in ("awg-fresh", "awg-one", "wg-fresh", "wg-one"):
        window(L[tag], t_base, t_sd, f"A {tag} panel running")
        window(L[tag], t_sd, t_up, f"A {tag} stopped with Send everything direct")
        window(L[tag], t_up, t_b1, f"A {tag} panel back, first 30 s")
        window(L[tag], t_b1, t_b2, f"A {tag} panel back, 30-60 s")
    for lab, a, b in (("panel running", t_base, t_sd), ("stopped", t_sd, t_up), ("back 0-30 s", t_up, t_b1),
                      ("back 30-60 s", t_b1, t_b2)):
        flows(L["flow-udp"], a, b, f"A flow {lab}")
        flows(L["flow-syn"], a, b, f"A syn {lab}")
    res(f"A site counters panel running: {delta(m_pre, m_base)}")
    res(f"A site counters stopped (+ the shutdown): {delta(m_base, m_away)}")
    res(f"A site counters back 0-30 s: {delta(m_away, m_b1)}")
    res(f"A site counters back 30-60 s: {delta(m_b1, m_b2)}")
    # тот же клиент с одним сокетом после паузы 35 с — новая запись conntrack
    time.sleep(35)
    for tag, ns, a in (("awg-one2", H.AC_NS, aaddr),):
        L[tag] = os.path.join(LOGS, f"{tag}.log")
        t5, m5 = time.time(), counters()
        start(ns, dq, "one", a, D2, "0.2", "12", L[tag]).wait(timeout=60)
        window(L[tag], t5, time.time(), f"A {tag} new single socket after 35 s quiet")
        res(f"A site counters {tag}: {delta(m5, counters())}")

    # ---------------------------------------------------------------- B: таблица оставлена при правилах панели
    text = eng3._away_host_text(eng3.target, st.snapshot())
    res(f"B away text from the code: {' | '.join(x.strip() for x in (text or '').splitlines() if 'dnat' in x)}")
    H.sh("nft", "-f", "-", input=text)
    L["B"] = os.path.join(LOGS, "B.log")
    tb, mb = time.time(), counters()
    start(H.AC_NS, dq, "fresh", aaddr, D2, "0.2", "10", L["B"]).wait(timeout=60)
    window(L["B"], tb, time.time(), "1b.16 B panel rules + away table left (AmneziaWG client)")
    res(f"1b.16 B site counters (d1d = to the first DNS server not through the exit): {delta(mb, counters())}")
    passes(3, e=eng3)
    left = "table inet awgr_away" in H.sh("nft", "list", "tables").stdout
    res(f"1b.16 B after 3 passes with the same rules the table is {'STILL THERE' if left else 'gone'}")
    st.mutate(lambda s: s["routing"]["rules"].append({"id": "r_tmp", "lists": ["lexit"], "outbound": "direct",
                                                      "enabled": False, "comment": "ch1b"}))
    st.mutate(lambda s: s["routing"]["rules"].__setitem__(-1, dict(s["routing"]["rules"][-1], enabled=True)))
    passes(2, e=eng3)
    left = "table inet awgr_away" in H.sh("nft", "list", "tables").stdout
    res(f"1b.16 B after a change of the rules the table is {'STILL THERE' if left else 'gone'}")
    st.mutate(lambda s: s["routing"].__setitem__("rules", [r for r in s["routing"]["rules"] if r["id"] != "r_tmp"]))
    passes(2, e=eng3)
    H.sh("nft", "delete", "table", "inet", "awgr_away", check=False)

    # ---------------------------------------------------------------- C: гонка службы и прохода
    hits, tries = 0, int(os.environ.get("CH1B_RACE", "30"))
    for i in range(tries):
        H.sh("nft", "delete", "table", "ip", H.config.NFT_TABLE, check=False)
        th = threading.Thread(target=lambda: H.sh("systemctl", "restart", "awg-quick@awg0", check=False, timeout=60))
        th.start()
        time.sleep(random.uniform(0, 2.0))
        try:
            eng3.reconcile()
        except Exception as ex:  # noqa: BLE001
            res(f"1b.16 C try {i}: pass failed {ex!r}")
        th.join()
        tabs = H.sh("nft", "list", "tables").stdout
        if "table inet awgr_away" in tabs and "table ip awgr" in tabs:
            hits += 1
            H.sh("nft", "delete", "table", "inet", "awgr_away", check=False)
    res(f"1b.16 C race service start vs panel pass: away table left with the panel's rules {hits} of {tries}")
    passes(3, e=eng3)

    # ---------------------------------------------------------------- D: время остановки
    def busy_pass():
        H.sh("nft", "delete", "table", "ip", H.config.NFT_TABLE, check=False)    # проход применит набор целиком
        th = threading.Thread(target=eng3.reconcile)
        th.start()
        time.sleep(0.05)
    shutdown_timed(eng3, "1b.23 D host shutdown during a pass", before=busy_pass)
    eng5 = H.Engine(st)
    passes(4, e=eng5)
    n = (os.cpu_count() or 2) * 2
    stress = [subprocess.Popen([sys.executable, "-c", "while True: pass"]) for _ in range(n)]
    try:
        time.sleep(2)
        shutdown_timed(eng5, f"1b.23 D host shutdown under CPU load ({n} busy processes)")
    finally:
        for p in stress:
            p.kill()
    eng6 = H.Engine(st)
    passes(4, e=eng6)
    st.mutate(lambda s: s["settings"].pop("on_stop", None))
    passes(2, e=eng6)
    left = H.sh("sh", "-c", "find /etc/amnezia /opt/awgr-host-e2e -name 'awgr-away-*' 2>/dev/null; nft list tables").stdout
    res(f"end: away files and tables after Keep: {' '.join(x for x in left.split() if 'away' in x) or 'none'}")


# ==================================================================== круг 2 (CH1B_ONLY=A2,C2)
def phase_a2(eng, st, passes, aaddr, waddr, engine_back, cnt=None, label="A2", nss=None, d2=None):
    """1б.15, обратная сторона: сокет, открытый, пока панели нет («Вернуть всё напрямую»), — после её запуска. Гипотеза
    (песочница p16.py, случай D): запись conntrack держит перенаправление первому серверу (и прямой путь к вписанному) —
    программа, выход и перехват мимо, пока клиент шлёт."""
    cnt = cnt or counters
    ans, wns = nss or (H.AC_NS, H.WC_NS)
    d2 = d2 or D2
    L = {k: os.path.join(LOGS, f"{label.lower()}-{k}.log") for k in ("awg-one", "wg-one", "awg-fresh")}
    for p in L.values():
        open(p, "w").close()
    dq = os.path.join(HERE, "dq.py")
    eng.shutdown()
    time.sleep(3)
    t_s, m_s = time.time(), cnt()
    run = [start(ans, dq, "one", aaddr, d2, "0.2", "75", L["awg-one"]),
           start(wns, dq, "one", waddr, d2, "0.2", "75", L["wg-one"]),
           start(ans, dq, "fresh", aaddr, d2, "0.2", "75", L["awg-fresh"])]
    time.sleep(12)
    t_up, m_up = time.time(), cnt()
    eng2 = engine_back()
    t_ok = time.time()
    res(f"A2: panel back, passes took {t_ok - t_up:.1f}s")
    time.sleep(20)
    t1, m1 = time.time(), cnt()
    time.sleep(25)
    t2, m2 = time.time(), cnt()
    for p in run:
        p.wait(timeout=120)
    for tag in L:
        window(L[tag], t_s, t_up, f"{label} {tag} socket opened while the panel is away")
        window(L[tag], t_ok, t1, f"{label} {tag} same socket, panel back 0-20 s")
        window(L[tag], t1, t2, f"{label} {tag} same socket, panel back 20-45 s")
    if cnt is counters:
        res(f"{label} site counters away: {delta(m_s, m_up)}")
        res(f"{label} site counters panel back 0-20 s: {delta(m_up, m1)}")
        res(f"{label} site counters panel back 20-45 s: {delta(m1, m2)}")
    return eng2


def phase_c2(eng, tries):
    """1б.16, путь 1: служба сервера против прохода панели — с записью событий nft (nft monitor) и журналом службы."""
    hits = 0
    for i in range(tries):
        H.sh("nft", "delete", "table", "ip", H.config.NFT_TABLE, check=False)
        H.sh("nft", "delete", "table", "inet", "awgr_away", check=False)
        ev = []
        mon = subprocess.Popen(["nft", "monitor", "tables"], stdout=subprocess.PIPE, text=True)
        rd = threading.Thread(target=lambda: [ev.append((time.time(), ln.strip())) for ln in mon.stdout], daemon=True)
        rd.start()
        time.sleep(0.2)
        t0 = time.time()
        th = threading.Thread(target=lambda: H.sh("systemctl", "restart", "awg-quick@awg0", check=False, timeout=60))
        th.start()
        time.sleep(random.uniform(0, 2.0))
        tp = time.time()
        e = eng if i % 2 == 0 else H.Engine(eng.store)       # нечётные — «панель только что запустилась»
        try:
            e.reconcile()
        except Exception as ex:  # noqa: BLE001
            res(f"C2 try {i}: pass failed {ex!r}")
        tp2 = time.time()
        th.join()
        time.sleep(0.5)
        mon.terminate()
        tabs = H.sh("nft", "list", "tables").stdout
        if "table inet awgr_away" in tabs and "table ip awgr" in tabs:
            hits += 1
            res(f"C2 hit {i} ({'running engine' if e is eng else 'new engine'}): pass +{tp - t0:.3f}..+{tp2 - t0:.3f}s; "
                "nft events: " + "; ".join(f"+{t - t0:.3f} {ln}" for t, ln in ev))
            j = H.sh("journalctl", "-u", "awg-quick@awg0", "-o", "short-unix", "--since", f"@{int(t0) - 1}", "--no-pager",
                     check=False).stdout
            res(f"C2 hit {i} service journal: " + " | ".join(
                f"+{float(x.split()[0]) - t0:.3f} {' '.join(x.split()[2:])[:120]}" for x in j.splitlines()
                if x[:1].isdigit()))
            H.sh("nft", "delete", "table", "inet", "awgr_away", check=False)
    res(f"1b.16 C2 race service start vs panel pass (with nft events): away table left with the panel's rules {hits} of "
        f"{tries}")


def round2(eng, st, passes, aaddr, waddr, only):
    if "A2" in only:
        def back():
            e2 = H.Engine(st)
            passes(4, e=e2)
            return e2
        eng = phase_a2(eng, st, passes, aaddr, waddr, back)
    if "C2" in only:
        phase_c2(eng, int(os.environ.get("CH1B_RACE", "40")))
    return eng
