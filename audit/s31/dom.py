"""ВРЕМЕННЫЙ стенд этапа 3.1, часть 1: настоящая проверка правил по доменам и выхода SOCKS5 (tests/domains_socks_e2e.py) — с правилами
nftgen панели, посредником и очередью QUIC, но выход 1 — своя программа (own.py) вместо hev. Цепочка tproxy — своей таблицей после всех
подмен адреса (dstnat + 20): DNS на сервере, посредник и опубликованные порты Docker решают раньше (ct status dnat — мимо неё)."""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "tests"))
import domains_socks_e2e as d  # noqa: E402

M = d.nftgen.mark_for(1)
T = d.config.TABLE_BASE + 1


def start():
    ex = {"host": "172.21.0.2", "pport": 1080, "user": d.USER, "password": d.PW, "limiter": "fair"}
    cfg = os.path.join(d.TMP, "own.json")
    with open(cfg, "w") as f:       # 10502, 10503 — правила с ограничением скорости 0 и 1 (rule_limits): свой порт — свой предел
        json.dump({"exits": [{**ex, "port": 10501}, {**ex, "port": 10502, "rates": [0, 1250000]}, {**ex, "port": 10503, "rates": [0, 750000]}], "pipe": 1}, f)
    p = d.bg("amz", sys.executable, os.path.join(HERE, "own.py"), cfg, log="own")
    d.sh("amz", "ip", "rule", "add", "to", "10.8.1.0/24", "lookup", "main", "priority", str(d.config.RULE_PRIO_BASE - 1))
    d.sh("amz", "ip", "rule", "add", "fwmark", hex(M), "lookup", str(T), "priority", str(d.config.RULE_PRIO_BASE + 1))
    r = d.sh("amz", "ip", "route", "replace", "local", "default", "dev", "lo", "src", "172.20.0.1", "table", str(T))
    assert r.returncode == 0, r.stderr
    time.sleep(1)
    L = d.config.RULE_LIM_BASE
    tp = "meta l4proto {{ tcp, udp }} tproxy ip to 127.0.0.1:{} accept"
    d.nft("amz", "table inet awgr_ex\ndelete table inet awgr_ex\ntable inet awgr_ex {\n chain c_socks {\n  type filter hook prerouting priority dstnat + 20;\n"
          f"  meta mark != {M:#x} return\n  ct status dnat return\n"
          f"  ct label {L} {tp.format(10502)}\n  ct label {L + 1} {tp.format(10503)}\n  {tp.format(10501)}\n"
          "  meta l4proto tcp reject with tcp reset\n  counter reject with icmpx type admin-prohibited\n }\n}\n")
    return p


d.start_hev = start
d.shared_limit = lambda procs, pol: print("SKIP shared_limit: предел — в самой программе")
sys.exit(d.main())
