"""ВРЕМЕННЫЙ стенд проверки Ч, часть 3а (Н36): взгляд ядра на порт SOCKS5 раз в 0,02 с (сеть хоста: порт открывает панель).
- слушающие сокеты порта (inode — тот ли сокет, очередь приёма — сколько соединений ждут accept);
- принятые соединения с непрочитанными байтами (rx_queue > 0): сколько держались — «программа не читает»;
- полуоткрытые (SYN_RECV) дольше 0,5 с;
- счётчики ядра TcpExt (переполнение очереди, отброшенные SYN и ACK) — при изменении;
- программа входа (python3 -m app.socksinput): pid, процессор и состояние раз в секунду; давление на процессор (PSI).
Строки: <время> <вид> <поля>. Адресов нет (только порт той стороны).
    ssmp.py <порт> <секунд> <файл>"""
import os
import sys
import time

PORT, DUR, OUT = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
HEXP = f"{PORT:04X}"
KEYS = ("ListenOverflows", "ListenDrops", "TCPBacklogDrop", "TCPReqQFullDrop", "TCPReqQFullDoCookies", "TCPAbortOnData",
        "TCPTimeouts", "TCPSynRetrans", "TCPMinTTLDrop", "PAWSEstab", "TCPRcvQDrop", "TCPZeroWindowDrop")


def rows():
    out = []
    for fn in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(fn) as f:
                next(f)
                for ln in f:
                    p = ln.split()
                    if p[1].endswith(":" + HEXP):
                        tx, rx = p[4].split(":")
                        out.append((p[3], p[2].rsplit(":", 1)[1], int(tx, 16), int(rx, 16), p[9]))
        except (OSError, StopIteration):
            pass
    return out


def netstat():
    d = {}
    try:
        with open("/proc/net/netstat") as f:
            ls = f.read().splitlines()
        for i in range(0, len(ls) - 1, 2):
            h, v = ls[i].split(), ls[i + 1].split()
            if h[0] == "TcpExt:":
                d.update({k: int(x) for k, x in zip(h[1:], v[1:]) if k in KEYS})
    except (OSError, ValueError):
        pass
    return d


def prog():
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                if b"app.socksinput" in f.read():
                    return int(pid)
        except OSError:
            continue
    return None


def pstat(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            s = f.read()
        p = s[s.rindex(")") + 2:].split()
        return p[0], int(p[11]) + int(p[12])
    except (OSError, ValueError, IndexError):
        return None, None


def psi():
    try:
        with open("/proc/pressure/cpu") as f:
            return f.readline().split()[1]
    except (OSError, IndexError):
        return "-"


end = time.time() + DUR
with open(OUT, "a", buffering=1) as f:
    f.write(f"{time.time():.3f} START port={PORT}\n")
    last_l = None
    stuck, synr = {}, {}
    ns0 = netstat()
    t_ns = t_sec = 0.0
    pid, cpu0, states = None, None, {}
    nest = None
    while time.time() < end:
        now = time.time()
        rs = rows()
        lis = sorted((r[4], r[3], r[2]) for r in rs if r[0] == "0A")
        lkey = tuple((ino, q, mx) for ino, q, mx in lis)
        if lkey != last_l:
            f.write(f"{now:.3f} L " + (" ".join(f"ino={ino} q={q}" for ino, q, mx in lis) or "none") + "\n")
            last_l = lkey
        cur = {}
        cur_syn = set()
        n = 0
        for st, rport, tx, rx, ino in rs:
            if st == "01":
                n += 1
                if rx > 0:
                    cur[rport] = rx
            elif st == "03":
                cur_syn.add(rport)
        for rp, rx in cur.items():
            if rp not in stuck:
                stuck[rp] = [now, rx]
            else:
                stuck[rp][1] = max(stuck[rp][1], rx)
        for rp in [x for x in stuck if x not in cur]:
            t0, mx = stuck.pop(rp)
            if now - t0 > 0.15:
                f.write(f"{now:.3f} STUCK rport={int(rp, 16)} for={now - t0:.2f} max_rx={mx}\n")
        for rp in cur_syn:
            synr.setdefault(rp, now)
        for rp in [x for x in synr if x not in cur_syn]:
            t0 = synr.pop(rp)
            if now - t0 > 0.5:
                f.write(f"{now:.3f} SYNRECV rport={int(rp, 16)} for={now - t0:.2f}\n")
        if now - t_ns >= 0.2:
            t_ns = now
            ns = netstat()
            ch = {k: ns[k] - ns0.get(k, 0) for k in ns if ns[k] != ns0.get(k, 0)}
            if ch:
                f.write(f"{now:.3f} NS " + " ".join(f"{k}=+{v}" for k, v in sorted(ch.items())) + "\n")
                ns0 = ns
        st_, c = (None, None) if pid is None else pstat(pid)
        if st_ is not None:
            states[st_] = states.get(st_, 0) + 1
        if now - t_sec >= 1.0:
            t_sec = now
            np_ = prog()
            if np_ != pid:
                f.write(f"{now:.3f} PID {np_}\n")
                pid, cpu0 = np_, None
                st_, c = (None, None) if pid is None else pstat(pid)
            if c is not None:
                if cpu0 is not None:
                    f.write(f"{now:.3f} P cpu_ticks=+{c - cpu0} states={''.join(f'{k}{v}' for k, v in sorted(states.items()))} "
                            f"estab={n} psi={psi()}\n")
                cpu0 = c
            states = {}
        if nest != n and n == 0:
            nest = n
        time.sleep(0.02)
    f.write(f"{time.time():.3f} END\n")
