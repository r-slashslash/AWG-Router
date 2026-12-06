"""Стенд части 4б этапа 2.2 (1.27.0): загрузка в режиме хоста — с какими правилами появились awg0 и awgw0.

Взгляд poll.py на 1 vCPU при загрузке читает таблицу программой nft (секунды со списком России) и застревал до 5,8 с — как
раз когда поднимались службы. Здесь иначе: номер поколения набора правил nftables (NFT_MSG_GETGEN по netlink, без запуска
программ) и интерфейсы (/sys/class/net) — раз в 5 мс; сменилось поколение — `nft -t list table ip awgr` и снова номер
поколения: тот же — значит, прочитанное — это таблица ИМЕННО этого поколения (with — с awgw0, without — без, none — таблицы
нет). Появился интерфейс — строка с поколением в этот миг; разбор сводит: у awgw0 в миг появления таблица with, у awg0 —
не none (иначе нарушение). Строки: время, событие.
    hobs.py <секунд>"""
import os
import socket
import struct
import subprocess
import sys
import time

END = time.time() + float(sys.argv[1])


def gen():
    """Номер поколения набора правил; None — узнать не вышло."""
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)          # NETLINK_NETFILTER
    except OSError:
        return None
    try:
        s.settimeout(1)
        s.bind((0, 0))
        # NFT_MSG_GETGEN (подсистема nf_tables — 10, сообщение 16), NLM_F_REQUEST; nfgenmsg: семейство 0
        s.send(struct.pack("=IHHII", 20, (10 << 8) | 16, 0x1, 1, 0) + struct.pack("=BBH", 0, 0, 0))
        data = s.recv(65536)
        off = 0
        while off + 16 <= len(data):
            ln, typ = struct.unpack_from("=IH", data, off)
            if typ == (10 << 8) | 15:                                      # NFT_MSG_NEWGEN
                a = off + 20
                while a + 4 <= off + ln:
                    alen, atype = struct.unpack_from("=HH", data, a)
                    if alen < 4:
                        break
                    if atype & 0x7FFF == 1:                                # NFTA_GEN_ID, u32 big-endian
                        return struct.unpack_from("!I", data, a + 4)[0]
                    a += (alen + 3) & ~3
                return None
            if typ == 2 or ln < 16:
                return None
            off += (ln + 3) & ~3
        return None
    except OSError:
        return None
    finally:
        s.close()


OUT = os.environ.get("HOBS_DIR", "/var/lib/awgr4b")


def table():
    try:
        p = subprocess.run(["nft", "-t", "list", "table", "ip", "awgr"], capture_output=True, text=True, timeout=30)
    except Exception:  # noqa: BLE001
        return "?"
    if p.returncode:
        return "none"
    if "awgw0" in p.stdout:
        return "with"
    try:                                       # таблица без awgw0: что в ней (строки с интерфейсами) — для разбора
        with open(f"{OUT}/hobs-without-{time.time():.0f}.txt", "w") as f:
            f.write("\n".join(ln for ln in p.stdout.splitlines() if "iifname" in ln or "oifname" in ln or "table" in ln
                               or "chain" in ln)[:20000])
    except OSError:
        pass
    return "without"


def say(s):
    print(f"{time.time():.3f} {s}", flush=True)


cls = {}            # поколение → with | without | none (прочитано и подтверждено тем же поколением после чтения)
seen = {"awg0": False, "awgw0": False}
last_gen = None
say(f"start gen={gen()}")
beat = 0.0
while time.time() < END:
    g = gen()
    if time.time() - beat >= 1:                # раз в секунду — что видит сам наблюдатель (None — поколение не прочиталось)
        beat = time.time()
        say(f"beat gen={g} awg0={os.path.isdir('/sys/class/net/awg0')} awgw0={os.path.isdir('/sys/class/net/awgw0')}")
    if g is not None and g != last_gen:
        say(f"gen {last_gen} -> {g}")
        last_gen = g
        if g not in cls:
            c = table()
            g2 = gen()
            if g2 == g:
                cls[g] = c
                say(f"gen {g} is {c}")
            else:
                say(f"gen {g} read as {c}, but the generation moved to {g2} - not counted")
    for i in seen:
        up = os.path.isdir(f"/sys/class/net/{i}")
        if up != seen[i]:
            seen[i] = up
            gi = gen()
            say(f"{i} {'UP' if up else 'GONE'} at gen={gi} table_of_that_gen={cls.get(gi, 'unknown-yet')}")
            if up and gi is not None and gi not in cls:
                c = table()
                if gen() == gi:
                    cls[gi] = c
                    say(f"gen {gi} is {c} (read right after {i} came up; the generation did not move)")
    time.sleep(0.005)
say("end")
