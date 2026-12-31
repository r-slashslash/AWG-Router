"""ВРЕМЕННЫЙ стенд проверки Ю, часть 2: что видно с первых секунд настоящей загрузки тестового VPS. Запускает служба awgr-yu-boot (до Docker и серверов).
Клиент с «Блокировать» (сеть ucli) спрашивает имена yuq*.awgr6.test у чужого адреса; запись на внешней карте — ушло ли такое имя прямо с сервера; раз в 0,3 с —
что поднято (сервер, таблица панели, программа DNS). Адреса не печатает.   rbwatch.py <сеть клиента> <адрес DNS> <карта> <папка журналов> <секунд>"""
import os
import socket
import subprocess
import sys
import threading
import time

NS, DNS, NIC, L, DUR = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], float(sys.argv[5])
END = time.time() + DUR
ASK = r"""
import os, random, socket, struct, sys, time
dns, end = sys.argv[1], float(sys.argv[2])
i = 0
while time.time() < end:
    i += 1
    n = f"yuq{i}x{random.randrange(10**6)}.awgr6.test"
    q = os.urandom(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0\0\1\0\1"
    t = time.time(); got = "-"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1.5); s.sendto(q, (dns, 53)); got = "rc%d" % (s.recvfrom(2048)[0][3] & 15)
    except OSError as e:
        got = "-" if isinstance(e, TimeoutError) else f"err{e.errno}"
    print(f"{t:.2f} {got} {time.time() - t:.2f}", flush=True)
    time.sleep(0.3)
"""


def sniff():
    """Карты в первые секунды загрузки ещё нет или она не поднята: слушать снова (первый прогон на этом терял запись)."""
    with open(f"{L}/yu-sniff.log", "a", buffering=1) as f:
        while time.time() < END:
            try:
                with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as s:
                    s.bind((NIC, 0))
                    s.settimeout(1)
                    f.write(f"{time.time():.2f} start\n")
                    while time.time() < END:
                        try:
                            p, a = s.recvfrom(2048)
                        except TimeoutError:
                            continue
                        if b"yuq" in p and a[2] == socket.PACKET_OUTGOING:
                            f.write(f"{time.time():.2f} out\n")
            except OSError:
                time.sleep(0.2)


def look():
    last = None
    with open(f"{L}/yu-state.log", "a", buffering=1) as f:
        while time.time() < END:
            tabs = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True).stdout
            pid = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-net"], capture_output=True, text=True).stdout.strip()
            if pid.isdigit() and int(pid):
                tabs += subprocess.run(["nsenter", "-t", pid, "-n", "nft", "list", "tables"], capture_output=True, text=True).stdout
            now = {"awg": os.path.exists("/sys/class/net/awg0") or subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "amnezia-awg2"], capture_output=True, text=True).stdout.strip() == "true",
                   "tables": sorted({x.split()[2] for x in tabs.splitlines() if "awgr" in x or "yu_" in x or "awg" in x}),
                   "dns": subprocess.run(["pgrep", "-f", "dnsproxy.py"], capture_output=True).returncode == 0,
                   "panel": subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "awg-router"], capture_output=True, text=True).stdout.strip() == "true"}
            if now != last:
                f.write(f"{time.time():.2f} {now}\n")
                last = now
            time.sleep(0.3)


with open(f"{L}/yu-ask.log", "a") as out:
    p = subprocess.Popen(["ip", "netns", "exec", NS, sys.executable, "-I", "-c", ASK, DNS, str(END)], stdout=out, stderr=subprocess.STDOUT)
    for t in (sniff, look):
        threading.Thread(target=t, daemon=True).start()
    p.wait()
