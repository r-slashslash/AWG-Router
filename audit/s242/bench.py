#!/usr/bin/env python3
"""Замер программ входа SOCKS5 (этап 2.4, часть 2). Запуск — от root внутри своего сетевого пространства
(петля с MTU 1500): сервер на своём ядре (--srv-cpu), клиенты и «интернет» — на других (на 1 vCPU — все на одном).

Строки итога: «RESULT {json}» — программа, сценарий, числа; процессор программы (её utime+stime за сценарий), занятость
её ядра (/proc/stat, с softirq), память (VmRSS, Pss).
"""
import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import progs  # noqa: E402

HZ = os.sysconf("SC_CLK_TCK")


def proc_cpu(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            p = f.read().rsplit(")", 1)[1].split()
        return (int(p[11]) + int(p[12])) / HZ
    except OSError:
        return None


def core_busy(cpu):
    with open("/proc/stat") as f:
        for ln in f:
            if ln.startswith(f"cpu{cpu} "):
                v = [int(x) for x in ln.split()[1:]]
                idle = v[3] + v[4]
                return sum(v) - idle, sum(v)
    return 0, 1


def mem(pid):
    out = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for ln in f:
                if ln.startswith(("VmRSS", "VmHWM")):
                    out[ln.split(":")[0]] = int(ln.split()[1])
        with open(f"/proc/{pid}/smaps_rollup") as f:
            for ln in f:
                if ln.startswith("Pss:"):
                    out["Pss"] = int(ln.split()[1])
    except OSError:
        pass
    return out


def kmem():
    d = {}
    with open("/proc/meminfo") as f:
        for ln in f:
            k, v = ln.split(":")
            d[k] = int(v.split()[0])
    return d["MemTotal"] - d["MemAvailable"]


def wait_port(host, port, secs=20):
    end = time.monotonic() + secs
    while time.monotonic() < end:
        try:
            socket.create_connection((host, port), 0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


class Bench:
    def __init__(self, a):
        self.a = a
        self.work = a.work
        os.makedirs(self.work, exist_ok=True)
        self.users = os.path.join(self.work, "users.json")
        self.sink = None
        self.prog = None
        self.name = None

    def result(self, scn, **kw):
        d = {"prog": self.name, "scn": scn, "host": self.a.host_tag}
        d.update(kw)
        print("RESULT " + json.dumps(d), flush=True)

    def mkusers(self, n):
        subprocess.run([sys.executable, os.path.join(HERE, "mkusers.py"), str(n), self.users, self.a.users_base],
                       check=True)

    def load(self, mode, *args, timeout=120):
        c = [sys.executable, os.path.join(HERE, "load.py"), mode, "--users", self.users, "--srv",
             f"127.0.0.1:{self.a.port}", "--dst", self.a.dst, "--cpus", self.a.cli_cpus] + [str(x) for x in args]
        if mode == "udp" and self.a.udp_src:
            c += ["--udp-src", self.a.udp_src]     # у каждого процесса UDP свой адрес клиента (127.0.1.<n>)
        r = subprocess.run(c, capture_output=True, text=True, timeout=timeout)
        try:
            return json.loads(r.stdout.strip().splitlines()[-1])
        except (IndexError, ValueError):
            return {"error": "no output", "stderr": r.stderr[-500:]}

    def start_sink(self):
        self.sink_report = os.path.join(self.work, "sink")
        self.sink = subprocess.Popen([sys.executable, os.path.join(HERE, "sink.py"), "--report", self.sink_report,
                                      "--workers", str(self.a.sink_workers), "--cpus", self.a.sink_cpus,
                                      "--addr", self.a.dst])
        wait_port(self.a.dst, 5003)

    def sink_reset(self):
        """Счётчики источников — заново (новый процесс приёмника)."""
        self.stop(self.sink)
        for f in os.listdir(self.work):
            if f.startswith("sink."):
                os.unlink(os.path.join(self.work, f))
        self.start_sink()

    def sink_read(self):
        self.sink.send_signal(signal.SIGUSR1)
        time.sleep(0.8)
        srcs, dns = {}, []
        for f in os.listdir(self.work):
            if f.startswith("sink.") and not f.endswith(".tmp"):
                with open(os.path.join(self.work, f)) as fh:
                    d = json.load(fh)
                for port, m in d["srcs"].items():
                    for ip, n in m.items():
                        srcs.setdefault(port, {})
                        srcs[port][ip] = srcs[port].get(ip, 0) + n
                dns += d["dns"]
        return srcs, dns

    @staticmethod
    def stop(p):
        if p is None or p.poll() is not None:
            return
        p.terminate()
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()

    def start_prog(self, name):
        a = self.a
        self.name = name
        nft = None
        if name in ("own", "own-copy"):
            cmd = progs.own_cmd(self.work, self.users, f"127.0.0.1:{a.port}", f"{a.dst}:53", copy=name == "own-copy")
        elif name == "own-musl":
            cmd = ["docker", "run", "--rm", "--name", "s242own", "--privileged", "--pid=host",
                   "-v", "/run/netns:/run/netns", "-v", f"{HERE}:{HERE}:ro", "-v", f"{self.work}:{self.work}",
                   "--cpuset-cpus", a.srv_cpu, a.image or a.musl_image, "nsenter", f"--net=/run/netns/{a.netns}"] + \
                progs.own_cmd(self.work, self.users, f"127.0.0.1:{a.port}", f"{a.dst}:53")
        elif name == "app":
            # программа входа панели (app/socksinput.py) так, как её запускает панель: файл настроек — build_config,
            # порт — сокеты listen_sockets через сокет управления (control, op listen); часть 6в
            self.app_conf()
            cmd = ["env", f"PYTHONPATH={a.src}", "python3", "-m", "app.socksinput", "--conf", self.app_path,
                   "--ctl", self.app_ctl, "--log", os.path.join(self.work, "app-in.log")]
        elif name == "app-user":
            # та же программа от nobody (у людей — свой пользователь без возможностей ядра): предел каналов ядра на
            # пользователя (pipe-user-pages-soft) действует; код — копией, читаемой всем
            src = os.path.join(self.work, "src")
            if not os.path.isdir(os.path.join(src, "app")):
                shutil.copytree(os.path.join(a.src, "app"), os.path.join(src, "app"))
                subprocess.run(["chmod", "-R", "a+rX", src], check=True)
            os.makedirs(self.user_dir, exist_ok=True)
            os.chmod(self.user_dir, 0o777)
            self.app_conf()
            cmd = ["runuser", "-u", "nobody", "--", "env", f"PYTHONPATH={src}", "python3", "-m", "app.socksinput",
                   "--conf", self.app_path, "--ctl", self.app_ctl, "--log", os.path.join(self.user_dir, "app-in.log")]
        elif name == "app-musl":
            # та же программа в образе панели (Python и musl образа — как у людей: контейнер awg-router-socks)
            self.app_conf()
            cmd = ["docker", "run", "--rm", "--name", "s242app", "--privileged", "--pid=host",
                   "-v", "/run/netns:/run/netns", "-v", f"{self.work}:{self.work}",
                   "--cpuset-cpus", a.srv_cpu, a.image, "nsenter", f"--net=/run/netns/{a.netns}",
                   "python3", "-m", "app.socksinput", "--conf", self.app_path, "--ctl", self.app_ctl,
                   "--log", os.path.join(self.work, "app-in.log")]
        elif name == "hev":
            cmd, nft = progs.hev_conf(self.work, self.users, "127.0.0.1", a.port, a.dst)
        elif name == "singbox":
            cmd = progs.sb_conf(self.work, self.users, "127.0.0.1", a.port, a.dst)
        else:
            raise SystemExit(f"unknown {name}")
        if nft:
            subprocess.run(["nft", "delete", "table", "ip", "s242hev"], capture_output=True)
            subprocess.run(["nft", "-f", nft], check=True)
        if name not in ("own-musl", "app-musl"):
            cmd = ["taskset", "-c", a.srv_cpu] + cmd
        logf = open(os.path.join(self.work, f"{name}.log"), "ab")
        t0 = time.monotonic()
        self.prog = subprocess.Popen(cmd, stdout=logf, stderr=logf)
        if name in ("app", "app-musl", "app-user"):
            self.app_listen(60)
        ok = wait_port("127.0.0.1", a.port, 60)
        self.start_secs = round(time.monotonic() - t0, 2)
        self.pid = self.prog.pid
        if name == "own-musl":
            self.pid = self.musl_pid(f"socksin.py --users {self.users}")
        elif name in ("app", "app-musl", "app-user"):
            self.pid = self.musl_pid(f"app.socksinput --conf {self.app_path}")
        if not ok:
            print(f"!! {name} did not start", flush=True)
        return ok

    # ----------------------------------------------------------------- программа входа панели (часть 6в)
    @property
    def user_dir(self):
        return os.path.join(self.work, "u")

    @property
    def app_path(self):
        return os.path.join(self.user_dir if self.name == "app-user" else self.work, "app-conf.json")

    @property
    def app_ctl(self):
        return os.path.join(self.user_dir if self.name == "app-user" else self.work, "app.ctl")

    def si(self):
        if self.a.src not in sys.path:
            sys.path.insert(0, self.a.src)
        from app import socksinput
        return socksinput

    def app_conf(self):
        """Файл настроек программы из файла пользователей стенда — как пишет панель (build_config с прежним файлом: соль
        прежних паролей остаётся)."""
        si = self.si()
        with open(self.users) as f:
            d = json.load(f)
        users = [{"login": u, "password": d["plain"][u], "addr": d["users"][u]["addr"]} for u in d["plain"]]
        try:
            with open(self.app_path) as f:
                old = json.load(f)
        except (OSError, ValueError):
            old = None
        cfg = si.build_config(users, self.a.subnet, dns=[self.a.dst], accept={"internet": True, "local": True},
                              old=old)
        si.write_config(self.app_path, cfg)
        if self.name == "app-user":
            os.chmod(self.app_path, 0o644)          # стенд: у людей файл 0640 с группой программы

    def app_listen(self, secs):
        """Порт программе — как панель: сокеты TCP и UDP (listen_sockets) через сокет управления; своих копий не держим."""
        si = self.si()
        end = time.monotonic() + secs
        while not os.path.exists(self.app_ctl) and time.monotonic() < end:
            time.sleep(0.05)
        socks = si.listen_sockets(self.a.port)
        try:
            for _ in range(100):
                try:
                    r = si.control(self.app_ctl, {"op": "listen"}, [x.fileno() for x in socks])
                    print(f"## app listen: {r}", flush=True)
                    return r
                except OSError:
                    time.sleep(0.1)
        finally:
            for x in socks:
                x.close()
        print("!! app: the control socket did not answer", flush=True)
        return None

    def app_reload(self):
        r = self.si().control(self.app_ctl, {"op": "reload"})
        print(f"## app reload: {r}", flush=True)
        return r

    def app_stats(self):
        """Счётчики программы (op stats): датаграммы UDP, связки, отказы — только числа."""
        try:
            st = self.si().control(self.app_ctl, {"op": "stats"})
        except (OSError, ValueError) as e:
            return {"error": repr(e)}
        return {k: v for k, v in st.items() if isinstance(v, int) and not isinstance(v, bool) and k != "pid"}

    def musl_pid(self, pattern):
        out = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True)
        pids = [int(x) for x in out.stdout.split()]
        for p in pids:
            try:
                with open(f"/proc/{p}/comm") as f:
                    if f.read().startswith("python3"):
                        return p
            except OSError:
                pass
        return self.prog.pid

    def stop_prog(self):
        if self.name == "own-musl":
            subprocess.run(["docker", "kill", "s242own"], capture_output=True)
        if self.name == "app-musl":
            subprocess.run(["docker", "kill", "s242app"], capture_output=True)
        if self.name in ("app", "app-musl", "app-user"):
            for f in (self.app_path, self.app_ctl):
                try:
                    os.unlink(f)
                except OSError:
                    pass
        self.stop(self.prog)
        if self.name == "hev":
            subprocess.run(["nft", "delete", "table", "ip", "s242hev"], capture_output=True)

    def measured(self, scn, fn):
        cpu0 = proc_cpu(self.pid)
        b0, t0c = core_busy(self.a.srv_cpu_n)
        w0 = time.monotonic()
        res = fn()
        w = time.monotonic() - w0
        cpu1 = proc_cpu(self.pid)
        b1, t1c = core_busy(self.a.srv_cpu_n)
        alive = self.prog.poll() is None
        cpu = round(cpu1 - cpu0, 2) if cpu0 is not None and cpu1 is not None else None
        res.update(cpu_s=cpu, cpu_pct=round(100 * cpu / w, 1) if cpu is not None else None,
                   core_pct=round(100 * (b1 - b0) / max(1, t1c - t0c), 1), wall_s=round(w, 1), alive=alive,
                   **mem(self.pid))
        if res.get("mbps") and cpu:
            res["cpu_s_per_gbit"] = round(cpu / (res["mbps"] * w / 1000), 3)
        self.result(scn, **res)
        return res

    def reload(self, n):
        """Пользователей стало n: файл заново и сигнал программе (у каждой — свой способ)."""
        self.mkusers_keep(n)
        if self.name in ("app", "app-musl", "app-user"):
            self.app_conf()
            self.app_reload()
        elif self.name in ("own", "own-copy", "own-musl"):
            os.kill(self.pid, signal.SIGHUP)
        elif self.name == "hev":
            progs.hev_auth_rewrite(self.work, self.users)
            os.kill(self.pid, signal.SIGUSR1)
        elif self.name == "singbox":
            progs.sb_conf(self.work, self.users, "127.0.0.1", self.a.port, self.a.dst)
            os.kill(self.pid, signal.SIGHUP)

    def mkusers_keep(self, n, drop=()):
        """Те же пароли у прежних пользователей, новые — до n, пользователи из drop — прочь."""
        with open(self.users) as f:
            d = json.load(f)
        if n > len(d["plain"]):
            tmp = self.users + ".more"
            subprocess.run([sys.executable, os.path.join(HERE, "mkusers.py"), str(n), tmp, self.a.users_base], check=True)
            with open(tmp) as f:
                m = json.load(f)
            for k in m["plain"]:
                if k not in d["plain"]:
                    d["plain"][k] = m["plain"][k]
                    d["users"][k] = m["users"][k]
        for k in drop:
            d["plain"].pop(k, None)
            d["users"].pop(k, None)
        with open(self.users + ".tmp", "w") as f:
            json.dump(d, f)
        os.replace(self.users + ".tmp", self.users)

    def run_prog(self, name):
        a = self.a
        S = a.secs
        self.mkusers(a.users)
        k0 = kmem()
        if not self.start_prog(name):
            self.result("start", ok=False)
            self.stop_prog()
            return
        time.sleep(2)
        self.result("idle", users=a.users, start_secs=self.start_secs, sys_used_kb=kmem() - k0, **mem(self.pid))
        if "speed" in a.parts:
            self.measured("up1", lambda: self.load("up", "--n", 1, "--secs", S))
            self.measured("down1", lambda: self.load("down", "--n", 1, "--secs", S))
            self.measured("up16", lambda: self.load("up", "--n", 16, "--secs", S))
            for r in a.rates:
                self.measured(f"rate{r:g}", lambda r=r: self.load("rate", "--mbps", r, "--secs", S))
            self.measured("udp1", lambda: self.load("udp", "--n", 1, "--secs", S))
            self.measured("udp8", lambda: self.load("udp", "--n", 8, "--secs", S))
            self.measured("cps", lambda: self.load("cps", "--n", a.cps_workers, "--secs", S))
        if "names" in a.parts:
            self.names_scn()
        if "bad" in a.parts:
            self.result("bad", **self.load("bad", "--n", 12, "--bad-src", "127.0.0.9"))
            # перебор с 127.0.0.9 не мешает остальным
            self.result("bad_others", **self.load("names", "--n", 1))
        if "mem" in a.parts:
            self.hold_scn()
        if "live" in a.parts:
            self.live_scn()
        if "assoc2" in a.parts:
            self.assoc2_scn()
        if "busy" in a.parts:
            self.busy_scn()
        if name in ("app", "app-musl", "app-user"):
            self.result("stats", **self.app_stats())
        self.result("end", alive=self.prog.poll() is None, **mem(self.pid))
        self.stop_prog()

    def hold_scn(self):
        a = self.a
        st = os.path.join(self.work, "hold.json")
        try:
            os.unlink(st)
        except FileNotFoundError:
            pass
        m0 = mem(self.pid)
        k0 = kmem()
        h = subprocess.Popen([sys.executable, os.path.join(HERE, "load.py"), "hold", "--users", self.users, "--srv",
                              f"127.0.0.1:{a.port}", "--dst", a.dst, "--n", str(a.users), "--status", st,
                              "--cpus", a.cli_cpus], stdout=subprocess.PIPE, text=True)
        end = time.monotonic() + 120
        while not os.path.exists(st) and time.monotonic() < end:
            time.sleep(0.2)
        time.sleep(2)
        m1 = mem(self.pid)
        k1 = kmem()
        held = json.load(open(st)) if os.path.exists(st) else {}
        h.terminate()
        out = h.communicate(timeout=60)[0]
        try:
            fin = json.loads(out.strip().splitlines()[-1])
        except (IndexError, ValueError):
            fin = {}
        rss_d = m1.get("VmRSS", 0) - m0.get("VmRSS", 0)
        n = max(1, held.get("held", 0))
        self.result("hold", held=held.get("held"), bad=held.get("bad"), alive_at_end=fin.get("alive_at_end"),
                    rss_before=m0.get("VmRSS"), rss_with=m1.get("VmRSS"), rss_per_conn_kb=round(rss_d / n, 2),
                    sys_per_conn_kb=round((k1 - k0) / n, 2), Pss_with=m1.get("Pss"))

    def live_scn(self):
        """Под живым соединением пользователя u1: +500 пользователей, затем удалить u2 (у него открыто соединение)."""
        a = self.a
        st = os.path.join(self.work, "hold2.json")
        try:
            os.unlink(st)
        except FileNotFoundError:
            pass
        h = subprocess.Popen([sys.executable, os.path.join(HERE, "load.py"), "hold", "--users", self.users, "--srv",
                              f"127.0.0.1:{a.port}", "--dst", a.dst, "--n", "1", "--user", "1", "--status", st,
                              "--cpus", a.cli_cpus], stdout=subprocess.PIPE, text=True)
        h3 = subprocess.Popen([sys.executable, os.path.join(HERE, "load.py"), "hold", "--users", self.users, "--srv",
                               f"127.0.0.1:{a.port}", "--dst", a.dst, "--n", "1", "--user", "2", "--status",
                               st + "3", "--cpus", a.cli_cpus], stdout=subprocess.PIPE, text=True)
        time.sleep(1.5)
        lv = subprocess.Popen([sys.executable, os.path.join(HERE, "load.py"), "live", "--users", self.users, "--srv",
                               f"127.0.0.1:{a.port}", "--dst", a.dst, "--secs", "12", "--cpus", a.cli_cpus],
                              stdout=subprocess.PIPE, text=True)
        time.sleep(3)
        self.reload(a.users + 500)
        time.sleep(1.5)
        add_ok = self.load("names", "--n", 1, "--user", 4)    # пользователи после добавления работают (u5: у u1 — живой поток;
        # своя связка UDP того же логина с того же адреса у программы панели — та же группа, Н17 — это сценарий assoc2)
        self.mkusers_keep(a.users + 500, drop=("u2",))
        if self.name == "hev":
            progs.hev_auth_rewrite(self.work, self.users)
            os.kill(self.pid, signal.SIGUSR1)
        elif self.name == "singbox":
            progs.sb_conf(self.work, self.users, "127.0.0.1", a.port, a.dst)
            os.kill(self.pid, signal.SIGHUP)
        elif self.name in ("app", "app-musl", "app-user"):
            self.app_conf()
            self.app_reload()
        else:
            os.kill(self.pid, signal.SIGHUP)
        out = lv.communicate(timeout=60)[0]
        try:
            live = json.loads(out.strip().splitlines()[-1])
        except (IndexError, ValueError):
            live = {"error": out[-300:]}
        for p in (h, h3):
            p.terminate()
        r2 = r3 = {}
        try:
            r2 = json.loads(h.communicate(timeout=30)[0].strip().splitlines()[-1])
            r3 = json.loads(h3.communicate(timeout=30)[0].strip().splitlines()[-1])
        except (IndexError, ValueError, subprocess.TimeoutExpired):
            pass
        # u1 — живой поток под сменами; u2 удалён (его соединение должно оборваться); u3 не трогали (должно жить)
        self.result("live", live_user=live, removed_u2_alive=r2.get("alive_at_end"),
                    kept_u3_alive=r3.get("alive_at_end"), added_users_work=add_ok.get("ok"),
                    alive=self.prog.poll() is None)

    def assoc2_scn(self):
        """Часть 6в: живой поток UDP пользователя u1 и три короткие связки того же логина с того же адреса (одна датаграмма,
        ответ, конец связки) — живой поток не должен замечать."""
        a = self.a
        lv = subprocess.Popen([sys.executable, os.path.join(HERE, "load.py"), "live", "--users", self.users, "--srv",
                               f"127.0.0.1:{a.port}", "--dst", a.dst, "--secs", "10", "--cpus", a.cli_cpus],
                              stdout=subprocess.PIPE, text=True)
        time.sleep(2)
        shot = self.load("udpshot", "--n", 3)
        out = lv.communicate(timeout=60)[0]
        try:
            live = json.loads(out.strip().splitlines()[-1])
        except (IndexError, ValueError):
            live = {"error": out[-300:]}
        self.result("assoc2", live_user=live, shots=shot)

    def busy_scn(self):
        """Часть 6в: под 1000 открытыми соединениями (у программы от не-root каналы ядра после предела pipe-user-pages-soft —
        маленькие) — скорость нового соединения и процессор при 200 Мбит/с."""
        a = self.a
        st = os.path.join(self.work, "hold-busy.json")
        try:
            os.unlink(st)
        except FileNotFoundError:
            pass
        h = subprocess.Popen([sys.executable, os.path.join(HERE, "load.py"), "hold", "--users", self.users, "--srv",
                              f"127.0.0.1:{a.port}", "--dst", a.dst, "--n", str(a.users), "--status", st,
                              "--cpus", a.cli_cpus], stdout=subprocess.PIPE, text=True)
        end = time.monotonic() + 120
        while not os.path.exists(st) and time.monotonic() < end:
            time.sleep(0.2)
        time.sleep(2)
        try:
            soft = int(open("/proc/sys/fs/pipe-user-pages-soft").read())
        except (OSError, ValueError):
            soft = None
        self.result("busy_held", held=(json.load(open(st)) if os.path.exists(st) else {}), pipe_user_pages_soft=soft)
        self.measured("busy_up1", lambda: self.load("up", "--n", 1, "--secs", a.secs))
        self.measured("busy_rate200", lambda: self.load("rate", "--mbps", 200, "--secs", a.secs))
        h.terminate()
        try:
            h.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            h.kill()

    def names_scn(self):
        self.sink_reset()
        r = self.load("names", "--n", 20)
        srcs, dns = self.sink_read()
        with open(self.users) as f:
            d = json.load(f)
        want = {d["users"][f"u{i + 1}"]["addr"]: f"n{i}.test" for i in range(20)}
        good = sum(1 for ip, name, qt in dns if want.get(ip) == name)
        names_from = sorted({ip for ip, name, qt in dns if name.startswith("n") and name.endswith(".test")})[:5]
        tcp_srcs = srcs.get("5003", {})
        self.result("names", **r, dns_from_user_addr=good, dns_queries=len(dns), dns_src_sample=names_from,
                    tcp_distinct_src=len(tcp_srcs), tcp_src_sample=sorted(tcp_srcs)[:3])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--progs", default="own,own-copy,hev,singbox")
    p.add_argument("--parts", default="speed,mem,live,names,bad,assoc2,busy")
    p.add_argument("--work", default="/tmp/s242")
    p.add_argument("--port", type=int, default=1080)
    p.add_argument("--users", type=int, default=1000)
    p.add_argument("--secs", type=float, default=8)
    p.add_argument("--rates", default="50,200")
    p.add_argument("--srv-cpu", default="0")
    p.add_argument("--cli-cpus", default="")
    p.add_argument("--sink-cpus", default="")
    p.add_argument("--sink-workers", type=int, default=2)
    p.add_argument("--cps-workers", type=int, default=4)
    p.add_argument("--host-tag", default="")
    p.add_argument("--netns", default="s242")
    p.add_argument("--musl-image", default="")
    # часть 6в: адреса стенда не на петле (программа панели петлю назначением не пускает — DENY_ALWAYS), пользователи —
    # подсеть с маршрутом local (как у входа панели), программа панели и её образ
    p.add_argument("--dst", default="127.0.0.2")
    p.add_argument("--users-base", default="127.0.3")
    p.add_argument("--subnet", default=None)
    p.add_argument("--udp-src", default="")
    p.add_argument("--src", default=os.path.dirname(os.path.dirname(HERE)))
    p.add_argument("--image", default="")
    a = p.parse_args()
    a.rates = [float(x) for x in a.rates.split(",") if x]
    a.parts = set(a.parts.split(","))
    a.srv_cpu_n = int(a.srv_cpu.split(",")[0])
    b = Bench(a)
    b.mkusers(a.users)
    b.start_sink()
    try:
        for name in a.progs.split(","):
            if name in ("own-musl", "app-musl") and not (b.a.image or b.a.musl_image):
                print(f"!! {name}: no image", flush=True)
                continue
            if name in ("hev", "singbox") and not shutil.which({"hev": "hev-socks5-server"}.get(name, "sing-box")):
                print(f"!! {name} missing", flush=True)
                continue
            try:
                b.run_prog(name)
            except Exception as e:     # noqa: BLE001 — стенд идёт дальше
                b.result("crash", error=repr(e))
                b.stop_prog()
            b.sink_reset()
    finally:
        Bench.stop(b.sink)


if __name__ == "__main__":
    main()
