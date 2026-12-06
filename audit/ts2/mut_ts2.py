#!/usr/bin/env python3
"""Проверка Ц, часть 2 — поломки защит режима хоста с двумя серверами (юнит-тесты). Каждая поломка — в своей копии
репозитория без .git; должны покраснеть тесты 1.27.0 (`tests/test_v127_*.py`); не покраснели — то же на всех тестах (MUT_ALL=1).
Запуск: python3 -I mut_ts2.py <копия репозитория без .git> [номер …]. Строка вывода: CAUGHT / MISSED / NOAPPLY."""
import os
import shutil
import subprocess
import sys

M = [
    # (номер, файл, было, стало, что ломаем)
    ("m01", "app/nftgen.py", """    return f'"{names[0]}"' if len(names) == 1 else "{ " + ", ".join(f'"{n}"' for n in names) + " }\"""",
     """    return f'"{names[0]}"'""", "ifm: строки «от клиентов» — только первый интерфейс"),
    ("m02", "app/nftgen.py", "            see = (c2c.get(a, True) if isinstance(c2c, dict) else bool(c2c)) if a == b else False",
     "            see = (c2c.get(a, True) if isinstance(c2c, dict) else bool(c2c)) if a == b else True",
     "_c2c_lines: клиенты разных протоколов видят друг друга"),
    ("m03", "app/nftgen.py",
     """        *(f'\\t\\tiifname "{c}" reject with icmp type admin-prohibited' for c in ifaces(closed_ifaces) if c not in names),""",
     "", "закрытый интерфейс не закрыт в c_forward"),
    ("m04", "app/nftgen.py", """+ (f"dnat to {sniff_addr}:{int(sniff_port)}" if sniff_addr else f"redirect to :{int(sniff_port)}"))""",
     """+ f"redirect to :{int(sniff_port)}")""", "посредник со второго интерфейса — redirect вместо dnat"),
    ("m05", "app/system.py",
     """    if getattr(t, "kind", None) == "host" and isinstance(getattr(t, "wg_net", None), str) and config.WG_IFACE not in names:""",
     """    if False:""", "client_ifaces: awgw0 никогда не интерфейс клиентов"),
    ("m06", "app/system.py",
     """    if getattr(t, "kind", None) == "host" and config.WG_IFACE not in client_ifaces(t):
        return [config.WG_IFACE]""", """    if False:
        return [config.WG_IFACE]""", "closed_ifaces: выключенный awgw0 не закрыт"),
    ("m07", "app/engine/server.py", """        if config.WG_IFACE not in getattr(self, "_applied_ifaces", ()):
            return                          # правила с awgw0 ещё не стоят: не раньше них""",
     "", "_wg_host_up: служба — без правил с awgw0"),
    ("m08", "app/wginput.py", "ExecStartPre=/bin/sh -c 'command -v nft", "ExecStartPre=-/bin/sh -c 'command -v nft",
     "ExecStartPre с «-»: служба запускается и без правил"),
    ("m09", "app/wginput.py", """[ -f "$$0" ] && nft -f "$$0" && exit 0; echo "AWG Router: no rules""",
     """[ -f "$$0" ] && nft -f "$$0"; exit 0; echo "AWG Router: no rules""", "ExecStartPre: файл не встал — всё равно запуск"),
    ("m10", "app/engine/server.py", """                    if wgp:
                        # служба WireGuard на хосте ставит те же правила (с обоими интерфейсами), если таблицы панели нет
                        t.write_file(wgp[0], text, 0o600)
                        t.write_file(wgp[1], text6, 0o600)""", "", "_save_hold: файлы «до панели» WireGuard не пишутся"),
    ("m11", "app/engine/server.py", "                        t.write_file(wgp[0], wginput.HOLD_RESTORE, 0o600)",
     "                        pass", "«Вернуть всё напрямую»: у службы WireGuard нет файла (не запустится без панели)"),
    ("m12", "app/engine/__init__.py", "        for s in (t, getattr(t, \"wg\", None)):", "        for s in (t,):",
     "_host_nat_watch: NAT WireGuard не возвращается после iptables -F"),
    ("m13", "app/engine/__init__.py",
     "                if t.kind == \"host\" and w is not None and (flushed or fresh) and not w.starting():",
     "                if False:", "после сброса всех правил NAT WireGuard не возвращается"),
    ("m14", "app/engine/sni.py", """        names = system.client_ifaces(t) + (system.closed_ifaces(t) if op == "del" else [])""",
     """        names = [t.iface]""", "_input_rule: входящие к DNS и посреднику — только с awg0"),
    ("m15", "app/engine/sni.py", """        ifs = tuple(system.client_ifaces(t))
        if ifs == getattr(self, "_input_ifs", None):""", """        ifs = tuple(system.client_ifaces(t))
        if True:""", "_input_rules_follow: смена набора интерфейсов — правила не добавляются"),
    ("m16", "app/engine/routes.py", """            kvs += [f"net.ipv4.conf.{n}.rp_filter=2" for n in system.client_ifaces(t)]""",
     """            kvs.append(f"net.ipv4.conf.{t.iface}.rp_filter=2")""", "_sysctl: rp_filter только awg0"),
    ("m17", "app/engine/__init__.py", """            for n in system.client_ifaces(t):
                t.ns(["sysctl", "-qw", f"net.ipv4.conf.{n}.rp_filter=2"], check=False)""",
     """            t.ns(["sysctl", "-qw", f"net.ipv4.conf.{t.iface}.rp_filter=2"], check=False)""",
     "_follow_host: rp_filter после перезапуска службы — только awg0"),
    ("m18", "app/engine/server.py", "                    text6 = v6_ruleset(system.client_ifaces(t) + system.closed_ifaces(t))",
     "                    text6 = v6_ruleset(t.iface)", "IPv6 «до панели» — только awg0"),
    ("m19", "app/engine/server.py",
     "        names = system.client_ifaces(t) + system.closed_ifaces(t)   # режим хоста: и awgw0, включён он или нет",
     "        names = system.client_ifaces(t)", "IPv6 панели — без выключенного awgw0"),
    ("m20", "app/engine/server.py", "                f.write(closed_ruleset(system.client_ifaces(t) + system.closed_ifaces(t)))",
     "                f.write(closed_ruleset(t.iface))", "запасная закрытая таблица — только awg0"),
    ("m21", "app/engine/sni.py",
     "        elif getattr(t, \"kind\", None) == \"host\" and isinstance(getattr(t, \"wg_net\", None), str) and t.wg_net not in out:",
     "        elif False:", "client_subnets: посредник и DNS не отвечают клиентам WireGuard на хосте"),
    ("m22", "app/dnsproxy.py", "            return any(a in n for n in nets)", "            return a in nets[0]",
     "dnsproxy.allowed — одна подсеть"),
    ("m23", "app/sniproxy.py", "    return any(a in n for n in (nets if isinstance(nets, tuple) else (nets,)))",
     "    return a in (nets[0] if isinstance(nets, tuple) else nets)", "sniproxy._in_nets — одна подсеть"),
    ("m24", "app/engine/tunnels.py", "                f.write(nftgen.acct_ruleset(system.client_ifaces(t)))",
     "                f.write(nftgen.acct_ruleset(t.iface))", "учёт по выходам — только awg0"),
    ("m25", "app/engine/tunnels.py", "        want = (t.key, tuple(system.client_ifaces(t)), tuple(self.rule_slots(st)))",
     "        want = (t.key, (t.iface,), tuple(self.rule_slots(st)))", "учёт по правилам — только awg0"),
    ("m26", "app/engine/dns.py", "            f.write(nftgen.dom_ruleset(system.client_ifaces(t)))",
     "            f.write(nftgen.dom_ruleset(t.iface))", "таблица «фильтра по DNS» — только awg0"),
    ("m27", "app/wginput.py", """    _host(["systemctl", "disable", "--now", system.WG_UNIT], timeout=60)
    return True""", """    _host(["systemctl", "stop", system.WG_UNIT], timeout=60)
    return True""", "выключатель: служба остановлена, но не выключена (поднимется после перезагрузки)"),
    ("m28", "app/wginput.py", """    if not host_enabled() and not host_active():
        return False""", """    if not host_enabled():
        return False""", "выключатель: запущенную руками выключенную службу не останавливает"),
    ("m29", "app/users.py", """            log.warning("WireGuard server did not come up on port %s: the previous port is back", port)
            wginput.put_back(hd, old)""", """            log.warning("WireGuard server did not come up on port %s: the previous port is back", port)""",
     "смена порта на хосте: не поднялся — прежний конфиг не возвращается"),
    ("m30", "app/wginput.py", """    if sc.get("PostUp") != awgserver.nat_hooks(net)[0]:""", """    if False:""",
     "ensure_host: PostUp NAT WireGuard не ставится/не чинится"),
    ("m31", "app/engine/routes.py", """        if len(names) > 1:
            c2c = {n: self.c2c(st, "wg" if n == config.WG_IFACE else "awg") for n in names}""", "",
     "«видят друг друга» на хосте — одна настройка AmneziaWG на оба"),
    ("m32", "app/engine/server.py", """        if getattr(t, "kind", None) == "host":
            self._sync_wg_host(t, st)
            return""", """        if getattr(t, "kind", None) == "host":
            return""", "режим хоста: служба WireGuard не ведётся вовсе"),
    ("m33", "app/engine/server.py", """            self._wg_retry = now + WG_HOST_RETRY""", """            self._wg_retry = now""",
     "_wg_host_up: неудачный запуск — без паузы (каждый проход)"),
    ("m34", "app/engine/__init__.py", """            ifs = tuple(system.client_ifaces(t))    # с какими интерфейсами клиентов этот набор (режим хоста: и awgw0)""",
     """            ifs = tuple(system.client_ifaces(t)) + (config.WG_IFACE,)""",
     "_applied_ifaces: awgw0 «применён», даже когда в наборе его нет"),
    ("m35", "app/system.py", """HOST_PROGRAMS = ("awg", "awg-quick", "amneziawg-go", "wg", "wg-quick")""",
     """HOST_PROGRAMS = ("awg", "awg-quick", "amneziawg-go")""", "wg и wg-quick не ставятся на хост"),
    ("m36", "app/wginput.py", """if ip link add awgr-wgprobe type wireguard 2>/dev/null; then ip link del awgr-wgprobe; exec {HOST_BIN}/wg-quick up "$$0"; fi; """,
     """exec {HOST_BIN}/wg-quick up "$$0"; """, "служба: нет запасного awg-quick без WireGuard ядра"),
]


def run(copy, only):
    tests = sorted(f[:-3] for f in os.listdir(os.path.join(copy, "tests")) if f.startswith("test_v127") and f.endswith(".py"))
    out = []
    for num, path, old, new, what in M:
        if only and num not in only:
            continue
        work = f"/tmp/mut-ts2/{num}"
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(copy, work, symlinks=True)
        p = os.path.join(work, path)
        text = open(p).read()
        n = text.count(old)
        if n != 1:
            out.append(f"NOAPPLY {num} {path}: строка найдена {n} раз — {what}")
            print(out[-1], flush=True)
            continue
        open(p, "w").write(text.replace(old, new))
        args = ["discover", "tests"] if os.environ.get("MUT_ALL") else [f"tests.{t}" for t in tests]
        r = subprocess.run([sys.executable, "-m", "unittest", *args], cwd=work,
                           capture_output=True, text=True, timeout=900)
        tail = (r.stderr or "").strip().splitlines()[-1:] or [""]
        failed = [l.split(" (")[1].split(")")[0] + "." + l.split(" (")[0].split()[-1]
                  for l in (r.stderr or "").splitlines() if l.startswith(("FAIL: ", "ERROR: "))][:3]
        kind = "CAUGHT" if r.returncode != 0 else "MISSED"
        out.append(f"{kind} {num} {what} :: {tail[0]} {failed}")
        print(out[-1], flush=True)
        shutil.rmtree(work, ignore_errors=True)
    return out


if __name__ == "__main__":
    run(sys.argv[1], set(sys.argv[2:]))
