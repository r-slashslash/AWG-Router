"""Поломки: каждая защита — одна замена в копии, тесты обязаны покраснеть. mut.py [подстрока имени]"""
import os, re, shutil, subprocess, sys
SRC, D = "/home/claude/awg-router", "/tmp/mutd"
U = "tests.test_v127_s31f."
X, N, R, T, P, E, S = (f"app/{x}.py" for x in ("engine/sox", "nftgen", "engine/routes", "engine/tunnels", "socksout", "engine/__init__", "engine/sni"))
M = [
 # --- порты
 ("порт прошлого прохода — другому", X, "busy = {*last.values(), *bad}", "busy = {*bad}", "PortsTest"),
 ("ушедшая пара — сразу закрыта", X, "self._sox_late = {p: k[0] for k, p in last.items() if k[0] in exits and p not in ports.values() and p not in bad}", "self._sox_late = {}", "PortsTest"),
 ("порт удалённого выхода остаётся открыт", X, "for k, p in last.items() if k[0] in exits and p not in ports.values()", "for k, p in last.items() if p not in ports.values()", "PortsTest"),
 ("занятый порт — снова он же", X, "if k in last and last[k] not in bad}", "if k in last}", "KeeperTest"),
 ("занятый порт не забывается", X, "if till <= now]", "if False]", "PortsTest"),
 ("пар без предела", X, "[:SOX_PAIRS_MAX]", "", "PortsTest"),
 ("занятый порт — только в следующий проход", X, "for _ in range(4):", "for _ in range(1):", "KeeperTest"),
 # --- пары
 ("пары: правила клиента", X, 'if c.get("rules_mode") == "custom" for r', 'if False for r', "PairsTest"),
 ("пары: балансировка", X, "            if lim:\n                out |=", "            if False:\n                out |=", "PairsTest"),
 ("пары: правила по доменам (QUIC)", X, 'for (_, o), j in zip(p["domain"], p.get("dlims") or ()):', 'for (_, o), j in ():', "PairsTest"),
 ("пары: личные политики", X, "for p in [gp, *cps.values()]:", "for p in [gp]:", "PairsTest"),
 # --- файл и запуск
 ("файл настроек читают все", X, "os.O_TRUNC, 0o600)", "os.O_TRUNC, 0o644)", "ConfTest"),
 ("метка адреса подключения забыта", X, '"mark": r.mark, "burst"', '"mark": 0, "burst"', "ConfTest"),
 ("пределы выхода наоборот", X, '"up": bps(u.get("rate_up")), "down": bps(u.get("rate_down"))}', '"up": bps(u.get("rate_down")), "down": bps(u.get("rate_up"))}', "ConfTest"),
 ("пределы правил наоборот", X, '{"down": rates[j][0], "up": rates[j][1]}', '{"down": rates[j][1], "up": rates[j][0]}', "ConfTest"),
 ("подсети клиентов не переданы", X, '"nets": sorted(self.own_nets(t)),', "", "ConfTest"),
 ("tcp_mem не передан", X, '**({"tcp_mem": mem} if mem else {}), ', "", "ConfTest"),
 ("tcp_mem: нули", X, "if len(v) == 3 and all(x > 0 for x in v) else None", "", "ConfTest"),
 ("непринятые настройки сочтены принятыми", X, '"no answer")\n                    return', '"no answer")\n                    d.cfg_hash = h\n                    return', "KeeperTest"),
 ("каждый проход — reload", X, "if d is not None and d.cfg_hash == h:", "if False:", "KeeperTest"),
 ("упавшую сразу — без паузы", X, "        if wait > 0:\n            return None", "", "KeeperTest"),
 ("новая сеть сервера — с паузой", X, "            else:\n                self._sox_retry = 0.0 ", "            else:\n                pass ", "KeeperTest"),
 ("новая сеть сервера не замечена", X, "if d and (d.key != t.key or d.proc", "if d and (d.proc", "KeeperTest"),
 ("зависшая не замечена", X, "or self._sox_hung()):", "):", "KeeperTest"),
 ("журнал — поток строк", X, '>= 60:\n            self._sox_died_at', '>= 0:\n            self._sox_died_at', "KeeperTest"),
 ("причина «не запустилась» потеряна", X, 'detail=tail or f"exit code', 'detail="" or f"exit code', "KeeperTest"),
 ("после последнего выхода программа осталась", X, "                self._stop_sox()\n                self._sox_input(t, \"del\")", '                self._sox_input(t, "del")', "KeeperTest"),
 ("присмотр её не видит", S, '("socksout", self.sox, self._sox_hung)', '("socksout", None, self._sox_hung)', "KeeperTest"),
 ("срок отказа вышел — прохода нет", S, "            if self._sox_due():\n                self.wake.set()", "", "KeeperTest"),
 ("без Docker её не поднимают", E, "(self.sox, self._sox_hung, self._sync_sox), ", "", "BackTest"),
 # --- работает ли
 ("нет программы — сразу резерв", X, "SOX_GRACE = SOX_HANG + 10", "SOX_GRACE = 0", "AliveTest"),
 ("зависшую перезапустят позже резерва", X, "SOX_GRACE = SOX_HANG + 10", "SOX_GRACE = SOX_HANG", "AliveTest"),
 ("нет программы — выход «работает» всегда", X, "return clock() - r.sox_lost < SOX_GRACE", "return True", "AliveTest"),
 ("закрытый порт выхода не замечен", X, 'and port in (stats.get("ports") or ())', "", "AliveTest"),
 # --- обрыв
 ("не ответила — обрыв забыт", X, '                self._sox_jobs = [*getattr(self, "_sox_jobs", []), job][-8:]\n', "", "CutTest"),
 ("обрыв не дошёл — забыт", X, "            if got is None:\n                return False\n            log", "            if got is None:\n                self._sox_todo = {}\n                return False\n            log", "CutTest"),
 ("лёг выход — открытое живёт", X, "return {uid for uid in was - now if uid in runs}", "return set()", "CutTest RoadTest.test_exit_goes_down"),
 ("лёг выход — conntrack остался", X, "        if left and not config.DRY_RUN:", "        if False:", "CutTest"),
 ("смена пути не доходит до программы", R, "        self._cut_sox(job, over) ", "        pass ", "RoadTest.test_new_path_moves_what_is_open"),
 # --- файрвол
 ("INPUT: и к самому серверу", X, '"-m addrtype ! --dst-type LOCAL -j ACCEPT")', '"-j ACCEPT")', "FirewallTest"),
 ("INPUT: и в контейнере", X, 'if getattr(t, "kind", None) != "host" or config.DRY_RUN:', "if config.DRY_RUN:", "FirewallTest"),
 ("INPUT: остался после выхода", X, '                self._sox_input(t, "del")', "                pass", "FirewallTest"),
 ("INPUT: только с нынешних интерфейсов", X, 'names = [config.SOCKS_IFACE, config.WG_IFACE, *system.client_ifaces(t)] if op == "del" else', "names =", "FirewallTest"),
 ("INPUT: не вернулся после сброса файрвола", E, '        if self.sox is not None:\n            self._sox_input(t, "add") ', "        if False:\n            pass ", "BackTest"),
 ("INPUT: новый интерфейс клиентов", S, '        if self.sox is not None:\n            self._sox_input(t, "add")', "", "BackTest"),
 # --- ядро
 ("проба ядра — каждый раз", X, "if got is None or got[0] != t.key:", "if True:", "KernelProbeTest"),
 ("старое ядро: отказ, которого нет", R, 'sox_reject=(getattr(self, "_sox_kernel", None) or ("", "reject"))[1] != "drop")', "sox_reject=True)", "KernelProbeTest"),
 ("ядро не умеет — выход «запущен»", T, '        if why not in ("reject", "drop"):', "        if False:", "KernelProbeTest"),
 # --- правила
 ("перенаправленное — тоже программе", N, '"\\t\\tct status dnat return", ', "", "RulesTextTest"),
 ("к самому серверу — через прокси", N, '"\\t\\tct status dnat return", "\\t\\tfib daddr type local return",', '"\\t\\tct status dnat return",', "RoadTest.test_addresses_of_the_server"),
 ("«пакет велик» не доходит", N, '           f"\\t\\tiifname {w} meta l4proto icmp ct state related ct mark {{ {known} }} meta mark set {marks[0]:#x} accept",\n', "", "RoadTest.test_packet_too_big"),
 ("блок — только в forward", N, '           f"\\t\\tiifname {w} meta mark {config.MARK_BLOCK:#x} {no}", f"', '           f"', "RoadTest.test_block_stops_what_is_open"),
 ("метка не в conntrack", N, '           f"\\t\\tct mark & {config.QUIC_CT_BIT:#x} == 0x0 ct mark set meta mark"]', "           ]", "RoadTest.test_through_the_exit"),
 ("предел правила — порт не первый", N, "for j, p in sorted((s.get(\"lims\") or {}).items())] + [(\"\", s.get(\"port\"))]", "for j, p in ()] + [(\"\", s.get(\"port\"))]", "RoadTest.test_rule_limit_has_a_port_of_its_own"),
 ("нет программы — пакет дальше", N, '    out += [f"\\t\\t{no}", "\\t}", "\\tchain c_socks_out {"', '    out += ["\\t}", "\\tchain c_socks_out {"', "RulesTextTest"),
 ("нет отказа TCP", N, '        out.append("\\t\\tmeta l4proto tcp reject with tcp reset")', "        pass", "RulesTextTest"),
 ("запись «сайт → клиент»", N, '            f"\\t\\toifname {w} ct state new fib saddr type != local drop", "\\t}"]', '            "\\t}"]', "RoadTest.test_late_data_after_a_path_change"),
 ("предел правила — и в ядре (клиент)", N, 'mine = "ct status dnat " if sox else ""', 'mine = ""', "RulesTextTest"),
 ("предел правила — и в ядре (lo)", N, 'inner = ifm([*ifaces(wg), "lo"] if sox else wg)', "inner = ifm(wg)", "RulesTextTest"),
 ("учёт выхода: нет цепочек", T, "        self._acct_sox(t, data if not fresh else {}, now)", "        pass", "RoadTest.test_through_the_exit"),
 ("учёт правила: нет цепочек", N, "    if sox:\n        for hook, who in", "    if False:\n        for hook, who in", "RoadTest.test_through_the_exit"),
 ("учёт: QUIC по имени — мимо", N, "(key & ~config.QUIC_CT_BIT)", "key", "AccountTextTest"),
 ("учёт: два ключа — последний", N, "[0, 0])[i] += b      #", "[0, 0])[i] = b      #", "AccountTextTest"),
 ("учёт: новые интерфейсы не замечены", N, 'return f"awgr-acct-sox {ACCT_VER} {ifkey(wg_iface)}"', 'return "awgr-acct-sox"', "AccountTextTest"),
 # --- nft системы (режим хоста)
 ("старое ядро: подмена по интерфейсу", N, '\\t\\tip saddr {{ {subs} }} oifname != "{w}" oifname', '\\t\\tiifname "{w}" oifname != "{w}" oifname', "OldKernelTest"),
 ("старый nft: DNS без панели одной строкой", "app/dnsaway.py", '{p} dport 53 dnat {fam + \' \' if family else \'\'}to {to}" for p in ("udp", "tcp"))', 'meta l4proto {{ tcp, udp }} th dport 53 dnat {fam + \' \' if family else \'\'}to {to}" for p in ("udp",))', "@tests.test_v127_away"),
 ("старое ядро: и без панели", "app/routernet.py", 'oifname != {{ "{link}", "lo" }} masquerade', 'iifname "{link}" oifname != "{link}" masquerade', "OldKernelTest"),
 ("хост: снова карта вердиктов", R, 'host_nft=getattr(t, "kind", None) == "host",', "host_nft=False,", "HostNftTest"),
 ("хост: наборы type", N, 'key = "typeof ip saddr" if host_nft and not hold else "type ipv4_addr"', 'key = "type ipv4_addr"', "HostNftTest"),
 ("хост: typeof в файле для nft системы", N, 'if host_nft and not hold else "type ipv4_addr"', 'if host_nft else "type ipv4_addr"', "HostNftTest"),
 ("файрвол порта SOCKS5: type", "app/socksbox.py", "typeof ip saddr", "type ipv4_addr", "HostNftTest"),
 ("ворота порта: type", "app/system.py", "typeof udp dport", "type inet_service", "HostNftTest"),
 ("хост: дерево без сравнения", N, "< {part[mid][1]} goto", "<= {part[mid][1]} goto", "HostNftTest"),
 ("хост: вместо jump — goto", N, 'return f"\\t\\tjump {name}0\\n", out', 'return f"\\t\\tgoto {name}0\\n", out', "HostNftTest"),
 ("хост: порядок не по числу", N, "    pairs = sorted(pairs)\n    if len(pairs) <= LEAF:", "    if len(pairs) <= LEAF:", "HostNftTest"),
 # --- маршруты
 ("к клиентам — по метке выхода", R, 'cmds += [f"rule add to {n} lookup main priority {config.RULE_PRIO_CLIENTS}" for n in nets if n not in near]', "pass", "RoadTest.test_through_the_exit"),
 ("связь — не «к клиентам»", R, "for n in [*self.own_nets(t), link] if", "for n in [*self.own_nets(t)] if", "RoutesTest"),
 ("маршрут раньше правил", R, "                elif not add_only:\n                    cmds.append(f\"route replace local", "                else:\n                    cmds.append(f\"route replace local", "RoutesTest"),
 ("свои запросы — с адреса сайта", R, "dev lo src 127.0.0.1 table", "dev lo table", "RoadTest.test_requests_of_the_server"),
 ("маршрут после add_only не ставится", R, "self._routes_key, self._routes_at = None if add_only and sox else key, now", "self._routes_key, self._routes_at = key, now", "RoutesTest RoadTest.test_through_the_exit"),
 ("файл не прочитался — правила сняты", R, "elif not add_only and (nets or not sox):", "elif not add_only:", "RoutesTest"),
 # --- здоровье
 ("burst: «не узнать» стирает известное", T, "news = learned is not None and learned != r.burst", "news = learned != r.burst", "AliveTest"),
 ("проверка не спрашивает про burst", T, '**self.parsed(u).socks, "burst": True,', "**self.parsed(u).socks,", "AliveTest"),
 ("предел выхода — и очередью ядра", "app/engine/speed.py", '\n                 and getattr(r, "kind", "awg") != "socks5"]', "]", "RoutesTest"),
 # --- программа
 ("убитая программа — обычный конец (клиент)", P, "            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)\n", "", "RoadTest.test_program_dies"),
 ("обычный конец — сбросом", P, "                if not cut:    ", "                if False:    ", "ProgramTest"),
 ("предел на адрес — и посреднику", P, "or self.clients.get(peer[0], 0) >= CLIENT_MAX and self.ours(peer[0]):", "or self.clients.get(peer[0], 0) >= CLIENT_MAX:", "ProgramTest"),
 ("предел UDP на адрес — и посреднику", P, "UDP_CLIENT if self.prog.ours(src[0]) else UDP_FLOWS", "UDP_CLIENT", "ProgramTest"),
 ("ответ UDP с DF", P, "            transparent(s)\n            whole(s)\n            big(s)", "            transparent(s)\n            big(s)", "RoadTest.test_packet_too_big"),
 ("ответ UDP с другого сокета с DF", P, "                    transparent(s)\n                    whole(s)\n", "                    transparent(s)\n", "RoadTest.test_packet_too_big"),
 ("conns без порта", P, "socket.IPPROTO_TCP, s.sport)", "socket.IPPROTO_TCP, 0)", "@tests.test_v127_s31e.ControlTest"),
 ("снятие: правило «к клиентам» осталось", E, "                        if prio == config.RULE_PRIO_CLIENTS:", "                        if False:", "BackTest"),
 ("уборка входа: правило «к клиентам» осталось", "app/routernet.py", "config.RULE_PRIO_CLIENTS", "-1", "BackTest"),
]
pick = sys.argv[1] if len(sys.argv) > 1 else ""
shutil.rmtree(D, ignore_errors=True)
shutil.copytree(SRC, D, ignore=shutil.ignore_patterns(".git", "__pycache__"))
bad = 0
for name, f, a, b, tests in M:
    if pick and pick not in name:
        continue
    src = open(f"{SRC}/{f}", encoding="utf-8").read()
    if src.count(a) != 1:
        print(f"??   {name}: замен {src.count(a)}"); bad += 1; continue
    open(f"{D}/{f}", "w", encoding="utf-8").write(src.replace(a, b))
    args = [x[1:] if x.startswith("@") else U + x for x in tests.split()]
    with open("/tmp/mut.out", "w") as o:
        r = subprocess.run(["timeout", "-k", "2", "160", "python3", "-B", "-m", "unittest", *args], cwd=D, stdout=o, stderr=o, stdin=subprocess.DEVNULL)
    open(f"{D}/{f}", "w", encoding="utf-8").write(src)
    out = open("/tmp/mut.out").read()
    ran = re.search(r"Ran (\d+) tests?", out)
    why = re.findall(r"^(?:FAIL|ERROR): (\S+)", out, re.M)
    ok = r.returncode != 0 and ran and not any("_FailedTest" in w or "unittest.loader" in w for w in why)
    bad += not ok
    print(f"{'ok  ' if ok else 'ЖИВА'} {name} ← {', '.join(sorted(set(why)))[:110] or out[-200:]}", flush=True)
print("не пойманы:", bad)
