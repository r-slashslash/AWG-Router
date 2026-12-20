"""ВРЕМЕННЫЙ: поломки части 3в: замена строки → тест обязан покраснеть. python3 audit/s31g/mut.py [часть имени|часть имени]"""
import os, re, shutil, subprocess, sys
SRC, D = os.environ.get("SRC", os.getcwd()), "/tmp/mut-g"
O, S, E, N, I, M_, T = "app/socksout.py", "app/sniproxy.py", "app/engine/sni.py", "app/nftgen.py", "app/socksinput.py", "app/tcpmem.py", "app/engine/sox.py"
U = "tests.test_v127_s31g."
M = [
 # --- программа: приём
 ("по адресу, а не по имени", O, 'key, lim = name_key(d["name"], d["port"]), d.get("lim")', 'key, lim = key_of(d["ip"], d["port"]), d.get("lim")', "ByNameTest"),
 ("первые байты потеряны", O, "            self.pumps[0].push(first)\n", "            pass\n", "ByNameTest"),
 ("первые байты — дважды", O, 'first, self.first = self.first, b""', "first = self.first", "ByNameTest.test_socket_gets_what_accepted_ones_have"),
 ("остаток начала потерян", O, "self.n = os.write(self.pipe[1], data[k:])", "self.n = os.write(self.pipe[1], data[k:k + 1000] + bytes(len(data) - k - 1000))", "ByNameTest.test_big_first_bytes_to_a_slow_proxy"),
 ("нет канала для начала — дыра", O, "            if self.n < len(data) - k:\n", "            if False:\n", "ByNameTest.test_no_pipe_for_the_first_bytes"),
 ("начало не считается", O, "        self.got(len(data))\n        try:\n            k = self.dst.send", "        try:\n            k = self.dst.send", "ByNameTest.test_accounting"),
 ("предел мимо начала", O, "        for g in self.gates:\n            g.take(len(data))\n        self.got", "        self.got", "ByNameTest.test_first_bytes_are_under_the_limit"),
 ("байты посреднику не сказаны", O, "            s.link.add(s.acct, self.i, k)\n", "            pass\n", "ByNameTest.test_accounting"),
 ("сайт говорил первым — всё равно взяла", O, "if self.closed or self.used or self.halves", "if self.closed or self.halves", "JoinTest.test_a_site_that_speaks_first"),
 ("кончившееся — снова", O, "if self.closed or self.used or", "if self.used or", "JoinTest.test_client_has_too_many"),
 ("сокет посредника без сброса при гибели", O, "        keep(c)\n        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)\n", "        keep(c)\n", "ByNameTest.test_socket_gets_what_accepted_ones_have"),
 ("сокет посредника без keep", O, "        keep(c)\n        c.setsockopt", "        c.setsockopt", "ByNameTest.test_socket_gets_what_accepted_ones_have"),
 ("сокет посредника без BBR", O, "        if self.cc and not self.no_cc:\n            with contextlib.suppress(OSError):\n                c.set", "        if False:\n            with contextlib.suppress(OSError):\n                c.set", "ByNameTest.test_socket_gets_what_accepted_ones_have"),
 ("ушёл посредник — соединения живут", O, "        self.prog.links.discard(self)\n        for s in list(self.live.values()):\n            s.abort()\n", "        self.prog.links.discard(self)\n", "ByNameTest.test_the_handler_goes HandRoadTest.test_handler_dies"),
 ("последние байты при остановке", O, "            x.report()                        # последние", "            pass                              # последние", "ByNameTest.test_the_program_goes"),
 ("conns — с соединениями посредника", O, "               if s.client in want and s.link is None}", "               if s.client in want}", "NewPathTest.test_panel_does_not_count_them_as_its_own"),
 ("cut по паре — и посредника", O, "(s.client, s.site) in pairs and s.link is None]", "(s.client, s.site) in pairs]", "NewPathTest.test_panel_does_not_count_them_as_its_own"),
 ("предел на клиента мимо посредника", O, "if ex is None or self.prog.full(client):", "if ex is None:", "ByNameTest.test_client_is_counted"),
 ("нет выхода — падение", O, "if ex is None or self.prog.full(client):", "if self.prog.full(client):", "ByNameTest.test_refusals"),
 ("клиент при join не пересчитан", O, "        self.prog.leave(self)\n        self.prog.local.pop(self.peer, None)\n        self.cli, self.client, self.peer = cli, client, None\n", "        self.prog.local.pop(self.peer, None)\n        self.cli, self.client, self.peer = cli, client, None\n", "JoinTest.test_the_program_takes_the_client"),
 ("сообщение обогнало приём", O, "            for p in list(self.prog.ports.values()):\n                self.prog.on_accept(p)\n", "", "JoinTest.test_message_overtakes_the_accept"),
 ("«нет» не сказано", O, 'self.say({"ok" if ok else "no": [d["id"]]})', 'ok and self.say({"ok": [d["id"]]})', "JoinTest.test_the_connection_never_came"),
 ("при «нет» дескриптор остался", O, "            cli.close()                       # свой дескриптор", "            pass                              # свой дескриптор", "JoinTest.test_strangers_and_used_up_ones"),
 ("чужой сайт — взяла", O, 'key = (*d["of"], d["ip"], d["port"])', 'key = next((k for k in self.prog.local if k[:2] == tuple(d["of"])), None)', "JoinTest.test_strangers_and_used_up_ones"),
 ("ключ своих без сайта", O, "peer=(*peer[:2], *site) if mine else None", "peer=peer[:2] if mine else None", "JoinTest"),
 ("кончилось, а в local осталось", O, "        if self.peer is not None:\n            self.prog.local.pop(self.peer, None)\n", "", "JoinTest.test_strangers_and_used_up_ones"),
 ("сообщение без сокета", O, '                raise OSError("no socket")\n', "                return\n", "LinkTest.test_garbage"),
 ("плохое сообщение — утечка сокета", O, "            if sk is not None:\n                reset(sk)\n", "            pass\n", "LinkTest.test_garbage"),
 ("плохое сообщение — не сказано «кончилось»", O, '            if isinstance(d, dict) and "id" in d:\n                self.over(d["id"], True)\n            raise', "            raise", "LinkTest.test_garbage"),
 ("лишние сокеты сообщения", O, "            for sk in socks:\n                sk.close()\n\n    def take", "\n    def take", "LinkTest.test_garbage"),
 ("отчёт одним сообщением", O, "for k in list(self.sums)[:HAND_PART]}", "for k in list(self.sums)}", "LinkTest.test_long_reports"),
 ("«не открылось» не сказано", O, "self.link.over(self.id, self.px is None)", "self.link.over(self.id, False)", "ByNameTest.test_refusals"),
 ("старый сокет join не закрыт", O, "        old.close()\n        if self.px", "        if self.px", "-"),
 ("предел правила не передан программе", O, "None if lim is None else str(lim), cli, client", "None, cli, client", "ByNameTest.test_limits_of_the_rule_and_of_the_exit"),
 # --- посредник: отдача
 ("отдать некому — обычный конец", S, "            cut = True                                          # дальше любой конец", "            cut = False                                         # дальше любой конец", "ByNameTest.test_no_program RelayTest.test_site_does_not_open"),
 ("после перезапуска программы — одна попытка", S, "        for _ in range(2):                                      # программу", "        for _ in range(1):                                      # программу", "ByNameTest.test_the_program_is_killed"),
 ("очередь без предела", S, "            if len(self.out) >= HAND_MAX or not self.open():", "            if not self.open():", "ByNameTest.test_a_crowd_at_once"),
 ("свой дескриптор не закрыт", S, "                    sock.close()                                # только свой", "                    pass                                        # только свой", "ByNameTest.test_a_crowd_at_once NewPathTest"),
 ("из очереди — не закрыт", S, "                    item[2] = True\n", "                    pass\n", "ByNameTest.test_a_crowd_at_once ByNameTest.test_queued_ones_when_the_program_dies"),
 ("очередь умершей программы забыта", S, "            if close:\n                sock.close()                                    # не дошло", "            if False:\n                sock.close()                                    # не дошло", "ByNameTest.test_queued_ones_when_the_program_dies"),
 ("программа умерла — отданное числится", S, "        for i in list(self.live):\n            self.ended(i)\n", "", "ByNameTest.test_the_program_is_killed"),
 ("программа умерла — ждёт ответа", S, "        for i, fut in list(self.asked.items()):\n            self.live.pop(i, None)\n            if not fut.done():\n                fut.set_result(False)\n", "", "JoinTest.test_program_dies_while_asked"),
 ("стоит — не сказано «оборви»", S, '            self.live.pop(i, None)\n            self.put({"cut": [i]})\n            raise', "            self.live.pop(i, None)\n            raise", "JoinTest.test_program_is_stuck NewPathTest.test_drop_while_the_program_is_asked"),
 ("взятое программой смены пути не видит", S, "            live.stop = functools.partial(self.cut, i)\n        else", "            pass\n        else", "HandRoadTest.test_new_path"),
 ("отданное по имени смены пути не видит", S, "                live.stop = functools.partial(self.exits.cut, i)\n", "", "NewPathTest.test_drop_cuts_what_was_given"),
 ("«активных» не убавляется", S, '            self.sni.stats["active"] -= 1\n\n    def close', "\n    def close", "ByNameTest"),
 ("ошибки программы не считаются", S, '            self.sni.stats["errors"] += d.get("bad") or 0\n', "", "ByNameTest.test_refusals"),
 ("свой сервер — программе (по имени)", S, 'to = {**to, "exit": None, "mark": 0}', 'to = {**to, "mark": 0}', "@tests.test_v126_u"),
 ("свой сервер — программе (по адресу)", S, "if not own and via in", "if via in", "JoinTest.test_only_exits_of_the_program"),
 ("спрашивать о любом выходе", S, 'via in ((self.cfg.get("sox") or {}).get("exits") or ())', "via", "JoinTest.test_only_exits_of_the_program"),
 ("взятое — и здесь закрыто обрывом", S, "                live = None                                     # сокет клиента — и у неё", "                live = live                                     # сокет клиента — и у неё", "JoinTest"),
 ("номер предела сдвинут", S, "(lim >> 16) - 1 if lim else None", "lim >> 16 if lim else None", "ByNameTest.test_limits_of_the_rule_and_of_the_exit"),
 ("метка предела — клиенту до передачи", S, "            tune(out)\n            if not own", "            tune(out)\n            if lim:\n                sock.setsockopt(socket.SOL_SOCKET, SO_MARK, with_lim(0, lim))\n            if not own", "JoinTest.test_limits_stay_with_the_port"),
 ("журнал на каждое соединение", S, "            if time.monotonic() - self.said >= ACCEPT_LOG_EVERY:", "            if True:", "ByNameTest.test_no_program"),
 # --- посредник: свои соединения
 ("обрыв чтения — обычный конец", S, "                    raise Broken(i, e) from None ", "                    break ", "RelayTest"),
 ("обрыв — сразу, без остатка", S, "        self.lost = dead\n        tasks[1 - dead].cancel()\n", "        return False\n", "RelayTest.test_break_is_seen_while_sending RelayTest.test_a_cut_download_is_not_complete"),
 ("после обрыва — обычный конец", S, "        if self.lost is None:                               # после", "        if True:                                            # после", "RelayTest.test_break_is_seen_while_sending"),
 ("целый ответ выдан за обрыв", S, "        if self.done[dead]:\n            return True\n", "", "RelayTest.test_a_whole_answer_stays_whole"),
 ("обе пропали — ждать", S, "            if self.gone(1 - dead) or now[0] and n <= 0:", "            if now[0] and n <= 0:", "RelayTest.test_both_break"),
 ("остаток никто не берёт — вечно", S, "            elif time.monotonic() - since >= RST_WAIT:\n                return False\n", "", "RelayTest.test_the_app_never_reads_the_rest"),
 ("тишина — обычный конец", S, "                if time.monotonic() - self.at > IDLE_TIMEOUT:\n                    return False", "                if time.monotonic() - self.at > IDLE_TIMEOUT:\n                    return True", "RelayTest.test_idle"),
 ("тишина не замечается", S, "                if time.monotonic() - self.at > IDLE_TIMEOUT:", "                if False:", "RelayTest.test_idle"),
 ("ошибка стороны — не дальше", S, "                if e is not None:\n                    raise e\n", "", "RelayTest.test_no_pipes"),
 ("сайт без сброса при гибели", S, "(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)]", "]", "RelayTest.test_sockets"),
 ("принятое без сброса при гибели", S, "            listener.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)\n", "", "RelayTest.test_accepted_ones_die_with_a_reset"),
 ("обычный конец — сбросом", S, "                    if not cut:\n", "                    if False:\n", "RelayTest.test_every_byte_both_ways RelayTest.test_site_does_not_open"),
 ("смена пути не закрывает", S, "            x.stop()  ", "            pass  ", "RelayTest.test_new_path_is_a_break"),
 ("порция чтения всегда большая", S, "BUF if self.fast[i] else LOWAT, flags", "BUF, flags", "RelayTest.test_sockets"),
 ("быстрая сторона не замечена", S, "            self.fast[i] = fast\n", "", "RelayTest.test_sockets"),
 ("не под потолком", S, "                if not self.hot:\n                    self.ceil.add(self)\n", "", "RelayTest.test_sockets"),
 ("окно нового не под потолком", S, "            self.ceil.open(out)\n", "", "RelayTest.test_sockets"),
 ("закрытое в потолке осталось", S, "                relay.closed = True\n                self.ceil.forget(relay)\n", "                pass\n", "RelayTest.test_the_ceiling_forgets_closed_ones"),
 ("числа памяти от панели не читаются", S, '        self.ceil.set_low(c.cfg.get("tcp_mem"))\n', "", "RelayTest.test_memory_numbers_from_the_panel"),
 ("байты своих не считаются", S, "                    self.cnt[i] += n\n", "                    pass\n", "RelayTest.test_every_byte_both_ways"),
 ("дважды отменили — не дождались", S, "        except asyncio.CancelledError:\n            cancelled = True\n    for t in tasks:", "        except asyncio.CancelledError:\n            break\n    for t in tasks:", "@tests.test_v1122"),
 # --- движок и правила
 ("предел правила — рядом с «to»", E, '"to": {**self._sni_target(st, o),\n                                                                    **({"lim": b} if (b := lim(policies[n], "dlims", i)) else {})},', '"to": self._sni_target(st, o),', "HandRoadTest.test_rule_limit"),
 ("посредник не знает выходов программы", E, '{"path": sox.SOX_HAND, "exits": runs}', '{"path": sox.SOX_HAND, "exits": []}', "HandRoadTest.test_by_name_and_by_address EngineTest"),
 ("посредник не знает памяти", E, '               **({"tcp_mem": mem} if mem else {}),\n', "", "EngineTest"),
 ("сокет передачи не открыт", T, '"--ctl", SOX_CTL,\n                                     "--hand", SOX_HAND]', '"--ctl", SOX_CTL]', "HandRoadTest.test_by_name_and_by_address"),
 ("путь открытых — снова по номеру политики", N, " ct state established ct mark {config.MARK_BASE:#x}-", " ct state established ct mark 0x12345 ct mark {config.MARK_BASE:#x}-", "HandRoadTest.test_open_ones_survive_any_edit"),
 ("«напрямую» не запомнено", N, "{pin(0, config.DIRECT_CT_MARK)}", "{pin(0)}", "HandRoadTest.test_open_ones_survive_any_edit"),
 ("выход не запомнен", N, "{pin(mark_for(u['num']))}", "\\t\\tmeta mark set {mark_for(u['num']):#x} accept", "EngineTest.test_every_way_is_remembered"),
 ("адрес не запомнен", N, "{pin(addr_mark(k))}", "\\t\\tmeta mark set {addr_mark(k):#x} accept", "EngineTest.test_every_way_is_remembered"),
 ("перерыв без взгляда", S, "if not self.done[i] and self.gone(i)), None)", "if False), None)", "RelayTest.test_a_break_nobody_reads"),
 ("предел на клиента при передаче", O, "                if self.prog.full(client):\n                    self.prog.st[\"refused\"] += 1\n                    s.abort()\n", "", "JoinTest.test_client_has_too_many"),
 # --- вход SOCKS5
 ("вход: неотправленного без меры", I, "        _lowat(s.cli, LOWAT)\n        _lowat(out, LOWAT)\n", "", "InputCeilingTest"),
 ("вход: не под потолком", I, "        if not self.hot:\n            self.srv.ceil.add(self)\n", "", "InputCeilingTest"),
 ("вход: закрытое в потолке", I, "        self.srv.ceil.forget(self)\n", "", "InputCeilingTest"),
 ("вход: быстрая сторона", I, "                p.fast = not p.fast\n                _lowat(p.dst, LOWAT_FAST if p.fast else LOWAT)", "                p.fast = not p.fast", "InputCeilingTest"),
 ("вход: трогает приём", I, ", recv=False)", ")", "InputCeilingTest"),
 ("вход: обрыв без взгляда", I, "            self.look()\n", "", "@tests.test_v127_ch9.SiteResetTest.test_silent_app_does_not_hold_it"),
 ("вход: взгляд ничего не видит", I, "if p.blocked and s.lost is None and _dead(p.src):", "if False:", "@tests.test_v127_ch9.SiteResetTest.test_silent_app_does_not_hold_it"),
 ("потолок без прав: приём в расчёте", M_, "                if self.recv:\n                    rows", "                if True:\n                    rows", "InputCeilingTest"),
 ("потолок без прав: окно новому", M_, "        if not self.recv:\n            return\n", "", "InputCeilingTest"),
]
pick = sys.argv[1] if len(sys.argv) > 1 else ""
shutil.rmtree(D, ignore_errors=True)
shutil.copytree(SRC, D, ignore=shutil.ignore_patterns(".git", "__pycache__"))
bad = 0
for name, f, a, b, tests in M:
    if pick and not any(x in name for x in pick.split("|")):
        continue
    src = open(f"{SRC}/{f}", encoding="utf-8").read()
    if src.count(a) != 1:
        print(f"??   {name}: замен {src.count(a)}"); bad += 1; continue
    open(f"{D}/{f}", "w", encoding="utf-8").write(src.replace(a, b))
    if tests == "-":
        tests = "ByNameTest JoinTest NewPathTest"
    args = [x[1:] if x.startswith("@") else U + x for x in tests.split()]
    with open("/tmp/mut-g.out", "w") as o:
        r = subprocess.run(["timeout", "-k", "2", "200", "python3", "-B", "-m", "unittest", "-f", *args], cwd=D, stdout=o, stderr=o, stdin=subprocess.DEVNULL)
    open(f"{D}/{f}", "w", encoding="utf-8").write(src)
    out = open("/tmp/mut-g.out").read()
    ran = re.search(r"Ran (\d+) tests?", out)
    why = re.findall(r"^(?:FAIL|ERROR): (\S+)", out, re.M)
    leak = "ResourceWarning" in out and "ResourceWarning" or ""          # «Готово =»: их быть не должно
    ok = leak or r.returncode != 0 and (ran or r.returncode == 124) and not any("_FailedTest" in w or "unittest.loader" in w for w in why)
    bad += not ok
    print(f"{'ok  ' if ok else 'ЖИВА'} {name} ← {', '.join(sorted(set(why)))[:110] or leak or out[-200:]}", flush=True)
print("всего", len(M), "не пойманы:", bad)
