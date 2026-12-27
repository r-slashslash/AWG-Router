"""Пробы исправлений части 2б: python3 -I fix2b.py <копия кода> [имена]  — правит копию. Не правка выпуска: показывает, что причина названа верно и что исправление помогает."""
import sys
P, E, A = "app/dnsproxy.py", "app/engine/dns.py", "app/dnsaddr.py"
# hand — отвергнута: зависает не одно соединение, а все в эти секунды, третье ждёт дольше (7,3 с вместо 5,3); next — вместо неё
F = [
 ("list", P, '            except OSError as e:\n                print(f"dnsproxy: list {lid}: {e}", flush=True)', '            except (OSError, ValueError) as e:\n                print(f"dnsproxy: list {lid}: {e}", flush=True)'),
 ("cname", P, "    ttls = [struct.unpack(\"!I\", msg[o:o + 4])[0] for o in offs[:an]] or [0]\n    return min(min(ttls), TTL_MAX), offs",
              "    ttls = [struct.unpack(\"!I\", msg[o:o + 4])[0] for o in offs[:an]] or [0]\n    return min(min(ttls), TTL_MAX if neg is None else min(NEG_TTL_MAX, neg)), offs"),
 ("namefail", P, "NAME_FAIL = 60  ", "NAME_FAIL = 5   "),
 ("clock", E, "    return f > float(ok_at or 0) and time.time() - f < 900", "    return f > float(ok_at or 0) and 0 <= time.time() - f < 900"),
 ("clock", E, 'if err_at > float(s.get("last_ok") or 0) and time.time() - err_at < 300:', 'if err_at > float(s.get("last_ok") or 0) and 0 <= time.time() - err_at < 300:'),
 ("onedead", P, "            direct = not servers and self.is_direct(mark)\n", "            direct = not servers\n"),
 ("onedead", P, '"addr_direct": {str(m): [p.ok_at, p.fail_at] for m, p in self.dpaths.items() if m},', '"addr_direct": {str(m): [p.ok_at, p.fail_at] for m, p in self.dpaths.items() if m and self.is_direct(m)},'),
 ("edns", P, '    return struct.pack("!6H", q["id"], flags, 1, 0, 0, 0) + query[12:q["qend"]]\n\n\ndef _for_client',
             '    opt = b"\\0" + struct.pack("!HHIH", T_OPT, 1232, 0x8000 if q.get("do") else 0, 0) if q.get("edns") else b""\n    return struct.pack("!6H", q["id"], flags, 1, 0, 0, 1 if opt else 0) + query[12:q["qend"]] + opt\n\n\ndef _for_client'),
 ("commas", A, 'items = re.split(r"[,\\s]+", v)', 'items = re.split(r"[,\\s，、،;；]+", v)'),
 ("commas", "app/users.py", '        items = re.split(r"[,\\s]+", str(value or ""))\n    items = [d for d in items if d and not (old_v6', '        items = re.split(r"[,\\s，、،;；]+", str(value or ""))\n    items = [d for d in items if d and not (old_v6'),
 ("httpsttl", P, "        if reply is None:\n            return None\n        try:\n            ttl, offs = cache_ttl(reply)\n", "        if reply is None:\n            return None\n        if q[\"qtype\"] in (T_HTTPS, T_SVCB):          # ключи ECH браузер помнит столько же: правило по сайту, добавленное потом, не ждёт пять минут\n            try:\n                b = bytearray(reply)\n                for o in ttl_fields(reply)[1]:\n                    b[o:o + 4] = struct.pack(\"!I\", min(30, struct.unpack(\"!I\", b[o:o + 4])[0]))\n                reply = bytes(b)\n            except (ValueError, struct.error):\n                pass\n        try:\n            ttl, offs = cache_ttl(reply)\n"),
 ("stale", P, "        fresh, opened = conn is None, _OPENED.get()\n", "        fresh, opened = conn is None, _OPENED.get()\n        if not fresh and time.monotonic() - conn.used > STALE_AFTER:\n            return await self._doubted(conn, fn, opened)\n"),
 ("stale", P, "    async def once(self, fn):\n", '''    async def _doubted(self, conn, fn, opened):
        """Соединение простаивало: сервер или путь могли его забыть молча. Нет ответа за STALE_WAIT — рядом новое, а остальные того же возраста — прочь."""
        old = asyncio.ensure_future(fn(conn))
        new = None
        try:
            await asyncio.wait({old}, timeout=STALE_WAIT)
            if old.done() and not old.exception():
                conn.used = time.monotonic()
                (self.idle.append if conn.reusable else Conn.close)(conn)
                return old.result()
            for c in [c for c in self.idle if c.used <= conn.used]:
                self.idle.remove(c)
                c.close()
            if opened is not None:
                opened.append(1)
            new = await self.open_fn()
            task = asyncio.ensure_future(fn(new))
            try:
                await asyncio.wait({old, task} if not old.done() else {task}, return_when=asyncio.FIRST_COMPLETED)
                if old.done() and not old.exception() and not task.done():
                    return old.result()
                r = await task
                new.used = time.monotonic()
                if new.reusable:
                    self.idle.append(new)
                    new = None
                return r
            finally:
                task.cancel()
        finally:
            if not old.done() or old.exception():
                old.cancel()
                conn.close()
            if new is not None:
                new.close()

    async def once(self, fn):
'''),
 ("stale", P, "POOL_IDLE = 50.0 ", "STALE_AFTER, STALE_WAIT = 3.0, 1.0\nPOOL_IDLE = 50.0 "),
 ("hand", P, "            async def open_conn():\n                loop = asyncio.get_running_loop()\n", "            async def dial():\n                loop = asyncio.get_running_loop()\n"),
 ("hand", P, "            pool = self.pools[key] = Pool(open_conn)\n", """            async def open_conn():
                # рукопожатие молчит (по дороге режут часть новых соединений) — рядом ещё одно, до трёх; берём первое готовое
                tasks, n, err = {asyncio.ensure_future(dial())}, 1, None
                try:
                    while tasks:
                        done, _ = await asyncio.wait(tasks, timeout=DIAL_NEXT if n < 3 else None, return_when=asyncio.FIRST_COMPLETED)
                        for t in done:
                            tasks.discard(t)
                            if not t.exception():
                                return t.result()
                            err = t.exception()
                        if not done:
                            tasks.add(asyncio.ensure_future(dial()))
                            n += 1
                    raise err
                finally:
                    for t in tasks:
                        t.add_done_callback(lambda t: t.cancelled() or t.exception() or t.result().close())
                        t.cancel()
            pool = self.pools[key] = Pool(open_conn)
"""),
 ("hand", P, "POOL_IDLE = 50.0 ", "DIAL_NEXT = 1.0\nPOOL_IDLE = 50.0 "),
 ("next", P, "                    await asyncio.wait_for(loop.sock_connect(s, (server_ip, port)), ENC_TIMEOUT)\n", "                    # молчит рукопожатие, а после этого сервера есть кого спросить — не ждать полный срок\n                    limit = HAND_WAIT if _HURRY.get() else ENC_TIMEOUT\n                    await asyncio.wait_for(loop.sock_connect(s, (server_ip, port)), limit)\n"),
 ("next", P, "                    sock=s, ssl=self.ctx_doh if mode == \"doh\" else self.ctx, server_hostname=name), ENC_TIMEOUT)\n", "                    sock=s, ssl=self.ctx_doh if mode == \"doh\" else self.ctx, server_hostname=name), limit)\n"),
 ("next", P, "POOL_IDLE = 50.0 ", "HAND_WAIT = 1.5\nPOOL_IDLE = 50.0 "),
 ("port", E, "            time.sleep(0.5)\n            if proc.poll() is not None:", "            end = time.monotonic() + 5\n            while proc.poll() is None and not os.path.exists(DNS_BEAT) and time.monotonic() < end:\n                time.sleep(0.05)\n            if proc.poll() is not None:"),
]
if __name__ == "__main__":
    root, only = sys.argv[1], set(sys.argv[2:])
    for n, f, a, b in F:
        if only and n not in only or a == b: continue
        s = open(f"{root}/{f}", encoding="utf-8").read(); assert s.count(a) == 1, (n, f, s.count(a)); open(f"{root}/{f}", "w", encoding="utf-8").write(s.replace(a, b)); print("проба", n, f)
