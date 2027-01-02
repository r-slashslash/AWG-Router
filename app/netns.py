"""Дело панели в сети другого процесса — маршрутизатора, сервера хоста — своим потоком, а не отдельной программой."""
from __future__ import annotations

import os
import socket
import sys
import threading


def inside(pid: int, fn, timeout: float):
    """fn() в сети процесса pid → её ответ; ошибка fn — ошибкой отсюда же; не кончила за timeout с — TimeoutError (поток доживёт свои
    сроки сам). Сеть у сокета та, в которой он создан, а setns меняет сеть своего потока, поэтому поток — отдельный; потоки, которые
    заведёт fn, — в той же сети. Проверка выходов отдельной программой на каждый стоила 9–18 МБ: у пятидесяти выходов раз в минуту —
    полгигабайта разом (Я4а.04)."""
    got: dict = {}

    def run():
        try:
            fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
            try:
                os.setns(fd, os.CLONE_NEWNET)
            finally:
                os.close(fd)
            got["v"] = fn()
        except Exception as e:  # noqa: BLE001 — о ней узнает тот, кто звал
            got["e"] = e
    th = threading.Thread(target=run, name="in-netns", daemon=True)
    th.start()
    th.join(timeout)
    if "e" in got:
        raise got["e"]
    if "v" not in got:
        raise TimeoutError(f"no answer in {timeout} s")
    return got["v"]


def gateway(pid: int) -> str | None:
    """Шлюз по умолчанию (IPv4) в сети процесса pid: у маршрутизатора это сам сервер — мост Docker. None — его там нет."""
    try:
        with open(f"/proc/{pid}/net/route") as f:
            for row in f.read().splitlines()[1:]:
                _, dst, gw, flags, _, _, _, mask = row.split()[:8]
                if dst == mask == "00000000" and int(flags, 16) & 2:                # RTF_GATEWAY; адрес — порядком байтов процессора
                    return socket.inet_ntoa(int(gw, 16).to_bytes(4, sys.byteorder))
    except (OSError, ValueError):
        pass
    return None
