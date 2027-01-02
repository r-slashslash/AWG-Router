"""Дело панели в сети другого процесса — маршрутизатора, сервера хоста — своим потоком, а не отдельной программой."""
from __future__ import annotations

import os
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
