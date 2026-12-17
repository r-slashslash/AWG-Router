"""Сообщения для интерфейса.

Бэкенд не хранит переводов: любое сообщение для человека — это ключ и параметры,
сериализуемые в JSON как {"$t": "ключ", "p": {...}}. Перевод на выбранный язык
делает браузер (каталог в static/i18n.js), там же — названия стран и склонения.
"""
from __future__ import annotations

import subprocess


class Msg:
    __slots__ = ("key", "p")

    def __init__(self, msg_key: str, /, **params):
        self.key = msg_key
        self.p = params

    def to_json(self) -> dict:
        return {"$t": self.key, "p": {k: to_json(v) for k, v in self.p.items()}}

    def __str__(self) -> str:  # для логов
        if not self.p:
            return self.key
        return self.key + " " + " ".join(f"{k}={v}" for k, v in self.p.items())

    __repr__ = __str__


def to_json(v):
    if isinstance(v, Msg):
        return v.to_json()
    if isinstance(v, (list, tuple)):
        return [to_json(x) for x in v]
    if isinstance(v, dict):
        return {k: to_json(x) for k, x in v.items()}
    return v


def msg_of(e: BaseException):
    """Сообщение из исключения: Msg, если оно было, иначе техническая строка."""
    m = getattr(e, "msg", None)
    if isinstance(m, Msg):
        return m
    if isinstance(e, subprocess.TimeoutExpired):
        # вместо «Command '['nsenter', '-t', '1', …]' timed out after 60 seconds» (Ч2а5.03): команда без обёртки панели
        cmd = [str(x) for x in e.cmd] if isinstance(e.cmd, (list, tuple)) else [str(e.cmd)]
        if cmd[0] == "nsenter" and "--" in cmd:
            cmd = cmd[cmd.index("--") + 1:]
        return f"{' '.join(cmd[:6])}: no answer in {e.timeout:g} s"[:300]
    return str(e)[:300]


class MsgError(Exception):
    def __init__(self, msg, *args):
        self.msg = msg if isinstance(msg, Msg) else Msg(msg, **(args[0] if args else {}))
        super().__init__(str(self.msg))
