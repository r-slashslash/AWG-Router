"""Настоящий вывод новой установки командой из README — с терминала, на все вопросы Enter. Адрес, пароль и секретный путь — выдуманные
(журнал GitHub видят все). Каждая строка — с секундами от начала: паузы для показа установки (gif.py)."""
import os
import pty
import re
import select
import sys
import time

ASK = re.compile(r"(Enter a number \[\d\]: |Panel port \[\d+\]: |Domain \(Enter[^\n]*\): |\[Y/n\]: )$")


def clean(s: str) -> str:
    s = re.sub(r"\b(?!127\.|10\.|1\.1\.|1\.0\.)\d{1,3}(?:\.\d{1,3}){3}\b", "203.0.113.5", s)
    s = re.sub(r"(Password: (?:\x1b\[\d*m)*)\S+", r"\1****", s)
    return re.sub(r"/[0-9a-f]{12}/", "/************/", s)


pid, fd = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", "-c", "cat /tmp/src/install.sh | bash"])
t0, line, asked = time.time(), "", ""
while True:
    r, _, _ = select.select([fd], [], [], 2)
    if r:
        try:
            data = os.read(fd, 65536).decode("utf-8", "replace")
        except OSError:
            break
        if not data:
            break
        line += data
        *done, line = line.split("\n")
        if done:
            asked = ""          # вопросы бывают одинаковые: «Enter a number [1]: » — трижды
        for x in done:
            x = x.rstrip("\r").split("\r")[-1]
            print(f"{time.time() - t0:6.1f}|{clean(x)}", flush=True)
    if ASK.search(line) and line != asked:
        asked = line
        time.sleep(0.3)
        os.write(fd, b"\n")
print(f"{time.time() - t0:6.1f}|{clean(line)}")
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
