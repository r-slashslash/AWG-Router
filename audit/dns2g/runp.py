"""dnsproxy.py (argv[1]) с настройками argv[2]: счётчики раз в 0,3 с, а не в STATS_EVERY (15 с); номер процесса — в
argv[3] (память — VmRSS и VmHWM по /proc снаружи)."""
import asyncio
import os
import runpy
import sys

with open(sys.argv[3], "w") as f:
    f.write(str(os.getpid()))
g = runpy.run_path(sys.argv[1], run_name="dnsproxy_st")
g["main"].__globals__["STATS_EVERY"] = 0.3
asyncio.run(g["main"](sys.argv[2]))
os._exit(0)
