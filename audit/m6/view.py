"""Что видит панель (стенд Ф2): одна строка из ответа /api/state."""
import json
import sys

try:
    d = json.load(sys.stdin)
except ValueError:
    print("panel=none")
    sys.exit()
if "_err" in d:
    print("panel=error:" + str(d["_err"])[:80])
    sys.exit()
t = d.get("target") or {}
e = d.get("engine") or {}
a = d.get("awg_engine") or {}
ups = ",".join("%s:%s" % (u.get("name"), u.get("state") or u.get("status") or u.get("health")) for u in d.get("upstreams") or [])
print("panel=%s target=%s/%s/exists=%s/off=%s/hand=%s target_error=[%s] last_error=[%s] server_engine=%s exits_now=%s exits=[%s]" % (
    (d.get("version") or {}).get("current"), t.get("kind"), t.get("container"), t.get("exists"), t.get("off"), t.get("hand"),
    str(d.get("target_error") or "")[:120], str(e.get("last_error") or "")[:120], a.get("server"), a.get("exits_now"), ups))
