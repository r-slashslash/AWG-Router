"""Стенд части 5б: панель, у которой модуль «режим хоста → контейнер» (app.leave --host) не проходит — оболочка установщика
должна остановить сервер AmneziaWG на хосте сама.
    python3 hl.py <копия кода>/app/leave.py"""
import sys

p = sys.argv[1]
t = open(p).read()
old = "    if a.host:\n        return leave_host()\n"
assert t.count(old) == 1, "leave_host call not found once"
t = t.replace(old, "    if a.host:\n        print('stand 5b: app.leave --host fails')\n        return 1\n")
open(p, "w").write(t)
print("patched", p)
