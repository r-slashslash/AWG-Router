"""Стенд части 2б: POST большого тела в API панели (восстановление копии). Аргументы: база, пароль, путь, файл."""
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request

base, pw, path, body = sys.argv[1:5]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))


def call(p, data):
    try:
        r = urllib.request.Request(base + p, method="POST", headers={"Content-Type": "application/json"}, data=data)
        return op.open(r, timeout=180).read().decode()
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code} {e.read()[:300]!r}"


call("login", json.dumps({"password": pw}).encode())
with open(body, "rb") as f:
    print(path + ":", call(path, f.read()))
