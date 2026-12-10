#!/usr/bin/env python3
"""Файл пользователей стенда: N пользователей u1…uN, пароль, адрес (127.0.x.y по умолчанию)."""
import hashlib
import json
import secrets
import sys
n = int(sys.argv[1])
out = sys.argv[2]
base = sys.argv[3] if len(sys.argv) > 3 else "127.0.3"
a, b, c = (int(x) for x in base.split("."))
users, plain = {}, {}
for i in range(1, n + 1):
    k = i - 1
    addr = f"{a}.{b}.{c + k // 250}.{k % 250 + 1}"
    pw = secrets.token_hex(10)
    salt = secrets.token_hex(16)
    users[f"u{i}"] = {"salt": salt, "hash": hashlib.sha256(bytes.fromhex(salt) + pw.encode()).hexdigest(), "addr": addr}
    plain[f"u{i}"] = pw
json.dump({"users": users, "plain": plain}, open(out, "w"))
