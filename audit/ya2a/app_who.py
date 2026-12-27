"""Сайт стенда (ASGI, hypercorn: HTTP/1.1, 2 и 3): говорит, каким протоколом и к какому имени пришли; LABEL — где он стоит."""
import json, os
LABEL = os.environ["LABEL"]
async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            m = await receive()
            await send({"type": m["type"] + ".complete"})
            if m["type"] == "lifespan.shutdown": return
    if scope["type"] != "http": return
    h = {k.decode().lower(): v.decode() for k, v in scope["headers"]}; host = h.get("host") or h.get(":authority") or "?"
    cors = [(b"access-control-allow-origin", b"*"), (b"cache-control", b"no-store"), (b"timing-allow-origin", b"*")]
    if scope["path"] == "/big":
        await send({"type": "http.response.start", "status": 200, "headers": cors})
        for _ in range(int(scope["query_string"] or b"100")):
            await send({"type": "http.response.body", "body": b"x" * 65536, "more_body": True})
        await send({"type": "http.response.body", "body": b""}); return
    body = json.dumps({"label": LABEL, "http": scope["http_version"], "host": host, "from": (scope.get("client") or ["?"])[0], "port": (scope.get("client") or [0, 0])[1]}).encode() if scope["path"] == "/who" else b"<html><body>ok</body></html>"
    await send({"type": "http.response.start", "status": 200, "headers": cors + [(b"content-type", b"application/json" if scope["path"] == "/who" else b"text/html")]})
    await send({"type": "http.response.body", "body": body})
