"""Вкладки и личная страница в node на маленькой странице (minidom.js): код — как есть, из app/static; сервер — функция SERVER(метод, путь,
тело) в самом тесте. page(…) — панель, share(…) — личная страница. → JSON того, что вернул code (async: можно ждать)."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app", "static")


def _read(*n) -> str:
    with open(os.path.join(STATIC, *n), encoding="utf-8") as f:
        return f.read()


def _body(name: str) -> str:
    return re.search(r"(?s)<body>(.*)</body>", _read(name)).group(1)


def _run(src: str):
    exe = shutil.which("node")
    if not exe:
        raise unittest.SkipTest("нет node")
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
        f.write(src)
    try:
        r = subprocess.run([exe, f.name], capture_output=True, text=True, timeout=30)
    finally:
        os.unlink(f.name)
    if r.returncode:
        raise AssertionError(r.stderr[-3000:])
    return json.loads(r.stdout)


def _js(*names) -> str:
    return "\n".join(_read(*n.split("/")).replace('"use strict";\n', "", 1) for n in names)


def _source(html: str, lang: str, js: str, code: str) -> str:
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "minidom.js"), encoding="utf-8") as f:
        dom = f.read()
    return dom + f"""
html.innerHTML = {json.dumps("<body>" + re.sub(r"(?s)<script.*?</script>", "", _body(html)) + "</body>")};
document.body = html.children[0];
STORE.set("awgr.lang", {json.dumps(lang)});
{js}
const wait = (ms = 0) => new Promise((r) => setTimeout(r, ms));
const LOG = [];          // запросы к серверу: [метод, путь, тело]
(async () => {{ {code} }})().then((r) => {{ process.stdout.write(JSON.stringify(r ?? null)); process.exit(0); }}, (e) => {{ console.error(e); process.exit(1); }});
"""


# сервер теста: SERVER(метод, путь, тело) → ответ; бросил {detail, field} — отказ. state — то, что отдаёт GET state (STATE можно менять)
_API = """
async function api(m, u, body) {
  if (m === "GET" && u === "state") return structuredClone(STATE);
  LOG.push([m, decodeURIComponent(u), body === undefined ? null : structuredClone(body)]);
  await null;
  return (await SERVER(m, decodeURIComponent(u), body)) || {};
}
"""


def page(code: str, state: dict, lang: str = "ru", srv: str = "return {};", tab: str = "clients"):
    """code — на открытой вкладке tab с состоянием state; TOASTS() — сообщения на экране, press(селектор) — нажать и дождаться."""
    names = re.findall(r'<script src="static/(js/[\w.]+)"', _read("index.html"))
    names.remove("js/start.js")
    js = _js("i18n.js", *names)
    assert js.count("async function api(") == 1
    js = js.replace("async function api(", "async function realApi(")
    return _run(_source("index.html", lang, js + f"""
let STATE = {json.dumps(state)};
{_API}
const SERVER = async (m, u, body) => {{ {srv} }};
const TOASTS = () => $$(".toast").map((x) => x.textContent);
const press = async (s) => {{ const e = typeof s === "string" ? $(s) : s; if (!e) throw new Error("нет " + s); await e.click(); await wait(5); }};
const set = (s, v) => {{ const e = $(s); e.value = v; e.fire("input"); e.fire("change"); }};
""", f"""
tab = {json.dumps(tab)};
await refresh();
{code}"""))


def share(code: str, srv: str, lang: str = "ru"):
    """Личная страница: srv — тело функции SERVER(устройство | null) → ответ /s/api/…"""
    js = "const themeDark = () => false;\n" + _js("i18n.js", "share.js")
    js = re.sub(r"(?m)^setInterval\(.*\n", "", js)
    return _run(_source("share.html", lang, f"""
const SERVER = async (dev) => {{ {srv} }};
const fetch = async (u, o) => {{ LOG.push([u, (o.headers || {{}})["X-Device"] || null]); const d = await SERVER((o.headers || {{}})["X-Device"] || null);
  return {{ ok: !!d, status: d ? 200 : 404, json: async () => structuredClone(d) }}; }};
{js}""", "await load(true);\n" + code))
