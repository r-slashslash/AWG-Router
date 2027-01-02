"""1.27.0, этап 3.1, часть 2а — вкладки к «По умолчанию», правилам и «Напрямую» по протоколам (решения владельца 2026-12-19): строка
«По умолчанию» на каждый включённый протокол, «Для клиентов» в окне правила и пометка «только …», «По умолчанию для клиентов» в
окне выхода, «Через него идут: …», «Любой клиент …», «Напрямую — основной адрес»; включён один — вид прежний. Код вкладок идёт в
node на поддельной странице. Каждая защита проверена ломкой (скрипт вне репозитория).
python3 -m unittest tests.test_v127_s31c"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import panel, protos, srcaddr  # noqa: E402
from app.api import addrs as api_addrs, state as api_state  # noqa: E402
from app.store import Store  # noqa: E402

import test_v127_s31b as b  # noqa: E402

ALL = ("awg", "wg", "socks")
A1, A2, SYS = "198.51.100.7", "198.51.100.8", "203.0.113.5"

# страница: элементы по селектору создаются сами; $$ — только то, что положил тест. «const $» заменён, чтобы подставить свои
STUBS = r"""
"use strict";
const noop = () => {};
const EL = {}, LISTS = {}, LOG = { api: [], toast: [], mark: [] };
const mk = () => ({ value: "", checked: false, hidden: false, innerHTML: "", textContent: "", dataset: {}, style: {}, on: {},
  classList: { add: noop, remove: noop, toggle: noop, contains: () => false },
  addEventListener(k, f) { (this.on[k] = this.on[k] || []).push(f); }, setAttribute: noop, removeAttribute: noop, focus: noop,
  append: noop, remove: noop, contains: () => false, querySelector: () => null, querySelectorAll: () => [],
  closest: () => null, scrollIntoView: noop, close() { this.open = false; }, showModal() { this.open = true; }, options: [] });
const any = mk();
const document = { querySelector: () => any, querySelectorAll: () => [], addEventListener: noop, createElement: mk,
  documentElement: { ...mk(), style: { setProperty: noop } }, body: any, activeElement: null, title: "" };
const window = { addEventListener: noop, scrollTo: noop };
const location = { hash: "#routing" }, history = { replaceState: noop };
const localStorage = { getItem: () => null, setItem: noop }, sessionStorage = localStorage;
const matchMedia = () => ({ matches: false, addEventListener: noop });
const ResizeObserver = undefined;
const requestAnimationFrame = noop;
"""


def js(*names) -> str:
    out = []
    for n in names:
        with open(os.path.join(ROOT, "app", "static", *n.split("/")), encoding="utf-8") as f:
            out.append(f.read().replace('"use strict";\n', "", 1))
    return "\n".join(out)


def node(code: str, state: dict, lang: str = "ru"):
    """Код вкладок как есть (i18n.js, core.js и вкладки) и JSON из code (async — можно ждать)."""
    exe = shutil.which("node")
    if not exe:
        raise unittest.SkipTest("нет node")
    src = js("i18n.js", "js/core.js", "js/addrs.js", "js/clients.js", "js/clientrules.js", "js/routing.js", "js/exits.js", "js/overview.js")
    for a, c in (("const $ =", "let $ ="), ("const $$ =", "let $$ ="), ("async function api(", "async function realApi("),
                 ("function toast(", "function realToast("), ("function markField(", "function realMark("),
                 ("async function refresh(", "async function realRefresh(")):
        assert src.count(a) == 1, a
        src = src.replace(a, c)
    src = STUBS + src + f"""
LANG = {json.dumps(lang)};
S = {json.dumps(state)};
$ = (s) => (s in EL ? EL[s] : (EL[s] = mk()));
$$ = (s) => LISTS[s] || [];
async function api(m, u, body) {{ LOG.api.push([m, u, body]); return {{ config: "c" }}; }}
function toast(m) {{ LOG.toast.push(m); }}
function markField(e) {{ LOG.mark.push(e.field); }}
async function refresh() {{}}
(async () => {{ {code} }})().then((r) => {{ process.stdout.write(JSON.stringify(r)); process.exit(0); }},
  (e) => {{ console.error(e); process.exit(1); }});
"""
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
        f.write(src)
    try:
        r = subprocess.run([exe, f.name], capture_output=True, text=True, timeout=30)
    finally:
        os.unlink(f.name)
    if r.returncode:
        raise AssertionError(r.stderr[-2500:])
    return json.loads(r.stdout)


def up(i, name, **kw):
    return {"id": f"u{i}", "num": i, "name": name, "enabled": True, "fallback": "block", "quota_action": "notify", "kind": "awg",
            "health": {"healthy": True, "state": "up"}, "effective": i, "refs": [], "traffic": {}, "speed": [0, 0], "endpoint": "x:1", **kw}


def rule(rid, outbound, *ps, name="", lists=("n1",), **kw):
    return {"id": rid, "lists": list(lists), "outbound": outbound, "enabled": True, "comment": name, **({"protos": list(ps)} if ps else {}), **kw}


def bal(skip=(), fb="direct", on=True):
    return {"default": fb, "balance": {"on": on, "skip": list(skip)}}


def client(name, proto="awg", **kw):
    return {"public_key": name, "name": name, "ip": "10.8.1.9", "proto": proto, "default": "direct", "effective": "direct", "traffic": {},
            "policy": {"outbound": "inherit", "rules_mode": "inherit", "rules": [], "note": "", **kw}}


def state(default="up:u1", on=ALL, rules=(), clients=(), addrs=None, balance=None, members=(), **routes):
    """Ответ /api/state — то, что читают вкладки. members — рабочие выходы балансировки у каждого протокола."""
    r = {"default": default, "rules": list(rules), "protos": {p: v if isinstance(v, dict) else {"default": v} for p, v in routes.items()}}
    if balance:
        r["balance"] = balance
    return {"protos_on": list(on), "routing": r, "upstreams": [up(1, "NL"), up(2, "DE"), up(3, "US")], "clients": list(clients),
            "lists": [{"id": "n1", "kind": "manual", "name": "Office", "count": 2}, {"id": "n2", "kind": "manual", "name": "Home", "count": 1}],
            "settings": {"telegram": {}, "list_update_hours": 24}, "addrs": addrs or {"system": {"ip": SYS}, "out": [], "mains": {}, "main": ""},
            "balance": {"members": [], "protos": {p: {"members": list(members), "clients": {m: n + 1 for n, m in enumerate(members)} if p == "wg" else {}}
                                                  for p in ALL}},
            "proto_effective": {p: 1 for p in ALL}, "global_effective": 1, "month": "2026-12", "country_codes": [], "acct": {},
            "rule_traffic": {"state": "ok", "rules": {"_default": [1, 10], "_default_wg": [2, 20], "_default_socks": [4, 40]}},
            "hosts": None, "direct_traffic": {}, "events": [], "sni": None}


MAINS = {"system": {"ip": SYS}, "out": [{"ip": A1, "state": "ok"}, {"ip": A2, "state": "ok"}], "main": A1,
         "mains": {"awg": A1, "wg": A2, "socks": ""}}


def names(html: str) -> list[str]:
    return re.findall(r"<b>([^<]+)</b><div", html)


class RowsTest(unittest.TestCase):
    """Строки «По умолчанию» и что уходит на сервер (решения 1 и 2)."""

    def test_a_row_per_switched_on_protocol(self):
        for on, want in ((ALL, ["По умолчанию — клиенты AmneziaWG", "По умолчанию — клиенты WireGuard", "По умолчанию — клиенты SOCKS5"]),
                         (("wg", "socks"), ["По умолчанию — клиенты WireGuard", "По умолчанию — клиенты SOCKS5"]),
                         (("awg",), ["По умолчанию"]), (("wg",), ["По умолчанию"]), ((), ["По умолчанию"])):
            self.assertEqual(names(node("return viewRouting();", state(on=on))), want, on)

    def test_every_row_its_own_record(self):
        out = node('''return shownProtos().map((p) => [p, defaultRowHtml(p, defOf(p))]);''', state(wg="block", socks=bal(["u2"], "up:u3"), members=["u1", "u3"]))
        html = dict(out)
        self.assertRegex(html["awg"], r'id="g-default-awg".*value="up:u1" selected')
        self.assertRegex(html["wg"], r'id="g-default-wg".*value="block" selected')
        self.assertRegex(html["socks"], r'value="balance" selected')
        self.assertIn('id="g-bal-wg" hidden', html["wg"])
        self.assertRegex(html["socks"], r'id="g-bal-socks" ?>')
        self.assertRegex(html["socks"], r'(?s)id="g-bal-fb-socks".*value="up:u3" selected')
        self.assertRegex(html["socks"], r'data-bal="u1" checked')
        self.assertRegex(html["socks"], r'data-bal="u2" ?>')
        # сервер называет поле: default_wg
        self.assertIn('data-field="default_wg"', html["wg"])

    def test_clients_of_its_own_protocol_on_the_exits(self):
        s = state(balance={"on": True, "skip": []}, members=["u1", "u3"])
        a, w = node('return ["awg", "wg"].map((p) => balBox(defOf(p), p));', s)
        self.assertIn("0 клиентов", a)
        self.assertNotIn("2 клиента", a)
        self.assertIn("1 клиент", w)
        self.assertIn("2 клиента", w)
        self.assertIn("сейчас не работает", w)                       # DE — в балансировке, но не среди рабочих

    def test_not_saved_balancing_does_not_call_a_working_exit_down(self):
        html = node('return balBox(defOf("awg"), "awg");', state())
        self.assertNotIn("сейчас не работает", html)
        s = state()
        s["upstreams"][1]["health"] = {"healthy": False}
        self.assertEqual(node('return balBox(defOf("awg"), "awg");', s).count("сейчас не работает"), 1)

    def test_month_traffic(self):
        """У каждой строки — итог своего протокола; одна строка — за всех, как было до протоколов."""
        code = '''const el = (k) => ({ dataset: { rtr: k }, innerHTML: "" }); const all = [...viewRouting().matchAll(/data-rtr="([^"]+)"/g)].map((m) => el(m[1]));
            LISTS["[data-rtr]"] = all; fillRuleTraffic({}); return all.map((x) => x.innerHTML.replace(/<[^>]+>/g, ""));'''
        self.assertEqual(node(code, state()), [f"За месяц ↓ {n} Б ↑ {m} Б" for n, m in ((10, 1), (20, 2), (40, 4))])
        self.assertEqual(node(code, state(on=("awg",))), ["За месяц ↓ 70 Б ↑ 7 Б"])

    def body(self, change: dict, **kw):
        code = f'''const d = structuredClone(routingNow().rows), c = {json.dumps(change)};
            for (const p in c) Object.assign(d[p], c[p]); return defaultsBody(d);'''
        return node(code, state(**kw))

    OFF = {"on": False, "skip": []}

    def test_nothing_touched_sends_no_records(self):
        self.assertEqual(self.body({}), {"default": "up:u1", "balance": self.OFF})
        self.assertEqual(self.body({}, wg="block"), {"default": "up:u1", "balance": self.OFF})

    def test_a_visible_follower_stays_as_shown(self):
        """Сменили AmneziaWG — WireGuard и SOCKS5, шедшие следом, остаются на прежнем выходе: свои записи."""
        self.assertEqual(self.body({"awg": {"default": "up:u2"}}), {"default": "up:u2", "balance": self.OFF, "protos": {
            "wg": {"default": "up:u1", "balance": self.OFF}, "socks": {"default": "up:u1", "balance": self.OFF}}})
        # у WireGuard своя запись, его строку не трогали — не шлём
        self.assertEqual(self.body({"awg": {"default": "up:u2"}}, wg="block")["protos"], {"socks": {"default": "up:u1", "balance": self.OFF}})
        # SOCKS5 выключен, строки его нет — идёт за AmneziaWG дальше
        self.assertEqual(list(self.body({"awg": {"default": "up:u2"}}, on=("awg", "wg"))["protos"]), ["wg"])

    def test_one_changed(self):
        self.assertEqual(self.body({"wg": {"default": "block"}}), {"default": "up:u1", "balance": self.OFF,
                                                                    "protos": {"wg": {"default": "block", "balance": self.OFF}}})
        # своя запись стала как у AmneziaWG — это всё равно своя: дальше сама не поедет
        self.assertEqual(self.body({"wg": {"default": "up:u1"}}, wg="block")["protos"], {"wg": {"default": "up:u1", "balance": self.OFF}})

    def test_all_changed_alike_stay_one_record(self):
        self.assertNotIn("protos", self.body({p: {"default": "up:u3"} for p in ALL}))

    def test_single_row(self):
        """Строка на экране одна: её запись — та, по которой она и идёт."""
        self.assertEqual(self.body({"wg": {"default": "block"}}, on=("wg",)), {"default": "block", "balance": self.OFF})
        self.assertEqual(self.body({"wg": {"default": "block"}}, on=("wg",), wg="up:u2"),
                         {"default": "up:u1", "balance": self.OFF, "protos": {"wg": {"default": "block", "balance": self.OFF}}})
        self.assertEqual(self.body({"awg": {"default": "block"}}, on=(), wg="up:u2"), {"default": "block", "balance": self.OFF})

    def test_amneziawg_off_two_others_on(self):
        """AmneziaWG выключен, его строки нет: его запись не меняется, а тот, чью строку сменили, получает свою."""
        self.assertEqual(self.body({"wg": {"default": "block"}}, on=("wg", "socks")),
                         {"default": "up:u1", "balance": self.OFF, "protos": {"wg": {"default": "block", "balance": self.OFF}}})

    def test_rows_drawn_before_a_protocol_was_switched(self):
        """Нарисована одна строка, WireGuard включили с другого устройства: сохранение — запись для всех, а не «остальные прежние»."""
        got = node('S.protos_on = ["awg", "wg"]; return defaultsBody({ awg: { default: "block", balance: { on: false, skip: [] } } });', state())
        self.assertEqual(got, {"default": "block", "balance": self.OFF})

    def test_saving_rules_leaves_defaults(self):
        """Правила сохраняются сразу: черновик строк не уходит, protos — нет."""
        got = node('''routingDraft = structuredClone(routingNow()); routingDraft.rows.wg.default = "block"; routingDraft.strict = true;
            await saveRules([]); return [LOG.api, routingDirty()];''', state(balance={"on": True, "skip": ["u2"]}, socks="direct"))
        self.assertEqual(got, [[["PUT", "routing", {"rules": []}]], True])         # «По умолчанию» могли сменить с телефона: не посылать его (Я1а.05)

    def test_dirty(self):
        code = 'routingDraft = structuredClone(routingNow()); const a = routingDirty(); {} return [a, routingDirty()];'
        self.assertEqual(node(code.replace("{}", "routingDraft.rows.socks.balance.skip.push('u1');"), state()), [False, True])
        self.assertEqual(node(code.replace("{}", "routingDraft.strict = true;"), state()), [False, True])
        self.assertEqual(node(code.replace("{}", ""), state(wg=bal())), [False, False])


class RuleTest(unittest.TestCase):
    """«Для клиентов» и пометка «только …» (решение 3)."""

    def window(self, r, press=None, on=ALL, opts="", clients=()):
        """Открыть окно правила, нажать кнопки press, «Сохранить». → (есть ли кнопки и нажатые, что ушло, сообщения, поля с рамкой)"""
        code = f'''let sent = null;
            openModal2 = (title, body) => {{
              EL["#rw-for"] = body.includes('id="rw-for"') ? mk() : null;
              LISTS["[data-pp]"] = [...body.matchAll(/data-pp="(\\w+)" (checked)?/g)].map((m) => ({{ dataset: {{ pp: m[1] }}, checked: !!m[2] }}));
              for (const id of ["#rw-top", "#rw-quota", "#rw-rd"]) EL[id] = null;
              $("#rw-out").value = {json.dumps(r["outbound"])}; $("#rw-en").checked = true; }};
            ruleWindow({json.dumps(r)}, {{ title: "", okLabel: "", at: 5, ok: async (x) => {{ sent = x; }}, {opts} }});
            const was = LISTS["[data-pp]"].map((x) => [x.dataset.pp, x.checked]), press = {json.dumps(press)};
            if (press) LISTS["[data-pp]"].forEach((x) => {{ x.checked = press.includes(x.dataset.pp); }});
            await $("#rw-ok").onclick({{ target: {{}} }});
            return [was, sent && (sent.protos || "all"), LOG.toast, LOG.mark];'''
        return node(code, state(on=on, rules=[r], clients=clients))

    def test_buttons(self):
        new = rule("r1", "block")
        self.assertEqual(self.window(new)[:2], [[[p, True] for p in ALL], "all"])
        self.assertEqual(self.window(new, on=("awg", "wg"))[0], [["awg", True], ["wg", True]])
        self.assertEqual(self.window(new, on=("awg",))[:2], [[], "all"])              # один протокол — кнопок нет
        self.assertEqual(self.window(new, opts='pk: "c1",')[:2], [[], "all"])         # своё правило клиента
        self.assertEqual(self.window(rule("r1", "block"), opts='pick: { choices: [], hint: () => "" },')[0], [])

    def test_save(self):
        self.assertEqual(self.window(rule("r1", "block"), ["wg"])[1], ["wg"])
        self.assertEqual(self.window(rule("r1", "block", "wg"), ["awg", "wg", "socks"])[1], "all")
        self.assertEqual(self.window(rule("r1", "block", "wg"))[:2], [[["awg", False], ["wg", True], ["socks", False]], ["wg"]])
        # нажаты оба включённых — для всех, и для SOCKS5, который включат позже
        self.assertEqual(self.window(rule("r1", "block", "awg"), ["awg", "wg"], on=("awg", "wg"))[1], "all")

    def test_nobody(self):
        was, sent, toast, mark = self.window(rule("r1", "block"), [])
        self.assertIsNone(sent)
        self.assertEqual((toast, mark), (["Отметьте хотя бы один протокол"], ["rule_protos_5"]))

    def test_whom_it_leaves_out_is_always_seen(self):
        """Правило «только …» без нажатых кнопок менять нельзя молча: видна хоть одна не нажатая, и простое «Сохранить» ничего не меняет."""
        for ps, on in ((("awg",), ("awg",)), (("wg",), ("awg",)), (("awg", "wg"), ("awg", "wg")), (("awg", "wg"), ("awg",))):
            was, sent, _, _ = self.window(rule("r1", "block", *ps), on=on)
            self.assertTrue([p for p, c in was if not c], (ps, on))
            self.assertEqual(sent, list(ps), (ps, on))

    def test_mark(self):
        s = state(rules=[rule("a", "direct"), rule("b", "direct", "wg", name="Office 2"), rule("c", "block", "awg", "socks", lists=("n2",))])
        rows = node('return [ruleRowsHtml(S.routing.rules, "g"), rulesSummary(S.routing.rules)];', s)
        for html in rows:
            self.assertEqual(re.findall(r'tag-proto">([^<]+)<', html), ["только WireGuard", "только AmneziaWG, SOCKS5"])
        self.assertEqual(node('return rulesSummary(S.routing.rules);', s, "en").count("WireGuard only"), 1)

    def test_client_sees_and_copies_only_his_rules(self):
        s = state(rules=[rule("a", "direct", "awg"), rule("b", "direct", quota=5), rule("c", "block", "awg", "wg")])
        html, none, copy, dflt = node('''return [rulesSummary(S.routing.rules, "c", "wg"), rulesSummary(S.routing.rules.slice(0, 1), "c", "wg"),
            copyRules(S.routing.rules, "wg"), copyRules(S.routing.rules)];''', s)
        self.assertEqual(re.findall(r'rule-n">(\d)\.', html), ["2", "3"])             # номера — как на «Маршрутизации»
        self.assertNotIn("tag-proto", html)
        self.assertNotIn("<ol", none)
        self.assertEqual([(r["id"], "protos" in r, "quota" in r) for r in copy], [("b", False, False), ("c", False, False)])
        self.assertEqual([r["id"] for r in dflt], ["a", "b", "c"])

    def test_windows_pass_the_protocol(self):
        """Окно клиента и «Правила клиентов» копируют правила протокола этого клиента, «По умолчанию» — его."""
        src = {n: js("js/" + n) for n in ("clients.js", "clientrules.js")}
        self.assertEqual(sum(s.count("copyRules(S.routing.rules, c.ps)") for s in src.values()), 2)
        self.assertNotRegex("".join(src.values()), r"copyRules\(S\.routing\.rules\)|exitName\(S\.routing\.default\)")
        html = node("return clientRulesHtml();", state(wg="up:u3", clients=[client("w", "wg", rules_mode="custom"), client("a", rules_mode="custom")]))
        self.assertEqual(re.findall(r'value="inherit" selected ?>([^<]+)<', html), ["По умолчанию «US»", "По умолчанию «NL»"])

    def test_route_check(self):
        any_of = lambda **kw: re.findall(r'value="([^"]*)">([^<]+)<', node("return anyClientOptions();", state(**kw)))  # noqa: E731
        self.assertEqual(any_of(), [("", "Любой клиент AmneziaWG"), ("@wg", "Любой клиент WireGuard"), ("@socks", "Любой клиент SOCKS5")])
        self.assertEqual(any_of(on=("awg",)), [("", "Любой (общие правила)")])
        self.assertEqual(any_of(on=("wg",)), [("@wg", "Любой (общие правила)")])


class ExitTest(unittest.TestCase):
    """Окно выхода (решение 4) и «Через него идут: …» (решение 5)."""

    def window(self, uid, press=None, box=None, touch=True, **kw):
        code = f'''let html = "", body = null;
            openModal = (title, b) => {{ html = b; EL["#u-rdef"] = b.includes('id="u-rdef"') ? mk() : null; EL["#u-rdefs"] = b.includes('id="u-rdefs"') ? mk() : null;
              EL["#u-rdef, #u-rdefs"] = EL["#u-rdef"] || EL["#u-rdefs"]; EL["#u-bind"] = null;
              if (EL["#u-rdef"]) EL["#u-rdef"].checked = /id="u-rdef" checked/.test(b);
              const pp = [...b.matchAll(/data-pp="(\\w+)" (checked)?/g)].map((m) => ({{ dataset: {{ pp: m[1] }}, checked: !!m[2] }}));
              LISTS["[data-pp]"] = LISTS["#u-rdefs [data-pp]"] = pp; LISTS["#u-route input, #u-route textarea"] = [EL["#u-doms"] = mk()]; }};
            closeModal = noop;
            await editUpstream({json.dumps(uid)});
            const seen = [EL["#u-rdef"] && EL["#u-rdef"].checked, LISTS["[data-pp]"].filter((x) => x.checked).map((x) => x.dataset.pp)];
            const press = {json.dumps(press)}, box = {json.dumps(box)};
            if (press) LISTS["[data-pp]"].forEach((x) => {{ x.checked = press.includes(x.dataset.pp); }});
            if (box !== null) EL["#u-rdef"].checked = box;
            if ({json.dumps(touch)}) EL["#u-doms"].on.input.forEach((f) => f());
            if (press) LISTS["[data-pp]"].forEach((x) => {{ x.checked = press.includes(x.dataset.pp); }});
            await $("#u-save").onclick();
            const put = LOG.api.filter((x) => x[0] !== "GET").pop();
            return [seen, put[2].routing === undefined ? "none" : put[2].routing.default];'''
        return node(code, state(**kw))

    def test_buttons(self):
        self.assertEqual(self.window("u1", wg="block"), [[None, ["awg", "socks"]], "none"])     # не тронуты — и в запросе нет (Я4а.01)
        self.assertEqual(self.window("u1", ["wg"], wg="block")[1], {"awg": False, "wg": True, "socks": False})
        self.assertEqual(self.window("u1", ["awg"], wg="block")[1], {"socks": False})
        self.assertEqual(self.window("u1", [], on=("awg", "wg"))[1], {"awg": False, "wg": False})
        # резерв балансировки — не «По умолчанию»: кнопка не нажата, иначе простое «Сохранить» выключило бы балансировку
        self.assertEqual(self.window("u1", balance={"on": True, "skip": []}, wg="up:u1")[0], [None, ["wg"]])

    def test_one_protocol_keeps_the_checkbox(self):
        self.assertEqual(self.window("u1", on=("awg",)), [[True, []], "none"])
        self.assertEqual(self.window("u1", on=("awg",), box=False)[1], False)
        self.assertEqual(self.window("u2", on=("awg",), box=True), [[False, []], True])
        self.assertEqual(self.window("u3", on=("wg",), wg="up:u3", box=False), [[True, []], False])       # его запись, а не AmneziaWG
        self.assertEqual(self.window("u1", on=("awg",), balance={"on": True, "skip": []})[0], [False, []])    # резерв балансировки (Щ4.03)

    def test_nothing_touched_sends_no_routing(self):
        self.assertEqual(self.window("u1", touch=False)[1], "none")

    def test_new_exit(self):
        """Новый выход AWG — «По умолчанию» у тех, у кого сейчас «Напрямую»; ни у кого — routing не шлём."""
        self.assertEqual(self.window(None, touch=False, default="direct", wg="block"), [[None, ["awg", "socks"]], {"awg": True, "socks": True}])
        self.assertEqual(self.window(None, touch=False, default="direct", balance={"on": True, "skip": []}, wg="block"), [[None, []], "none"])
        self.assertEqual(self.window(None, touch=False, default="direct", on=("awg",)), [[True, []], True])
        self.assertEqual(self.window(None, touch=False, on=("awg",)), [[False, []], "none"])

    def through(self, i=0, lang="ru", s=None, **kw):
        s = s or state(**kw)
        return re.sub(r"<[^>]+>|[\u2068\u2069]", "", node(f"return throughHtml(S.upstreams[{i}]);", s, lang))

    def test_whose_traffic(self):
        self.assertEqual(self.through(), "Через него идут: трафик по умолчанию")                  # все одинаково — без имён
        self.assertEqual(self.through(on=("awg",)), "Через него идут: трафик по умолчанию")
        self.assertEqual(self.through(wg="block"), "Через него идут: по умолчанию — клиенты AmneziaWG, SOCKS5")
        self.assertEqual(self.through(1), "")
        self.assertEqual(self.through(on=("wg", "socks"), wg="block"), "Через него идут: по умолчанию — клиенты SOCKS5")

    def test_balancing(self):
        s = {"wg": bal(["u2"], "up:u2")}
        self.assertEqual(self.through(2, **s), "Через него идут: балансировка клиентов WireGuard")
        self.assertEqual(self.through(0, **s), "Через него идут: по умолчанию — клиенты AmneziaWG, SOCKS5; балансировка клиентов WireGuard")
        self.assertEqual(self.through(1, **s), "Резерв балансировки клиентов WireGuard")           # не в ней, но куда при её отказе
        self.assertEqual(self.through(2, balance={"on": True, "skip": []}), "Через него идут: балансировка")

    def test_rules_clients_and_reserve(self):
        s = state("block", rules=[rule("a", "up:u1", "awg", "socks", name="Work"), rule("b", "up:u1", lists=("n1", "n2")), rule("c", "up:u1", enabled=False),
                                  rule("d", "up:u2", balance=["u2", "u1"], balance_fb="up:u3"), rule("e", "block", quota_action="up:u3", name="Q")],
                  clients=[client("Dad", outbound="up:u1"), client("Mum", rules_mode="custom", rules=[rule("x", "up:u1", name="TV")]),
                           client("Old", rules=[rule("y", "up:u1")])])
        s["upstreams"][1].update(fallback="up:u1")
        s["upstreams"][2].update(quota=5, quota_action="up:u1")
        s["settings"]["telegram"] = {"enabled": True, "via": "up:u1"}
        self.assertEqual(self.through(s=s), "Через него идут: правило «Work» (AmneziaWG, SOCKS5); правило «Office +1»; правило «Office»; клиент Dad; "
                                            "правило TV клиента Mum; уведомления в Telegram. Резерв у «DE»; лимит у «US»")
        self.assertEqual(self.through(2, s=s), "Резерв правила «Office»; резерв правила «Q»")
        self.assertEqual(self.through(s=s, lang="zh").count("。"), 1)

    def test_rule_of_a_switched_off_protocol_sends_nobody(self):
        self.assertEqual(self.through(default="block", on=("awg",), rules=[rule("a", "up:u1", "wg")]), "")
        self.assertEqual(self.through(default="block", on=("awg", "wg"), rules=[rule("a", "up:u1", "wg", "socks", name="R")]), "Через него идут: правило «R» (WireGuard)")

    def test_count_on_the_card(self):
        self.assertEqual(node("return S.upstreams.map(balCount);", state(wg=bal(), members=["u1", "u3"])), [1, None, 2])
        self.assertEqual(node("return S.upstreams.map(balCount);", state(on=("awg",), wg=bal(), members=["u1", "u3"])), [None, None, None])


class OverviewTest(unittest.TestCase):
    def lines(self, lang="ru", eff=None, **kw):
        s = state(**kw)
        s["proto_effective"].update(eff or {})
        return [re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", x)).strip() for x in node("return defaultLines();", s, lang).split("</div>") if x]

    def test_one_line_while_all_go_alike(self):
        self.assertEqual(self.lines(), ["По умолчанию — NL"])
        self.assertEqual(self.lines(on=("awg",), wg="block"), ["По умолчанию — NL"])              # выключенный не в счёт
        self.assertEqual(self.lines(balance={"on": True, "skip": []}, members=["u3", "u1"]), ["По умолчанию — балансировка: NL US"])
        self.assertEqual(self.lines(balance={"on": True, "skip": []}, default="direct", eff=dict.fromkeys(ALL, "direct")),
                         ["По умолчанию — балансировка, но все её выходы недоступны: Напрямую"])

    def test_a_line_each(self):
        self.assertEqual(self.lines(wg="block", eff={"wg": "block"}), ["По умолчанию, AmneziaWG — NL", "По умолчанию, WireGuard — Блокировать", "По умолчанию, SOCKS5 — NL"])
        self.assertEqual(self.lines(on=("awg", "wg"), wg=bal(), members=["u1", "u2"])[1], "По умолчанию, WireGuard — ⚖ NL · DE")
        self.assertEqual(self.lines(on=("awg", "wg"), wg=bal(), eff={"wg": "direct"})[1],
                         "По умолчанию, WireGuard — балансировка, но все её выходы недоступны: Напрямую")

    def test_same_choice_different_address(self):
        """«Напрямую» у обоих, а адреса разные — это не одно и то же."""
        got = self.lines(on=("awg", "wg"), default="direct", addrs=MAINS, eff={"awg": "direct@" + A1, "wg": "direct@" + A2})
        self.assertEqual(got, [f"По умолчанию, AmneziaWG — Напрямую — {A1}", f"По умолчанию, WireGuard — Напрямую — {A2}"])


class DirectTest(unittest.TestCase):
    """«Напрямую — основной адрес», где основные адреса протоколов разные (решение 7)."""

    def opts(self, sel, ps, **kw):
        return node(f"return directOptions({json.dumps(sel)}, {json.dumps(ps)}).map((x) => x.slice(0, 2));".replace("null", "undefined"), state(addrs=MAINS, **kw))

    def test_places(self):
        self.assertEqual(self.opts("direct", None), [["direct", "Напрямую — основной адрес"], ["direct@system", f"Напрямую — {SYS}"],
                                                     ["direct@" + A1, f"Напрямую — {A1}"], ["direct@" + A2, f"Напрямую — {A2}"]])
        self.assertEqual(self.opts("direct", ["wg"]), [["direct", f"Напрямую — {A2}"], ["direct@system", f"Напрямую — {SYS}"], ["direct@" + A1, f"Напрямую — {A1}"]])
        self.assertEqual(self.opts("direct", ["socks"])[0], ["direct", f"Напрямую — {SYS}"])
        self.assertEqual(len(self.opts("direct", ["socks"])), 3)                                   # адрес системы — один раз
        self.assertEqual(self.opts("direct", None, on=("awg",))[0], ["direct", f"Напрямую — {A1}"])            # выключенный не в счёт
        self.assertEqual(self.opts("direct", ["wg"], on=("awg",))[0], ["direct", f"Напрямую — {A2}"])          # место только его

    def test_one_address_as_before(self):
        for sel, ps in (("direct", None), ("direct", ["wg"])):
            self.assertEqual(node(f"return directOptions({json.dumps(sel)}, {json.dumps(ps)} || undefined).map((x) => x.slice(0, 2));", state()), [["direct", "Напрямую"]])

    def test_effective_is_not_a_fallback(self):
        got = node(f'''return [effChip("direct@{A2}", "direct", "wg"), effChip("direct", "direct", "socks"), effChip("direct@{A1}", "direct"), effChip("direct", "direct", "wg")];''',
                   state(addrs=MAINS))
        self.assertEqual(["fallback" in x for x in got], [False, False, False, True])
        self.assertIn(A2, got[0])
        self.assertIn(SYS, got[1])

    def test_system_address_of_a_protocol_with_its_own_main(self):
        """Основной только у WireGuard, а клиент его выбрал адрес системы: фактический «direct» — адрес системы, а не A2."""
        s = state(addrs={**MAINS, "main": "", "mains": {"awg": "", "wg": A2, "socks": ""}})
        self.assertIn(SYS, node('return effChip("direct", "direct@system", "wg");', s))

    def test_choice_lists(self):
        """Выбор выхода у строки «По умолчанию», в правиле и в его лимите — с адресом тех, чьё это место."""
        row, rq = node('return [defaultRowHtml("wg", defOf("wg")), quotaOptions({ id: null, quota_action: "notify" }, ["wg"])];', state(addrs=MAINS))
        self.assertEqual(re.findall(r'value="direct" [^>]*>([^<]+)<', row), [f"Напрямую — {A2}"] * 2)
        self.assertEqual(re.findall(r'value="direct" [^>]*>([^<]+)<', rq), [f"Напрямую — {A2}"])

    def test_chips(self):
        s = state(addrs=MAINS, rules=[rule("a", "direct"), rule("b", "direct", "wg")])
        html = node('return [S.routing.rules.map((r) => ruleOutChip(r)), rulesSummary(S.routing.rules, "c", "wg"), insteadChip({ ...S.upstreams[0], fallback: "direct", effective: "direct@' + A1 + '" })];', s)
        self.assertIn("основной адрес", html[0][0])
        self.assertIn(A2, html[0][1])
        self.assertEqual(html[1].count(A2 + "</bdi>"), 2)                  # у клиента WireGuard — его адрес, а не «основной адрес»
        self.assertIn("основной адрес", html[2])

    def test_main_marks_in_the_address_block(self):
        s = {**state(addrs={**MAINS, "uses": {}}), "hosts": {"default": SYS, "choices": [SYS], "by_proto": {p: {"default": SYS, "choices": [SYS], "extra": []} for p in ALL}}}
        self.assertEqual(re.findall(r'pill">([^<]+)<', node("return serverAddrsHtml();", s))[1:], ["основной — SOCKS5", "основной — AmneziaWG", "основной — WireGuard"])
        s["addrs"]["mains"] = dict.fromkeys(ALL, A1)
        self.assertEqual(re.findall(r'pill">([^<]+)<', node("return serverAddrsHtml();", s))[1:], ["основной"])


class ServerTest(unittest.TestCase):
    """Чего вкладкам не хватало в ответах сервера."""

    def setUp(self):
        b.ApiTest.setUp(self)

    tearDown, on, put, defaults, window = (getattr(b.ApiTest, n) for n in ("tearDown", "on", "put", "defaults", "window"))
    on = staticmethod(b.ApiTest.on)

    def test_state(self):
        self.assertEqual(api_state._state_view()["protos_on"], ["awg", "wg"])
        panel.store.mutate(self.on())
        self.assertEqual(api_state._state_view()["protos_on"], [])

    def addrs(self):
        def fn(st):
            st["settings"].update(out_hosts=[A1], out_main=A1)
            protos.edit(st, "wg").update(out_hosts=[A2], out_main=A2)
            st.update(clients={})                       # общее состояние прогона несёт места других тестов
            st["settings"]["telegram"] = {}
            st["routing"].update(default="direct", rules=[b.rule("q", "ru", "direct"), b.rule("w", "ru", "direct", "wg")])
        panel.store.mutate(fn)

    def test_mains(self):
        self.addrs()
        v = api_state._state_view()["addrs"]
        self.assertEqual(v["mains"], {"awg": A1, "wg": A2, "socks": ""})
        # общее «Напрямую» стоит на обоих адресах: на каждом — своё число мест
        st = panel.store.snapshot()
        exits = sum(srcaddr.is_direct(u.get("fallback")) for u in st["upstreams"])
        self.assertEqual((v["uses"][A1]["direct_n"], v["uses"][A2]["direct_n"]), (2 + exits, 3 + exits))

    def test_address_window_says_when_they_differ(self):
        self.addrs()
        at = {d["key"]: (d["addr"], d["mains"]) for d in api_addrs.addr_places(None)["direct"]}
        self.assertEqual((at["default"], at["rule:q:outbound"], at["rule:w:outbound"]), ((A1, True), (A1, True), (A2, False)))
        panel.store.mutate(self.on("awg"))
        self.assertEqual({d["key"]: d["mains"] for d in api_addrs.addr_places(None)["direct"]}["default"], False)

    def test_checkbox_leaves_the_record_of_a_switched_off_protocol(self):
        """Включён один AmneziaWG, у выключенного WireGuard — своя запись на этот выход: снятая галочка не уводит его «Напрямую»."""
        self.put(default=self.x, protos={"wg": {"default": self.x}})
        panel.store.mutate(self.on("awg"))
        self.assertEqual(self.window(False), {"awg": "direct", "wg": self.x, "socks": None})
        self.assertEqual(self.window(True, 1), {"awg": self.y, "wg": self.x, "socks": None})
        panel.store.mutate(self.on("wg"))
        self.assertEqual(self.window(False), {"awg": self.y, "wg": "direct", "socks": None})

    def test_records_have_names_when_there_are_several(self):
        st = b.state("up:u1")
        self.assertEqual([m.key for m in Store.outbound_refs(st, "up:u1")], ["ref.default"])
        st = b.state("up:u1", wg="up:u1")
        st["settings"]["socks"] = {"on": False}
        self.assertEqual([m.p["proto"] for m in Store.outbound_refs(st, "up:u1")], ["AmneziaWG", "WireGuard"])
        st["settings"]["socks"] = {"on": True}                  # идёт следом за AmneziaWG — назван вместе с ним
        self.assertEqual([m.p["proto"] for m in Store.outbound_refs(st, "up:u1")], ["AmneziaWG, SOCKS5", "WireGuard"])


if __name__ == "__main__":
    unittest.main()
