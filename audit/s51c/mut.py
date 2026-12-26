"""Поломки: каждая защита части 2 этапа 5.1 ломается в копии — тест обязан покраснеть. python3 audit/s51c/mut.py [подстрока имени]"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
P, B = "tests.test_v127_presets", "tests.test_v127_backup.PrevReleaseTest"
R, L, D, C = "app/api/routing.py", "app/lists.py", "app/domains.py", "app/countries.py"
JR, JO, JC = "app/static/js/routing.js", "app/static/js/overview.js", "app/static/js/core.js"
M = [  # (имя, файл, что, на что, тесты)
    ("пометки не снимаются", D, 's, tags = _untag(_bare(line))\n    if not s:', 's, tags = _bare(line), []\n    if not s:', P),
    ("«&группа» не пометка", D, "[@&][!\\w-]+)+", "[@][!\\w-]+)+", P),
    ("зона «пишите»", D, 'whole and tail or tags and "." not in tok', "whole and tail", P),
    ("почта — сайт", D, "[@&][!\\w-]+)+", "[@&][!\\w.-]+)+", P),
    ("пометки в хранимом", D, "            got = [bare[0]] ", "            got = [line] ", P),
    ("пометки в хранимом — 1.26.0", D, "            got = [bare[0]] ", "            got = [line] ", B),
    ("need не проверяется", D, "need <= (tags := set(_untag(_bare(line))[1]))", "(tags := set(_untag(_bare(line))[1])) is not None", P),
    ("no не проверяется", D, " and not no & tags", "", P),
    ("include с пробелами", D, "_INCLUDE.fullmatch(name", "_INCLUDE.match(name", P),
    ("include: папка", D, 'r"[A-Za-z0-9!._-]+")        # имя', 'r"[A-Za-z0-9!._/:-]+")        # имя', P),
    ("include не читается", L, "todo += [(_beside", "[] and [(_beside", P),
    ("отбор не складывается", L, "need | a, no | b", "a, b", P),
    ("циклы", L, "dict.fromkeys(todo) if x not in seen]", "dict.fromkeys(todo)]", P),
    ("один файл дважды", L, "for x in todo) if u not in texts]", "for x in todo)]", P),
    ("число файлов", L, "if len(new) > (room := INCLUDE_MAX + 1 - len(texts)):", "if len(new) > (room := 10 ** 9):", P),
    ("срок", L, "            if time.monotonic() > end:\n", "            if False:\n", P),
    ("общий объём", L, "            if size > DOMAINS_FETCH_MAX:\n                raise TooLarge(f\"larger than {DOMAINS_FETCH_MAX // 2**20} MB\")\n            step", "            step", P),
    ("404 — ошибка", L, "and _http(got) not in (404, 410)", "", P),
    ("код через выход не читается", L, "return int(m[-1]) if m else None", "return None", P),
    ("код urllib не читается", L, 'if isinstance(code := getattr(e, "code", None), int):', "if code := None:", P),
    ("сбой рядом молча", L, 'errors.append(str(got) if "too slow"', 'str(str(got) if "too slow"', P),
    ("хвост ссылки", L, 'quote(name, safe="!"), u.query, ""', 'quote(name, safe="!"), "", ""', P),
    ("«!» в имени", L, 'quote(name, safe="!")', 'quote(name, safe="")', P),
    ("пустой файл из одних include", L, "            got, missed = _site_file(url)", "            got, missed = _site_file(url)\n            got = got if domains.parse(_fetch(url)) else []", P),
    ("занят — без повтора", L, "for pause in (*RETRY, None):", "for pause in (None,):", P),
    ("повтор всегда", L, "or _http(e) not in (429, 500, 502, 503, 504) ", "", P),
    ("дорога не помнится", L, "    _alt_sites[site] = (time.monotonic() + ALT_FOR, why)\n", "", P),
    ("дорога помнится навсегда", L, "if not alt or time.monotonic() >= until:", "if not alt or not until:", P),
    ("выход не дошёл — напрямую не пробовать", L, "            _alt_sites.pop(site, None)\n", "            pass\n", P),
    ("404 через выход забывает дорогу", L, "if _http(e2) is None:", "if True:", P),
    ("выхода нет, а дорога помнится", L, "if not alt or time.monotonic() >= until:", "if time.monotonic() >= until:", P),
    ("ответ с ошибкой не закрыт", L, "            _shut(e)\n            return e", "            return e", P),
    ("занятый ответ не закрыт", L, "                raise\n            _shut(e)\n", "                raise\n", P),
    ("по одному", L, "ThreadPoolExecutor(INCLUDE_POOL)", "ThreadPoolExecutor(1)", P),
    ("страна — в начало", R, "len(rules) if last else 0", "0", P),
    ("IP — в конец", R, "len(rules) if last else 0", "len(rules)", P),
    ("назад в конец", R, "if last and not all(map(country, tail))", "if False", P),
    ("чужие страны — чужие", R, "if last and not all(map(country, tail))", "if last", P),
    ("вписанное человеком", R, "**{k: old[k] for k in KEEP_ON_APPLY if old and k in old}", '**({"id": old["id"]} if old else {})', P),
    ("DNS страны", R, '{"dns": list(p["dns"])}, True)', "{}, True)", P),
    ("включить", R, '"outbound": out, "enabled": True, **dns}', '"outbound": out, "enabled": old["enabled"] if old else True, **dns}', P),
    ("включить с другими списками", R, '{**dns, **old, "enabled": True}', "{**dns, **old}", P),
    ("свой DNS с другими списками", R, '{**dns, **old, "enabled": True}', '{**old, **dns, "enabled": True}', P),
    ("с другими списками — не узнать", R, 'if old and len(old["lists"]) > 1:', "if False:", P),
    ("через выход — второе", R, 'return one and only(x["lists"][0]) and not x.get("protos")', "return False", P),
    ("для протокола — тронуть", R, 'return one and only(x["lists"][0]) and not x.get("protos")', 'return one and only(x["lists"][0])', P),
    ("для протокола с другими списками", R, 'return one or not x.get("protos")', "return True", P),
    ("дубли", R, "[x for x in part if x is not old and not (ours(x)", "[x for x in part if x is not old and not (False", P),
    ("свой список через выход", R, 'and not sites(lid)[1],\n', ',\n', P),
    ("своя вторая ссылка", R, "check(lid) and all(map(countries.is_ipcheck, sites(lid)[0]))", "check(lid)", P),
    ("дописанные зоны", R, "set(zones) <= set(sites(lid)[1])", "zones == sites(lid)[1]", P),
    ("предел до записи", R, "    _ready_rules(store.snapshot(), what, name, texts)            #", "    #", P),
    ("DNS не включается", R, '            engine.srv.update_server({"panel_dns": True})\n', "            pass\n", P),
    ("DNS для проверки IP", R, 'dns_on = what != "ip" and not', "dns_on = not", P),
    ("вопрос не задаётся", R, 'if body.get("confirm") is False and (q', 'if False and (q', P),
    ("вопрос второй раз", R, 'if body.get("confirm") is False and (q', 'if (q', P),
    ("чужая страна", R, 'if what != "ip" and (not isinstance(what, str) or what not in countries.PRESETS)', "if False", P),
    ("списки не скачиваются", R, "    for lid in made:\n", "    for lid in []:\n", P),
    ("ненужный список остаётся", R, "return made, drop_unused_lists(st, before - rule_lists(r[\"rules\"]))", "return made, []", P),
    ("ссылка с хвостом", C, "urlsplit(url).path", "url", P),
    ("похожее имя", C, '[-1] == IPCHECK_FILE', '[-1].startswith(IPCHECK_FILE)', P),
    ("окно: порядок стран", JR, "COUNTRY_ORDER[LANG] || COUNTRY_ORDER.ru", "COUNTRY_ORDER.ru", P),
    ("окно: галочка дважды", JR, 'if (!b.textContent.startsWith("✓")) b.text', "b.text", P),
    ("окно: вопрос пропущен", JR, "if (r.confirm) r =", "if (false) r =", P),
    ("окно: DNS — слова всегда", JR, 'if (r.dns_on) toast', "toast", P),
    ("окно: кнопки остаются запертыми", JR, "    all.forEach((x) => { x.disabled = false; });\n", "", P),
    ("окно: отказ молча", JR, "    } catch (e) { toast(e.message, true); }\n    all.for", "    } catch (e) { }\n    all.for", P),
    ("Маршрутизация без кнопки", JR, "</button>${readyBtn()}</div>", "</button></div>", P),
    ("Обзор: кнопка всегда", JO, 'S.routing.rules.length ? "" : `<div style="margin-top:10px">${readyBtn', 'false ? "" : `<div style="margin-top:10px">${readyBtn', P),
    ("Обзор: кнопка не нажимается", JO, "  bindReady();\n", "", P),
    ("имя на языке панели", JC, 'if (isCheckers(l)) return t("cp.ipcheck");', "", P),
    ("«Домены Сайты …»", JC, "return isCheckers(l) ? name : th(", "return th(", P),
    ("балансировка — прежний выход", JR, 'was.balance.on ? was.default : "block"', "was.default", P),
    ("сохранённая балансировка — Блокировать", JR, 'was.balance.on ? was.default : "block"', '"block"', P),
]
only, bad = "".join(sys.argv[1:2]), 0
with tempfile.TemporaryDirectory() as tmp:
    for d in ("app", "tests", "tools"):
        shutil.copytree(os.path.join(ROOT, d), os.path.join(tmp, d), ignore=shutil.ignore_patterns("__pycache__"))
    for name, path, a, b, tests in M:
        if only not in name:
            continue
        f = os.path.join(tmp, path)
        src = open(f, encoding="utf-8").read()
        if src.count(a) < 1:
            print("НЕТ СТРОКИ", name)
            bad += 1
            continue
        open(f, "w", encoding="utf-8").write(src.replace(a, b, 1))
        try:
            r = subprocess.run([sys.executable, "-B", "-m", "unittest", "-f", tests], cwd=tmp, capture_output=True, text=True, timeout=25)
        except subprocess.TimeoutExpired:       # без защиты от кругов — вечный цикл
            r = subprocess.CompletedProcess([], 1, "", "FAIL: вечный (цикл)")
        open(f, "w", encoding="utf-8").write(src)
        fails = [x.split(" ")[1] for x in r.stderr.splitlines() if x.startswith(("FAIL:", "ERROR:"))]
        if r.returncode == 0:
            bad += 1
        print("ok    " if r.returncode else "НЕ ПОЙМАНО", name, "→", ", ".join(sorted(set(fails)))[:110], flush=True)
print("не поймано:", bad, "из", sum(only in m[0] for m in M))
