"""Поломки защит части 3 (сверх 74 поломок стенда 51c). python3 mut3.py <папка кода> <куда tsv> <номер>/<всего> [--all] [имена…]
Сперва — тесты, которые выполняют это место; --all — весь набор файлами, до первого красного."""
import os, re, shutil, subprocess, sys, tempfile, glob
L, D, C, R, K, E, P, T, RT, S = ("app/lists.py", "app/domains.py", "app/countries.py", "app/api/routing.py", "app/checks.py", "app/engine/__init__.py", "app/panel.py", "app/tgreq.py", "app/engine/routes.py", "app/store.py")
M = [  # (имя, файл, что, на что)
 ("wide-min", L, "WIDE_MIN = 8 ", "WIDE_MIN = 0 "),
 ("wide-min-country", L, "nets = parse_cidrs(_fetch(url), WIDE_MIN)\n                if nets:\n                    return nets\n                errors.append(f\"{url", "nets = parse_cidrs(_fetch(url))\n                if nets:\n                    return nets\n                errors.append(f\"{url"),
 ("wide-min-asn", L, "nets = parse_cidrs(_fetch(tpl.format(asn=asn)), WIDE_MIN)", "nets = parse_cidrs(_fetch(tpl.format(asn=asn)))"),
 ("wide-min-ripe", L, 'for p in data["data"]["prefixes"]), WIDE_MIN)', 'for p in data["data"]["prefixes"]))'),
 ("wide-min-url", L, "_packed(text, WIDE_MIN, packed)", "_packed(text, 0, packed)"),
 ("country-first-only", L, "        for tpl in COUNTRY_SOURCES:", "        for tpl in COUNTRY_SOURCES[:1]:"),
 ("country-empty-ok", L, "                if nets:\n                    return nets\n                errors.append(f\"{url", "                if True:\n                    return nets\n                errors.append(f\"{url"),
 ("asn-no-ripe", L, "        data = json.loads(_fetch(RIPESTAT_URL.format(asn=asn), lines=False))", "        raise ValueError"),
 ("asn-one-fails-ok", L, 'raise ListError(Msg("list.asn_failed"', 'return Nets()\n    raise ListError(Msg("list.asn_failed"'),
 ("url-empty-ok", L, "        del packed\n        if not nets:", "        del packed\n        if False:"),
 ("url-one-link", L, 'for url in domains.links(lst["source"]):', 'for url in domains.links(lst["source"])[:1]:'),
 ("cut-tail", L, "    if framed or not text or text.endswith(", "    if True or not text or text.endswith("),
 ("cut-short", L, "        if cl.isascii() and cl.isdigit() and len(data) < int(cl):", "        if False:"),
 ("limit", L, "        if len(data) > limit:                      #", "        if False:                      #"),
 ("limit-head", L, "        if cl.isascii() and cl.isdigit() and int(cl) > limit:", "        if False:"),
 ("deadline", L, "        if time.monotonic() > deadline:", "        if False:"),
 ("status", L, "        if r.status != 200:", "        if False:"),
 ("own-address", L, "with srcnet.urlopen(req, timeout) as r:", "with urllib.request.urlopen(req, timeout=timeout) as r:"),
 ("alt-http-error", L, "        except urllib.error.HTTPError:\n            raise ", "        except KeyError:\n            raise "),
 ("alt-too-large", L, '        if "larger than" in str(e2):', "        if False:"),
 ("alt-size", L, "    if len(text) > limit:\n", "    if False:\n"),
 ("alt-http-only", L, 'url.startswith("https://")\n', "True\n"),
 ("too-large-kills", L, "        except TooLarge:\n            # больше", "        except KeyError:\n            # больше"),
 ("keep-old-on-error", L, 'if err and os.path.exists(domains.path_for(lst["id"])):', "if False:"),
 ("max-domains", L, "    if len(names) > domains.MAX_DOMAINS:", "    if False:"),
 ("empty-link", L, "            if not got:\n", "            if False:\n"),
 ("refresh-lock", L, "    with lock:\n        return _refresh(lst)", "    return _refresh(lst)"),
 ("refresh-any-error", L, '    except Exception as e:  # noqa: BLE001\n        return {"error": Msg("list.fetch_failed", detail=str(e)[:300]).to_json(),\n                "checked"', '    except KeyError as e:  # noqa: BLE001\n        return {"error": Msg("list.fetch_failed", detail=str(e)[:300]).to_json(),\n                "checked"'),
 ("skipped-v6", L, 'stats["v6"] += count_ipv6(text)', 'stats["v6"] += 0'),
 ("merge-nets", L, "            if cur_e >= 0 and a <= cur_e + 1:", "            if cur_e >= 0 and a <= cur_e:"),
 ("nets-inside", L, "                if b > cur_e:\n                    cur_e = b", "                cur_e = b"),
 ("matcher-mtime", L, "        if c and c[0] == mtime:", "        if c:"),
 ("matcher-gone", L, "            self._cache.pop(gone, None)", "            pass"),
 ("atomic", D, "        os.replace(tmp, path)\n", "        open(path, 'w').write(text); os.unlink(tmp)\n"),
 ("atomic-tmp-left", D, "        try:\n            os.unlink(tmp)\n        except OSError:\n            pass\n        raise", "        raise"),
 ("suffix-self", D, "for i in range(1, len(labels))):\n            continue", "for i in range(0)):\n            continue"),
 ("ip-is-domain", D, "    if labels[-1].isdigit(): ", "    if False: "),
 ("idn", D, '            s = s.encode("idna").decode("ascii")', "            return None"),
 ("adblock-path", D, 'return [s] if "/" not in s and "*" not in s else []', "return [s.split('/')[0]]"),
 ("keyword-line", D, '"regexp:", "keyword:", "include:", "domain-keyword,"', '"regexp:", "include:"'),
 ("hosts-all-names", D, "        return parts[1:]\n", "        return parts[1:2]\n"),
 ("matcher-line-longest", D, "(best is None or i < best[0])", "best is None"),
 ("due-period", E, "                if age < period and os.path.exists(path):", "                if False:"),
 ("due-no-file", E, "                if age < period and os.path.exists(path):", "                if age < period:"),
 ("due-error-15min", E, '                if l.get("error") and since_check < 900:', "                if False:"),
 ("due-manual", E, '                if l["kind"] == "manual" and l.get("updated"):', "                if False:"),
 ("due-domains-path", E, 'path = domains.path_for(l["id"]) if l["kind"] == "domains" else lists.path_for(l["id"])', 'path = lists.path_for(l["id"])'),
 ("trigger-after", E, "        if changed:\n            self.trigger()", "        if False:\n            self.trigger()"),
 ("event-failed", E, 'self.event("warn", Msg("ev.list_failed"', '(lambda *a: None)("warn", Msg("ev.list_failed"'),
 ("busy-forever", E, "                self.lists_busy.difference_update(ids)", "                pass"),
 ("busy-twice", E, "ids = [i for i in ids if i not in self.lists_busy]", "ids = list(ids)"),
 ("loop-alive", E, "                self.refresh_lists(only_due=True)\n            except Exception:", "                self.refresh_lists(only_due=True)\n            except KeyError:"),
 ("cidr-cache", E, "        if c and c[0] == m:\n            return c[1]", "        if c:\n            return c[1]"),
 ("list-kind-change", R, '        if body.get("kind", l["kind"]) != l["kind"]:', "        if False:"),
 ("country-source-change", R, '            d["source"] = l["source"]  #', '            pass  #'),
 ("country-exists", R, '        if d["kind"] == "country" and Store.lst(st, lid):', "        if False:"),
 ("list-in-use", R, "        refs = Store.list_refs(st, lid)\n        if refs:", "        refs = Store.list_refs(st, lid)\n        if False:"),
 ("list-file-left", R, "    store.mutate(fn)\n    lists.delete_cidrs(lid)\n", "    store.mutate(fn)\n"),
 ("text-in-state", R, '    if l.get("kind") in TEXT_KINDS:\n        v["source"] = None', "    if False:\n        v[\"source\"] = None"),
 ("edit-says-drop", R, "**reconnect(bool(Store.list_refs(store.snapshot(), lid)) and was != _sites(lid))}", "}"),
 ("sample-limit", R, '"sample": c[:300]', '"sample": c'),
 ("hours-min", K, "return max(1, min(int(v), 24 * 30))", "return int(v)"),
 ("text-max-domains", K, '    elif kind == "domains":\n        if len(src) > LIST_TEXT_MAX:', '    elif kind == "domains":\n        if False:'),
 ("text-max-manual", K, "    else:\n        if len(src) > LIST_TEXT_MAX:", "    else:\n        if False:"),
 ("cc-format", K, r'        if not re.match(r"^[a-z]{2}\Z", src):', "        if False:"),
 ("list-id", K, "    if not isinstance(lid, str) or not ID_RE.match(lid) or Store.lst(st, lid):", "    if Store.lst(st, lid):"),
 ("list-id-country", K, '    if fields["kind"] == "country" and fields["source"] != lid:', "    if False:"),
 ("via-two", P, 'engine.alt_routes("direct")[:2]', 'engine.alt_routes("direct")[:1]'),
 ("via-200", P, "        if code == 200:", "        if True:"),
 ("via-limit", T, "        if limit and len(data) > limit:", "        if False:"),
 ("via-cut", T, "        if cl.isascii() and cl.isdigit() and len(data) < int(cl):", "        if False:"),
 ("via-cert", T, "ssl.create_default_context()", "ssl._create_unverified_context()"),
 ("via-https-only", T, '    if u.scheme != "https" or not u.hostname:', "    if not u.hostname:"),
 ("refs-client-rules", S, "        for pk, c in state[\"clients\"].items():\n            if c.get(\"rules_mode\") == \"custom\":\n                for i, rule in enumerate(c.get(\"rules\") or []):\n                    if lid in rule[\"lists\"]:", "        for pk, c in state[\"clients\"].items():\n            if False:\n                for i, rule in enumerate(c.get(\"rules\") or []):\n                    if lid in rule[\"lists\"]:"),
 ("text-lost-warn", S, '            log.warning("list %s: its text is lost (%s)", l["id"], e)', "            pass"),
]
def run(d, names, t=600):
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    p = subprocess.run([sys.executable, "-m", "unittest", "-f", *names], cwd=d, env=env, capture_output=True, text=True, timeout=t, stdin=subprocess.DEVNULL)
    m = re.search(r"^(?:FAIL|ERROR): (.*)$", p.stderr, re.M)
    return p.returncode, (m.group(1) if m else p.stderr.strip().split("\n")[-1])[:160]
def main():
    code, out, part = sys.argv[1], sys.argv[2], sys.argv[3]; full = "--all" in sys.argv; only = [a for a in sys.argv[4:] if a != "--all"]
    k, n = map(int, part.split("/"))
    near = ["tests." + x for x in "test_v127_presets test_v127_s32i test_list_texts test_v121e test_v121c test_v1122 test_v126_l3 test_v126_l2 test_v126_l test_v123 test_core test_checks test_api test_v112 test_v1231".split()]
    every = sorted("tests." + os.path.basename(f)[:-3] for f in glob.glob(code + "/tests/test_*.py")); rest = [x for x in every if x not in near]
    todo = [m for m in M if not only or m[0] in only]
    bad = [m[0] for m in M if (s := open(f"{code}/{m[1]}", encoding="utf-8").read()).count(m[2]) != 1]
    if bad: print("НЕ ОДНО МЕСТО:", bad)
    for i, (name, f, a, b) in enumerate(todo):
        if i % n != k or name in bad: continue
        d = tempfile.mkdtemp(); shutil.copytree(code, d + "/c", ignore=shutil.ignore_patterns(".git", "__pycache__", "audit")); c = d + "/c"
        s = open(f"{c}/{f}", encoding="utf-8").read(); open(f"{c}/{f}", "w", encoding="utf-8").write(s.replace(a, b))
        try:
            for x in near:
                rc, why = run(c, [x])
                if rc: break
            if rc == 0 and full:
                for x in rest:
                    rc, why = run(c, [x])
                    if rc: break
        except subprocess.TimeoutExpired: rc, why = 1, "не кончился за срок"
        line = f"{name}\t{f}\t{'красный' if rc else 'ЗЕЛЁНЫЙ'}\t{why if rc else ('все файлы' if full else 'ближние 15 файлов')}"
        print(line, flush=True); open(out, "a").write(line + "\n"); shutil.rmtree(d, True)
if __name__ == "__main__": main()
