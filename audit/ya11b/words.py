"""Всё, что README и описание выпуска выделяют жирным или в кавычках, — слова панели? Тест test_v127_s52 сверяет только дороги со стрелкой;
здесь — и одиночные названия. Печатает по языкам то, чего в словарях своего языка нет (дальше — глазами)."""
import json, os, re, subprocess, sys
ROOT = sys.argv[1]
JS = r'''const fs=require("fs"),vm=require("vm");const src=fs.readFileSync(process.argv[1],"utf8");
const c={window:{},document:{documentElement:{}},navigator:{languages:["en"]},localStorage:{getItem(){return null}}};vm.createContext(c);
vm.runInContext(src+";globalThis.__d=(typeof I18N!=='undefined')?I18N:(typeof DICT!=='undefined'?DICT:null);",c);console.log(JSON.stringify(c.__d));'''
def dicts():
    out = subprocess.run(["node", "-e", JS, os.path.join(ROOT, "app/static/i18n.js")], capture_output=True, text=True)
    if out.returncode or out.stdout.strip() in ("", "null"):
        sys.exit("словари не прочитались: " + out.stderr[-400:])
    return json.loads(out.stdout)

MARKS = "«»「」“”\"‎‏⁦⁩ .:,;…()。：，；（）؛،"
def values(x):
    if isinstance(x, str): yield x
    elif isinstance(x, dict):
        for v in x.values(): yield from values(v)
    elif isinstance(x, (list, tuple)):
        for v in x: yield from values(v)
def norm(s):
    s = re.sub(r"<[^>]+>", "", s)
    s = re.sub(r"[‎‏⁦⁩\u200c]", "", s)
    return re.sub(r"\s+", " ", s).strip(MARKS).casefold()
def own_words(d, lang):
    sys.path.insert(0, ROOT)
    from app import tgbot, notify
    out = set()
    for v in list(values(d[lang])) + list(values(tgbot.TEXTS[lang])) + list(values(notify.TEXTS[lang])):
        for p in ("AmneziaWG", "WireGuard", "SOCKS5"):
            w = v.replace("{proto}", p)
            out.add(norm(w)); out.add(norm(re.sub(r"^[^\w«»]+", "", w)))
    return out
def bold(text):
    text = re.sub(r"(?s)```.*?```", "", text)
    text = re.sub(r"(?m)^- \*\*[^*\n]+?\*\*(?= ?[—:–(.。，]|\.)", lambda m: m.group(0), text)
    for n, line in enumerate(text.split("\n"), 1):
        for m in re.finditer(r"\*\*([^*\n]+)\*\*", line):
            yield n, m.group(1), line
def quoted(text, lang):
    """Слова в кавычках — тоже имена с экрана («Серверы DNS не отвечают», “Let QUIC …”)."""
    q = {"en": r"[“\"]([^”\"\n]{4,90})[”\"]", "ru": r"«([^»\n]{4,90})»", "zh": r"「([^」\n]{2,60})」", "fa": r"«([^»\n]{3,90})»"}[lang]
    text = re.sub(r"(?s)```.*?```|<[^>]+>|`[^`]*`", "", text)
    for n, line in enumerate(text.split("\n"), 1):
        for m in re.finditer(q, re.sub(r"\*\*", "", line)): yield n, m.group(1), line
def main():
    d = dicts()
    files = {"en": "README.md", "ru": "README.ru.md", "zh": "README.zh.md", "fa": "README.fa.md"}
    for lang, name in files.items():
        own = own_words(d, lang)
        en = own_words(d, "en")
        seen = {}
        for n, b, line in bold(open(os.path.join(ROOT, name), encoding="utf-8").read()):
            for w in re.split(r" ?[→←] ?", b):
                k = norm(w)
                if k and k not in own and k not in seen:
                    seen[k] = (n, w)
        print(f"== {name}: нет в словаре {lang}: {len(seen)}")
        if "-q" in sys.argv: seen = {}
        for n, b, line in (quoted(open(os.path.join(ROOT, name), encoding="utf-8").read(), lang) if "-q" in sys.argv else ()):
            for w in re.split(r" ?[→←] ?", b):
                k = norm(w)
                if k and k not in own and k not in seen: seen[k] = (n, w)
        for k, (n, w) in seen.items(): print(f"  {n}: {w}" + ("   [есть в en]" if k in en and lang != "en" else ""))
if __name__ == "__main__": main()
