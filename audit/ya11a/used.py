import json,re,glob,os
R='/home/claude/awg-router/'
I=json.load(open('i18n.json'));K=set(I['ru'])
txt={}
for f in glob.glob(R+'app/**/*',recursive=True)+[R+'install.sh']+glob.glob(R+'awg-server/*'):
    if os.path.isfile(f) and f.endswith(('.js','.py','.html','.sh')) and not f.endswith('i18n.js') and 'qrcode' not in f:
        txt[f]=open(f,encoding='utf-8').read()
i18=open(R+'app/static/i18n.js').read()
tail=i18[i18.rindex('\n});'):]+"".join(re.findall(r'\nfunction [\s\S]*?\n}',i18))
txt['i18n-funcs']=tail
allt="\n".join(txt.values())
lit=set(re.findall(r'''["'`]([a-z0-9]+(?:\.[A-Za-z0-9_]+)+)["'`]''',allt))
pref=set(re.findall(r'''["'`]([a-z0-9]+\.[A-Za-z0-9_.]*)["'`]\s*\+''',allt))|set(re.findall(r'''["'`]([a-z0-9]+\.[A-Za-z0-9_.]*)\$?\{''',allt))
print("prefixes",sorted(pref))
un=[k for k in I['ru'] if k not in lit and not any(k.startswith(p) for p in pref)]
print("unused",len(un)); 
for k in un: print(k, '|', I['ru'][k] if isinstance(I['ru'][k],str) else I['ru'][k])
print("== keys used but absent")
for k in sorted(lit):
    if k not in K and re.match(r'^(login|theme|tab|n|status|banner|out|ov|st|btn|probe|cl|toast|re|cp|rw|rt|srv|tr|ex|ls|sy|auth|cfg|sys|list|err|ev|ref|sec|tg|eng|pw|bk|share|cps|dns|sni|tls|web|u|bal|sh|rl|rq|rs|rbal|addr|ra|dv|cr|app|socks|top|bar|p|usr)\.',k): 
        fs=[os.path.basename(f) for f in txt if re.search(r'["\'`]'+re.escape(k)+r'["\'`]',txt[f])]
        print(k,fs)
