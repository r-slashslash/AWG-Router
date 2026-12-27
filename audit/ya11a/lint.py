import json,re,collections
I=json.load(open('i18n.json'))
def forms(v): return [v] if isinstance(v,str) else list(v.values())
ph=lambda s:sorted(set(re.findall(r"\{(\w+)\}",s)))
print("== params mismatch")
for k in I['ru']:
    base={l:sorted(set(sum([ph(x) for x in forms(I[l][k])],[]))) for l in I}
    if len({tuple(v) for v in base.values()})>1: print(k,base)
print("== plural type mismatch / missing forms")
need={'ru':{'one','few','many'},'en':{'one','other'},'zh':{'other'},'fa':{'one','other'}}
for k in I['ru']:
    t={l:isinstance(I[l][k],dict) for l in I}
    for l in I:
        if t[l]:
            m=need[l]-set(I[l][k])
            if m: print("missing form",l,k,m, list(I[l][k]))
    if len(set(t.values()))>1: print("plural in some",k,t)
print("== equal to en")
for l in ('ru','zh','fa'):
    for k in I[l]:
        a=forms(I[l][k])[-1];b=forms(I['en'][k])[-1]
        if a==b and re.search('[a-z]{3}',a): print(l,k,repr(a)[:120])
print("== double spaces / trailing / odd")
for l in I:
    for k in I[l]:
        for s in forms(I[l][k]):
            if '  ' in s or s!=s.strip() or '..' in s.replace('...','') or re.search(r"\s[,.;:!?]",s): print(l,k,repr(s)[:160])
print("== final punctuation differs")
def fin(s):
    s=s.rstrip('»”"」)）')
    c=s[-1:] 
    return {'。':'.','：':':','？':'?','！':'!','؟':'?','…':'…'}.get(c,c) if c in '.:?!。：？！؟…' else ''
for k in I['ru']:
    f={l:fin(forms(I[l][k])[-1]) for l in I}
    if len(set(f.values()))>1: print(k,f)
