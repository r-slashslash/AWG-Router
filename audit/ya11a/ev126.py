# события журнала, записанные 1.26.0, читаются словарём 1.27.0? (после обновления журнал прежний)
import re,json
def d(p):
    s=open(p,encoding='utf-8').read(); return s
new=json.load(open('i18n.json'))
old=d('v126/app/static/i18n.js')
oldkeys=set(re.findall(r'"([a-z0-9_]+\.[A-Za-z0-9_.]+)":',old))
import glob
code="".join(open(f,encoding='utf-8').read() for f in glob.glob('v126/app/**/*.py',recursive=True))
used={k for k in re.findall(r'"([a-z0-9_]+\.[a-z0-9_.]+)"',code) if k in oldkeys}
miss=sorted(k for k in used if k not in new['ru'])
print("ключей в 1.26.0:",len(oldkeys),"из них сервер пишет:",len(used),"нет в 1.27.0:",len(miss)); print(miss)
# параметры: 1.27.0 ждёт параметр, которого старая запись не несёт
P=lambda s:set(re.findall(r'\{(\w+)\}',s if isinstance(s,str) else json.dumps(s)))
om={}
for k,v in re.findall(r'"([a-z0-9_]+\.[A-Za-z0-9_.]+)":\s*"((?:[^"\\]|\\.)*)"',old): om.setdefault(k,v)
bad=[(k,sorted(P(new['ru'][k])-P(om[k]))) for k in used if k in new['ru'] and k in om and P(new['ru'][k])-P(om[k])]
print("новый параметр у прежнего ключа:",bad)
