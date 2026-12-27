"""П: поля ответа /api/state — кто их читает в браузере; что браузер читает, а в ответе нет."""
import json,re,glob
S=json.load(open('/home/claude/ya/lab/state.json')); js="\n".join(open(f).read() for f in glob.glob('/home/claude/awg-router/app/static/js/*.js'))
for k in S:
    if not re.search(r'\b(S|data|keep)\.%s\b'%k,js): print('верхнее поле не читают:',k)
used=set(re.findall(r'\bS\.(\w+)\b',js)); print('читают, а в ответе нет:',sorted(used-set(S)))
def sub(name,obj,pat):
    for k in obj:
        if not re.search(r'[.\[{,\s"]%s\b'%re.escape(k),js): print(f'{name}.{k}: в коде браузера не встречается')
sub('client',S['clients'][0],''); sub('upstream',S['upstreams'][0],''); sub('list',S['lists'][0],''); sub('engine',S['engine'],''); sub('awg_engine',S['awg_engine'],''); sub('panel',S['panel'],''); sub('tls',S['panel']['tls'],''); sub('target',S['target'],''); sub('addrs',S['addrs'],''); sub('settings',S['settings'],''); sub('version',S['version'],''); sub('sni',S['sni'],''); sub('tg_bot',S['tg_bot'],'')
