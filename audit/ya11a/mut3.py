import subprocess,re
R='/home/claude/ya/lab/mutC/'; I='app/static/i18n.js'; T=[l.split()[1] for l in open('uitests.txt')]
fast=['tests.test_v127_ui','tests.test_v127_texts']
def run(n,what,f,fn,tests):
    p=R+f; s=open(p,encoding='utf-8').read(); m=fn(s)
    if m==s: print(n,'не сломано'); return
    open(p,'w',encoding='utf-8').write(m); red=None
    try:
        for t in tests:
            r=subprocess.run(['python3','-m','unittest',t],cwd=R,capture_output=True,text=True)
            if r.returncode: red=t+' '+(re.findall(r'^(?:FAIL|ERROR): (\w+)',r.stderr,re.M) or ['?'])[0]; break
    finally: open(p,'w',encoding='utf-8').write(s)
    print(n,what,'→',red or 'ВЫЖИЛА',flush=True)
rep=lambda a,b:(lambda s:s.replace(a,b,1))
import sys

ALL=T+[x[:-3].replace('/','.') for x in __import__('glob').glob('tests/test_*.py',root_dir=R) if x[:-3].replace('/','.') not in T]
print(len(T),len(ALL))
c=[t for t in ALL if any(w in open(R+t.replace('.','/')+'.py',encoding='utf-8').read() for w in ('i18n.js','I18N'))]
print('читают словарь:',len(c),c)
run('t9','нет ключа в zh',I,lambda s:re.sub(r'"cl\.disable": "停用客户端", ','',s,count=1),c)
run('t10','параметр не тот в fa',I,lambda s:s.replace('"ex.working": "فعال','"ex.working": "{agoo} فعال',1),c)
run('t4','запрещённые слова в форме числа (ru)',I,lambda s:s.replace('many: "{n} клиентов", other','many: "Нажмите {n} клиентов", other',1),['tests.test_v127_ui','tests.test_v127_texts']+c)
