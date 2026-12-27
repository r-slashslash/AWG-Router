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
run('t1','новая подсказка в ru',I,rep('"srv.ka_hint": "','"srv.zz_hint": "Лишняя.", "srv.ka_hint": "'),fast)
run('t2','длинный текст',I,rep('"cl.disable": "Отключить клиента"','"cl.disable": "'+'Отключить клиента и ещё много слов '*9+'"'),fast)
run('t3','оранжевая строка снова .hint','app/static/js/server.js',rep('<span class="field-warn" id="${id}" hidden>','<span class="hint warn-text" id="${id}" hidden>'),fast)
run('t4','запрещённые слова в форме числа (ru)',I,lambda s:re.sub(r'("n\.clients": \{[^}]*?"?many"?: ")',r'\1Нажмите, на вкладке ',s,count=1),fast)
run('t5','запрещённые слова fa',I,rep('"cl.disable": "غیرفعال','"cl.disable": "بروید غیرفعال'),fast)
run('t7','вопрос с объяснением',I,rep('"cl.delete_confirm": "Удалить клиента «{name}» навсегда?"','"cl.delete_confirm": "Удалить клиента «{name}» навсегда? Его конфиг перестанет работать."'),fast)
run('t9','нет ключа в zh',I,lambda s:re.sub(r'"cl\.disable": "停用客户端", ','',s,count=1),T[:40])
run('t10','параметр не тот в fa',I,lambda s:s.replace('"ex.working": "کار','"ex.working": "{agoo} کار',1),T[:40])
