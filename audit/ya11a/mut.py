"""Поломки экранов: mut.py <копия репозитория> <чётность 0|1> — каждую ломку гонят все тесты, что читают или исполняют скрипты панели (uitests.txt), до первого красного"""
import sys,subprocess,os,time
R,par=sys.argv[1],int(sys.argv[2]); J='app/static/js/'; T=[l.split()[1] for l in open('uitests.txt')]
M=[
("m01","окно закрывается, набранное на вкладке стирается",J+'core.js','  if (tab !== "routing") renderKeep();','  if (tab !== "routing") render();'),
("m02","опрос под открытым окном подменяет состояние",J+'core.js','} else if (auto && S && anyModal()) {','} else if (false) {'),
("m03","опрос перерисовывает, пока печатают в поиске",J+'core.js','&& Date.now() - lastTyping < 15000) return;','&& Date.now() - lastTyping < 0) return;'),
("m04","старый ответ опроса затирает новый",J+'core.js','if (seq < stateShown) return;',''),
("m05","шапка: ошибка сервера протокола не видна",J+'core.js','if (S.server_problem) return ["bad", tm(S.server_problem), tm(S.server_problem)];',''),
("m06","шапка: нет связи — остаётся «Работает»",J+'core.js','if (pollFails >= OFFLINE_AFTER) {','if (false) {'),
("m07","нажатие мимо окна мышью, отпущенной за краем, закрывает его",J+'core.js','&& downOnBackdrop) $("#" + id).close()',') $("#" + id).close()'),
("m08","Esc на вопросе закрывает окно целиком",J+'core.js','dlg.addEventListener("cancel", onCancel);',''),
("m09","опасный вопрос: фокус на «Удалить», Enter удаляет",J+'core.js','data-ask="${danger ? 0 : 1}"','data-ask="1"'),
("m10","ушли с вкладки — вопрос о прежней кнопке остался",J+'core.js','if (askDone) askDone(false);                  // вопрос в полосе','// вопрос в полосе'),
("m11","закрытие страницы с несохранённым на «Сервере» — без вопроса",J+'start.js','|| (tab === "server" && srvDirty())',''),
("m12","телефон: открытая вкладка не сдвигается в видимую часть",J+'core.js','row.scrollBy({ left: x.right - r.right + 28 })','row.scrollBy({ left: 0 })'),
("m13","поиск клиентов не ищет по IP и устройствам",J+'clients.js','!tr.dataset.q.includes(q)','!tr.dataset.q.split(" ")[0].includes(q)'),
("m14","поиск стирается опросом",J+'core.js','s2.value = keepSearch; filterClients();','filterClients();'),
("m15","личная страница: 404 не говорит «ссылка недействительна»",'app/static/share.js','if (r.status === 404) {','if (r.status === 410) {'),
("m16","личная страница: быстрый выбор двух устройств показывает не то",'app/static/share.js','if (dev !== DEV) return;',''),
("m17","личная страница: причина отключения «лимит» не названа",'app/static/share.js','.startsWith("quota:")','.startsWith("quot:")'),
("m18","трафик: единицы на 1000 вместо 1024",J+'core.js','Math.floor(Math.log(b) / Math.log(1024))','Math.floor(Math.log(b) / Math.log(1000))'),
("m19","«Обзор»: журнал — самые старые записи",J+'overview.js','evs.slice(0, 12)','evs.slice(-12)'),
("m20","время вчерашнего события без даты",J+'core.js','return d.toDateString() === now.toDateString() ? time','return true ? time'),
("m21","недописанный список правила не сдвигает окно: тема QR в тёмной — без белого поля",'app/static/share.js','if (dark) box.style.padding','if (false) box.style.padding'),
("m22","кнопка темы не меняет тему без хранилища",'app/static/theme.js','catch { document.documentElement.dataset.theme = themeDark() ? "light" : "dark"; window','catch { window'),
("m23","фарси: страница слева направо",'app/static/i18n.js','document.documentElement.dir = ','window.__d = '),
("m24","чужой язык браузера — русский вместо английского","app/static/i18n.js","  return \"en\";","  return \"ru\";"),
]
if __name__=="__main__":
    out=open(f'mut{par}.txt','a')
    for i,(n,what,f,a,b) in enumerate(M):
        if i%2!=par or a is None: continue
        p=os.path.join(R,f); s=open(p,encoding='utf-8').read()
        if s.count(a)<1: print(n,"НЕТ СТРОКИ",a[:50],file=out,flush=True); continue
        open(p,'w',encoding='utf-8').write(s.replace(a,b,1)); t0=time.time(); red=None
        try:
            for t in T:
                r=subprocess.run(['python3','-m','unittest',t],cwd=R,capture_output=True,text=True,timeout=200)
                if r.returncode: red=t; break
        finally: open(p,'w',encoding='utf-8').write(s)
        print(n,"поймана "+red if red else "ВЫЖИЛА",what,f"{time.time()-t0:.0f} с",sep='\t',file=out,flush=True)
    print("конец",file=out,flush=True)
