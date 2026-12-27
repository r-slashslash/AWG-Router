from pglib import *
CL="""()=>[...document.querySelectorAll('#app *')].filter(e=>e.getClientRects().length&&getComputedStyle(e).cursor==='pointer'&&!e.closest('button,a,input,select,label,summary,textarea')&&(e.onclick||e.tabIndex<0)&&(!e.parentElement||getComputedStyle(e.parentElement).cursor!=='pointer')).map(e=>e.tagName+'.'+e.className+' '+(e.id||'')+' tabindex='+e.getAttribute('tabindex')).slice(0,4)"""
with panel() as pg:
    for t in ("overview","clients","exits","routing","server","system"): tab(pg,t); print(t,"нажимается мышью, не с клавиатуры:",ev(pg,CL))
    # клавиатура: вкладки стрелками, окно, Esc, фокус назад
    tab(pg,"exits"); pg.focus("#add-up"); pg.keyboard.press("Enter"); pg.wait_for_timeout(300); print("окно с клавиатуры:",ev(pg,"()=>[document.querySelector('#modal').open,document.activeElement.className||document.activeElement.id]"))
    pg.keyboard.press("Escape"); pg.wait_for_timeout(300); print("после Esc фокус на:",ev(pg,"()=>document.activeElement.id||document.activeElement.tagName"))
    pg.focus("#tabs [data-tab=exits]"); pg.keyboard.press("ArrowRight"); print("стрелка по вкладкам: фокус",ev(pg,"()=>document.activeElement.dataset.tab"))
    print("aria окна:",ev(pg,"()=>['modal','modal2'].map(i=>{const m=document.getElementById(i);return [m.getAttribute('aria-label'),m.getAttribute('aria-labelledby')]})"))
    print("tablist:",ev(pg,"()=>[document.querySelector('#main').getAttribute('role'),document.querySelector('#tabs button').getAttribute('aria-controls')]"))
    # опрос и фокус: фокус на кнопке «Проверить», прошёл опрос — фокус на месте?
    tab(pg,"exits"); pg.locator("[data-edit]").nth(1).focus(); a=ev(pg,"()=>document.activeElement.dataset.edit"); pg.wait_for_timeout(16000); print("фокус после трёх опросов:",a,"→",ev(pg,"()=>document.activeElement.dataset.edit||document.activeElement.tagName"))
    tab(pg,"overview"); pg.locator("[data-probe]").nth(0).focus(); pg.wait_for_timeout(16000); print("«Обзор»:",ev(pg,"()=>document.activeElement.dataset.probe||document.activeElement.tagName"))
    tab(pg,"clients"); pg.locator("#cl-rows [data-exp], [data-exp]").first.focus(); pg.wait_for_timeout(16000); print("«Клиенты»:",ev(pg,"()=>document.activeElement.className||document.activeElement.tagName"))
    # раскрытое «Показать конфиг»/прокрутка на Выходах после опроса
    tab(pg,"exits"); ev(pg,"()=>window.scrollTo(0,400)"); pg.wait_for_timeout(11000); print("прокрутка «Выходов» после опросов:",ev(pg,"()=>window.scrollY"))
    tab(pg,"overview"); ev(pg,"()=>{const l=document.querySelector('.ov-log'); l.style.maxHeight='90px'; l.scrollTop=60}"); print("журнал прокручен",ev(pg,"()=>document.querySelector('.ov-log').scrollTop")); pg.wait_for_timeout(16000); print("  через 16 с",ev(pg,"()=>document.querySelector('.ov-log').scrollTop"))
