from pglib import *
import json
# F2: окно правила — список набран, но «Добавить список» не нажали, нажали «Сохранить»
with panel() as pg:
    tab(pg,"routing"); pg.locator("#g-rules .rule-open").nth(1).click(); pg.wait_for_timeout(400)
    pg.select_option("#rw-add","new:manual"); pg.wait_for_timeout(200)
    print("поля формы:",ev(pg,"()=>[...document.querySelectorAll('#rw-form input,#rw-form textarea')].map(x=>x.id)"))
    pg.fill("#l-src","203.0.113.128/25"); pg.fill("#l-name","Новый офис")
    pg.click("#rw-ok"); pg.wait_for_timeout(900)
    print("F2 правило со списком: окно открыто:",ev(pg,"()=>document.querySelector('#modal2').open"),"сообщения:",toasts(pg),"списки правила:",ev(pg,"()=>S.routing.rules[1].lists.map(listName)"))
with panel() as pg:
    tab(pg,"routing"); pg.click("#g-add"); pg.wait_for_timeout(300)
    pg.select_option("#rw-add","new:domains"); pg.fill("#l-src","example.org"); pg.click("#rw-ok"); pg.wait_for_timeout(600)
    print("F2 новое правило без списков: открыто:",ev(pg,"()=>document.querySelector('#modal2').open"),toasts(pg))
    print("ошибки",pg.errs)
