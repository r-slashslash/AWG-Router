from pglib import *
with panel("http://127.0.0.1:18080/p",w=375,h=800) as pg:
    tab(pg,"clients"); tab(pg,"exits"); print("записей истории:",ev(pg,"()=>history.length"),pg.url[-12:])
    pg.click("#main button:has-text('Изменить')"); pg.wait_for_timeout(400); pg.fill("#u-name","Набрал"); 
    pg.go_back(); pg.wait_for_timeout(700); print("«Назад» при открытом окне: адрес",pg.url,"вопросы браузера",pg.dialogs)
