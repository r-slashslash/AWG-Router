from PIL import Image
S='/home/claude/w/shots/'; O='/home/claude/w/page/img/'
def c(src,dst,y0=0,y1=None):
    i=Image.open(S+src+'.png').convert('RGB'); h=i.height
    i=i.crop((0,int(h*y0),i.width,int(h*(y1 or 1)))); i.quantize(200,dither=Image.NONE).save(O+dst+'.png'); print(dst,i.size)
# доли высоты — по снимкам
c('rt_three_d','three_d',.395,.905); c('rt_three_m','three_m',.373,.928)
c('rt_upd_d','upd_d',0,1); c('rt_upd_m','upd_m',.505,.905)
c('rt_one_d','one_d',0,1); c('rt_one_m','one_m',.59,.885)
c('rt_three_bal_d','bal_d',.505,.905); 
c('win_rule_d','rule_d',0,.45); c('win_rule_m','rule_m',0,.44)
c('win_exit_d','exit_d',.395,.69); c('win_exit_m','exit_m',.325,.63)
c('ov_d','ov_d',0,.73); c('ov_m','ov_m',0,.73); c('trace_d','trace_d')
c('exits_d','card_d',.48,.67); c('exits_m','card_m',.485,.695)
