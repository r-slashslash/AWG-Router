import sys,re; sys.path.insert(0,'tests')
import test_v127_texts as T
new=T.dicts(T.read("app","static","i18n.js"))
for l in T.LANGS:
    d=new[l]; h={k:v for k,v in d.items() if T.HINT_KEY.search(k)}
    print(l,len(h),T.HINT_COUNT,sum(map(len,h.values())),T.HINT_CHARS[l],'long:',sorted((len(v),k) for k,v in d.items() if len(v)>T.MAX_LEN[l]), 'banned',[k for k,v in d.items() if re.search(T.BANNED[l],v)])
