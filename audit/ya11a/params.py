"""П: каждый вызов t/th/Msg/bad с буквальным ключом — подставляет ли все {параметры} строки."""
import json,re,glob,ast,sys
R='/home/claude/awg-router/app/'; I=json.load(open('i18n.json'))
def ph(k):
    v=I['ru'][k]; s=v if isinstance(v,str) else " ".join(v.values()); return set(re.findall(r'\{(\w+)\}',s))
bad=[]; n=0
def args(src,i):
    d=0;j=i
    while j<len(src):
        c=src[j]
        if c in '({[': d+=1
        elif c in ')}]':
            d-=1
            if d==0: return src[i+1:j]
        elif c in '"\'`':
            q=c;j+=1
            while src[j]!=q:
                if src[j]=='\\': j+=1
                j+=1
        j+=1
for f in glob.glob(R+'static/js/*.js')+[R+'static/share.js']:
    s=open(f).read()
    for m in re.finditer(r'\bth?\(',s):
        a=args(s,m.end()-1); 
        if a is None: continue
        keys=[k for k in re.findall(r'"([a-z]+\.[\w.]+)"',a.split('{')[0]) if k in I['ru']]
        if not keys: continue
        n+=1; body=a[a.index('{'):] if '{' in a else ''
        for k in keys:
            need=ph(k)
            have=set(re.findall(r'(?:\{|,)\s*(\w+)\s*(?=[:,}])',body)) 
            if '...' in body or (not body and ',' in a.split('"')[-1]): continue
            if need-have: bad.append((f.split('/')[-1],s[:m.start()].count('\n')+1,k,sorted(need-have)))
class V(ast.NodeVisitor):
    def visit_Call(self,c):
        global n
        self.generic_visit(c)
        name=c.func.id if isinstance(c.func,ast.Name) else c.func.attr if isinstance(c.func,ast.Attribute) else ''
        for i,a in enumerate(c.args):
            ks=[a.value] if isinstance(a,ast.Constant) and isinstance(a.value,str) else [x.value for x in (a.body,a.orelse) if isinstance(x,ast.Constant)] if isinstance(a,ast.IfExp) else []
            for k in ks:
                if k in I['ru'] and name in('Msg','bad','MsgError','event','notify','ServerError','UpdateError','ListError','_event','ev','fail','ConfigError','ApiError','SysError'):
                    n+=1; have={x.arg for x in c.keywords}
                    if None in have: continue
                    miss=ph(k)-have
                    if miss: bad.append((self.f,c.lineno,name,k,sorted(miss)))
for f in glob.glob(R+'**/*.py',recursive=True):
    v=V(); v.f=f.replace(R,''); v.visit(ast.parse(open(f).read()))
print('вызовов',n); [print(*b) for b in bad]
