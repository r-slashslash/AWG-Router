from pglib import *
with panel("http://127.0.0.1:18080/p",w=375,h=800) as pg:
    for name in ("VeryLongExitNameWithoutAnySpacesAtAll4040","de_frankfurt_hetzner_cx22_main_exit_01","Germany (Frankfurt am Main, Hetzner) #12","de-frankfurt-hetzner-cx22"):
        for tb in ("overview","clients","exits","routing","server"):
            tab(pg,tb); r=ev(pg,"""(nm)=>{const u=S.upstreams[1]; u.name=nm; render(); const W=innerWidth, out=[...document.querySelectorAll('#main *')].filter(e=>e.children.length===0&&e.getBoundingClientRect().right>W+1).map(e=>{let p=e,s='';for(let i=0;i<4&&p;i++,p=p.parentElement)s+=p.tagName+'.'+(p.className||'')+' < ';return s}); return [document.scrollingElement.scrollWidth,out.slice(0,2)]}""",name)
            if r[0]>375: print(name,tb,r)
