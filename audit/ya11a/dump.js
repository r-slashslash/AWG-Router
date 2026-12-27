const fs=require("fs"),vm=require("vm");
const src=fs.readFileSync(process.argv[2],"utf8");
const ctx={console,Intl,navigator:{languages:["en"],language:"en"},localStorage:{getItem(){return null},setItem(){}},document:{documentElement:{dataset:{},setAttribute(){},style:{}},cookie:""},window:{addEventListener(){}},location:{search:"",hash:""},URLSearchParams};
vm.createContext(ctx);
vm.runInContext(src+"\n;globalThis.__I=I18N;globalThis.__L=LANGS;",ctx);
fs.writeFileSync(process.argv[3],JSON.stringify(ctx.__I));
const I=ctx.__I; for(const l in I) console.log(l,Object.keys(I[l]).length);
const all=new Set(Object.values(I).flatMap(d=>Object.keys(d)));
for(const l in I){const m=[...all].filter(k=>!(k in I[l]));if(m.length)console.log("missing",l,m)}
