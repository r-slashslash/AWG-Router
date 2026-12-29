// node --expose-internals genjs.js <папка кода> <выход.json> — поломки страниц: условие, часть условия, граница, действие, возврат, бросок.
const fs = require("fs"), path = require("path");
const acorn = require("internal/deps/acorn/acorn/dist/acorn");
const root = process.argv[2], out = [];
const files = [...fs.readdirSync(root + "/app/static/js").filter(f => f.endsWith(".js")).map(f => "app/static/js/" + f),
  "app/static/share.js", "app/static/theme.js", "app/static/i18n.js"];
for (const rel of files) {
  const src = fs.readFileSync(path.join(root, rel), "utf8");
  const pos = new Int32Array(src.length + 1);
  for (let i = 0, b = 0; i < src.length; i++) {
    pos[i] = b; const c = src.charCodeAt(i);
    b += c < 0x80 ? 1 : c < 0x800 ? 2 : (c >= 0xD800 && c <= 0xDFFF) ? 2 : 3; pos[i + 1] = b;
  }
  const line = i => { let n = 1; for (let k = src.indexOf("\n"); k >= 0 && k < i; k = src.indexOf("\n", k + 1)) n++; return n; };
  const tree = acorn.parse(src, { ecmaVersion: "latest", sourceType: "script", locations: true });
  const add = (kind, n, neu, st, a = n.start, b = n.end) => {
    if (src.slice(a, b) === neu) return;
    out.push({ f: rel, l: n.loc.start.line, l2: n.loc.end.line, k: "js-" + kind, a: pos[a], b: pos[b], new: neu, old: src.slice(a, b).slice(0, 200), fn: st.join(".") || "<файл>" });
  };
  const seen = new Set();
  const walk = (n, st, par) => {
    if (!n || typeof n.type !== "string" || seen.has(n)) return;
    seen.add(n);
    let s2 = st;
    if (n.type === "FunctionDeclaration") s2 = [...st, n.id.name];
    else if ((n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression") && par) {
      const nm = par.type === "VariableDeclarator" ? par.id.name : par.type === "Property" ? (par.key.name || par.key.value) : par.type === "AssignmentExpression" ? src.slice(par.left.start, par.left.end) : null;
      if (nm) s2 = [...st, String(nm)];
    }
    if (n.type === "IfStatement" || n.type === "ConditionalExpression") { add("cond+", n.test, "true", s2); add("cond-", n.test, "false", s2); }
    if (n.type === "WhileStatement") add("cond-", n.test, "false", s2);
    if (n.type === "LogicalExpression") {
      const w = n.operator === "&&" ? "true" : n.operator === "||" ? "false" : "null";
      add(n.operator === "&&" ? "and" : "or", n.left, w, s2);
      add(n.operator === "&&" ? "and" : "or", n.right, n.operator === "??" ? "null" : w, s2);
    }
    if (n.type === "BinaryExpression") {
      const sw = { "<": "<=", "<=": "<", ">": ">=", ">=": ">", "===": "!==", "!==": "===", "==": "!=", "!=": "==" }[n.operator];
      if (sw) { const m = src.slice(n.left.end, n.right.start), i = m.indexOf(n.operator); add("cmp", n, m.slice(0, i) + sw + m.slice(i + n.operator.length), s2, n.left.end, n.right.start); }
    }
    if (n.type === "ExpressionStatement" && ["CallExpression", "AssignmentExpression", "AwaitExpression", "UpdateExpression", "ChainExpression"].includes(n.expression.type) && st.length + (s2.length > st.length) > 0) add("del", n, ";", s2);
    if (n.type === "ReturnStatement" && n.argument) add("ret", n.argument, "undefined", s2);
    if (n.type === "ReturnStatement" && !n.argument) add("del", n, ";", s2);
    if (n.type === "ThrowStatement") add("raise", n, ";", s2);
    if (n.type === "UnaryExpression" && n.operator === "!" && par && !["IfStatement", "ConditionalExpression"].includes(par.type)) add("not", n, "!!" + src.slice(n.argument.start, n.argument.end), s2);
    for (const k in n) {
      const v = n[k];
      if (k === "loc" || !v || typeof v !== "object") continue;
      if (Array.isArray(v)) v.forEach(x => walk(x, s2, n)); else walk(v, s2, n);
    }
  };
  walk(tree, [], null);
}
const uniq = new Map();
for (const m of out) uniq.set([m.f, m.a, m.b, m.new].join("|"), m);
const res = [...uniq.values()].filter(m => m.f !== "app/static/i18n.js" || m.fn !== "<файл>");
res.forEach((m, i) => m.id = 100000 + i);
fs.writeFileSync(process.argv[3], JSON.stringify(res));
const c = {}; res.forEach(m => c[m.f] = (c[m.f] || 0) + 1);
console.log(res.length, c);
