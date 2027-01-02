/* Маленькая страница для тестов вкладок в node (tests/node_page.py): столько DOM, сколько берёт код панели. Разметка — разбором, как в
   браузере: поля, списки, окна (dialog), события. Верстки нет: видимость — только hidden. */
"use strict";
const VOID = new Set(["input", "img", "br", "wbr", "meta", "link", "hr", "path", "circle"]);
const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'" };
const unesc = (s) => s.replace(/&(amp|lt|gt|quot|#39);/g, (_, e) => ENT[e]);
const escT = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const escA = (s) => escT(s).replace(/"/g, "&quot;");
class Text { constructor(t) { this.t = t; this.parentNode = null; } get textContent() { return this.t; } get outerHTML() { return escT(this.t); } }
function selOne(s) {
  const out = { tag: null, tests: [] };
  const re = /([a-zA-Z][\w-]*)|#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:=(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]|:(not|scope|checked)(?:\(([^)]*)\))?/gy;
  let m;
  while (re.lastIndex < s.length && (m = re.exec(s))) {
    const [, tag, id, cls, attr, a, b, c, pseudo, arg] = m, v = a ?? b ?? c;
    if (tag) out.tag = tag.toUpperCase();
    else if (id) out.tests.push((e) => e.id === id);
    else if (cls) out.tests.push((e) => e.classList.contains(cls));
    else if (attr) out.tests.push((e) => e.attrs.has(attr) && (v === undefined || e.attrs.get(attr) === v));
    else if (pseudo === "checked") out.tests.push((e) => e.checked);
    else if (pseudo === "not") { const n = selOne(arg); out.tests.push((e) => !fits(e, n)); }
    else throw new Error("selector " + s);
  }
  if (re.lastIndex === 0 && s) throw new Error("selector " + s);
  return out;
}
const fits = (e, s) => (!s.tag || e.tagName === s.tag) && s.tests.every((f) => f(e));
const SEL = new Map();
function parseSel(sel) {
  if (!SEL.has(sel)) SEL.set(sel, sel.split(",").map((x) => x.trim().replace(/\s*>\s*/g, " > ").split(/\s+(?![^[]*\])/)));
  return SEL.get(sel);
}
function matches(e, parts, i = parts.length - 1) {
  if (!fits(e, selOne(parts[i]))) return false;
  if (!i) return true;
  if (parts[i - 1] === ">") return !!e.parentNode && matches(e.parentNode, parts, i - 2);
  for (let p = e.parentNode; p; p = p.parentNode) if (matches(p, parts, i - 1)) return true;
  return false;
}
class El {
  constructor(tag, attrs = new Map()) {
    this.tagName = tag.toUpperCase(); this.attrs = attrs; this.childNodes = []; this.parentNode = null; this.ev = {};
    this.style = { setProperty() {}, removeProperty() {} }; this._v = null; this._c = null;
    const self = this, key = (k) => "data-" + k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase());
    this.dataset = new Proxy({}, { get: (_, k) => self.attrs.get(key(k)), set: (_, k, v) => { self.attrs.set(key(k), String(v)); return true; }, has: (_, k) => self.attrs.has(key(k)) });
    this.classList = { list: () => (self.attrs.get("class") || "").split(/\s+/).filter(Boolean), contains(c) { return this.list().includes(c); },
      add(...c) { self.attrs.set("class", [...new Set([...this.list(), ...c])].join(" ")); }, remove(...c) { self.attrs.set("class", this.list().filter((x) => !c.includes(x)).join(" ")); },
      toggle(c, on = !this.contains(c)) { this[on ? "add" : "remove"](c); } };
  }
  get children() { return this.childNodes.filter((c) => c instanceof El); }
  get firstElementChild() { return this.children[0] || null; }
  get content() { return this; }          // <template>: разметка — прямо в нём
  get parentElement() { return this.parentNode; }
  get id() { return this.attrs.get("id") || ""; }
  get className() { return this.attrs.get("class") || ""; } set className(v) { this.attrs.set("class", v); }
  get type() { return this.attrs.get("type") || (this.tagName === "INPUT" ? "text" : ""); }
  get placeholder() { return this.attrs.get("placeholder") || ""; } set placeholder(v) { this.attrs.set("placeholder", v); }
  get inputMode() { return this.attrs.get("inputmode") || ""; }
  get isConnected() { for (let p = this; p; p = p.parentNode) if (p === document.documentElement) return true; return false; }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); } removeAttribute(k) { this.attrs.delete(k); }
  get options() { return this.querySelectorAll("option"); }
  get selected() { return this.attrs.has("selected"); } get defaultSelected() { return this.attrs.has("selected"); }
  get defaultValue() { return this.attrs.get("value") || ""; } get defaultChecked() { return this.attrs.has("checked"); }
  get value() {
    if (this.tagName === "OPTION") return this.attrs.has("value") ? this.attrs.get("value") : this.textContent;
    if (this._v !== null) return this._v;
    if (this.tagName === "SELECT") return ([...this.options].reverse().find((o) => o.selected) || this.options[0] || { value: "" }).value;
    if (this.tagName === "TEXTAREA") return this.textContent;
    return this.attrs.has("value") ? this.attrs.get("value") : this.type === "checkbox" ? "on" : "";
  }
  set value(v) { this._v = this.tagName === "SELECT" && !this.options.some((o) => o.value === String(v)) ? "" : String(v); }
  get checked() { return this._c === null ? this.defaultChecked : this._c; } set checked(v) { this._c = !!v; }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); } set textContent(v) { this.put([new Text(String(v))]); }
  get innerHTML() { return this.childNodes.map((c) => c.outerHTML).join(""); }
  set innerHTML(h) { this.put(parse(String(h))); }
  get outerHTML() {
    const a = [...this.attrs].map(([k, v]) => ` ${k}="${escA(v)}"`).join(""), t = this.tagName.toLowerCase();
    return `<${t}${a}>` + (VOID.has(t) ? "" : this.innerHTML + `</${t}>`);
  }
  set outerHTML(h) { this.replaceWith(...parse(h)); }
  put(nodes) { this.childNodes.forEach((c) => { c.parentNode = null; }); this.childNodes = nodes; nodes.forEach((n) => { n.parentNode = this; }); }
  append(...ns) { for (const n of ns) { const x = typeof n === "string" ? new Text(n) : n; if (x.parentNode) x.remove(); x.parentNode = this; this.childNodes.push(x); } }
  replaceChildren(...ns) { this.put([]); this.append(...ns); }
  insertAdjacentHTML(where, h) { const ns = parse(h); ns.forEach((n) => { n.parentNode = this; }); if (where === "afterbegin") this.childNodes.unshift(...ns); else this.childNodes.push(...ns); }
  remove() { if (!this.parentNode) return; this.parentNode.childNodes = this.parentNode.childNodes.filter((c) => c !== this); this.parentNode = null; }
  replaceWith(...ns) { const p = this.parentNode, i = p.childNodes.indexOf(this); ns.forEach((n) => { n.parentNode = p; }); p.childNodes.splice(i, 1, ...ns); this.parentNode = null; }
  *all() { for (const c of this.children) { yield c; yield* c.all(); } }
  querySelectorAll(sel) { const s = parseSel(sel); return [...this.all()].filter((e) => s.some((p) => matches(e, p))); }
  querySelector(sel) { const s = parseSel(sel); for (const e of this.all()) if (s.some((p) => matches(e, p))) return e; return null; }
  closest(sel) { const s = parseSel(sel); for (let p = this; p; p = p.parentNode) if (s.some((x) => matches(p, x))) return p; return null; }
  contains(x) { for (let p = x; p; p = p.parentNode) if (p === this) return true; return false; }
  addEventListener(k, f, o) { (this.ev[k] = this.ev[k] || []).push([f, !!(o && o.once)]); }
  removeEventListener(k, f) { this.ev[k] = (this.ev[k] || []).filter((x) => x[0] !== f); }
  /* всплывает, как в браузере: обработчик строки таблицы видит нажатие на её кнопку (target). → обещание всех обработчиков */
  fire(k, more = {}) {
    const e = { type: k, target: this, preventDefault() {}, stopPropagation() { this.stop = true; }, ...more }, got = [];
    for (let p = this; p && !e.stop; p = ["close", "cancel", "focus"].includes(k) ? null : p.parentNode) {
      e.currentTarget = p;
      const own = [...(p.ev[k] || [])];
      p.ev[k] = (p.ev[k] || []).filter((x) => !x[1]);
      own.forEach(([f]) => got.push(f(e)));
      if (p["on" + k]) got.push(p["on" + k](e));
    }
    return Promise.all(got);
  }
  click() { return this.disabled ? undefined : this.fire("click"); }
  focus() { document.activeElement = this; }
  get offsetHeight() { return 0; } get offsetWidth() { return 0; } get clientWidth() { return 1000; } get scrollWidth() { return 1000; } get scrollLeft() { return 0; }
  getClientRects() { for (let p = this; p; p = p.parentNode) if (p.hidden) return []; return [1]; }
  getBoundingClientRect() { return { left: 0, right: 0, top: 0, bottom: 0, width: 0, height: 0 }; }
  scrollIntoView() {} scrollBy() {} setSelectionRange() {} select() {}
  showModal() { this.open = true; } close() { if (this.open) { this.open = false; this.fire("close"); } }
}
for (const k of ["hidden", "disabled", "open", "inert"]) {
  Object.defineProperty(El.prototype, k, { get() { return this.attrs.has(k); }, set(v) { if (v) this.attrs.set(k, ""); else this.attrs.delete(k); } });
}
function parse(h) {
  const root = [], stack = [], re = /<!--[\s\S]*?-->|<!doctype[^>]*>|<\/([a-zA-Z][\w-]*)\s*>|<([a-zA-Z][\w-]*)((?:\s+[^\s=>/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?)*)\s*(\/?)>|([^<]+)/gi;
  const put = (n) => { const p = stack[stack.length - 1]; if (p) { n.parentNode = p; p.childNodes.push(n); } else root.push(n); };
  let m, end = 0;
  while ((m = re.exec(h))) {
    if (m.index !== end) throw new Error("html: " + h.slice(end, end + 80));
    end = re.lastIndex;
    const [, close, open, attrs, slash, text] = m;
    if (text !== undefined) put(new Text(unesc(text)));
    else if (open) {
      const a = new Map();
      for (const x of attrs.matchAll(/([^\s=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s]+)))?/g)) a.set(x[1], unesc(x[2] ?? x[3] ?? x[4] ?? ""));
      const e = new El(open, a);
      put(e);
      if (!slash && !VOID.has(open.toLowerCase())) stack.push(e);
    } else if (close) {
      const p = stack.pop();
      if (!p || p.tagName !== close.toUpperCase()) throw new Error(`html: </${close}> закрывает <${p && p.tagName}>`);
    }
  }
  if (end !== h.length) throw new Error("html: " + h.slice(end, end + 80));
  if (stack.length) throw new Error("html: не закрыт " + stack.map((x) => x.tagName));
  return root;
}
const html = new El("html"), document = { documentElement: html, body: null, activeElement: null, title: "", hidden: false, ev: {}, cookie: "",
  querySelector: (s) => html.querySelector(s), querySelectorAll: (s) => html.querySelectorAll(s), getElementById: (i) => html.querySelector("#" + i),
  createElement: (t) => new El(t), addEventListener() {}, removeEventListener() {}, execCommand() {} };
const window = { addEventListener() {}, scrollTo() {}, dispatchEvent() {}, devicePixelRatio: 1 };
const location = { hash: "#clients", pathname: "/s/TOKEN" }, history = { replaceState() {} };
const STORE = new Map(), localStorage = { getItem: (k) => STORE.get(k) ?? null, setItem: (k, v) => STORE.set(k, v), removeItem: (k) => STORE.delete(k) }, sessionStorage = localStorage;
const matchMedia = () => ({ matches: false, addEventListener() {} });
const ResizeObserver = undefined, requestAnimationFrame = () => {};
const navigator = { clipboard: { writeText: async (t) => { COPIED.push(t); } }, language: "ru" }, COPIED = [];
