// Запуск: тексты страницы и первый запрос состояния. Грузится последним, когда все функции уже есть.
"use strict";

window.addEventListener("beforeunload", (e) => {
  if (routingDirty() || (tab === "server" && srvDirty()) || (tab === "system" && typedFields().length)) { e.preventDefault(); e.returnValue = ""; }
});
applyStaticTexts();
$("#tabs").addEventListener("scroll", tabsShow, { passive: true });
window.addEventListener("resize", tabsShow);
boot();
