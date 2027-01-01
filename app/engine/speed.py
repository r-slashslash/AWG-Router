"""Ограничения скорости: план shaping.plan и его применение через tc (HTB, ifb для входящего)."""
from __future__ import annotations

import logging
import os
import re
import time

from .. import config, groups, protos, shaping, system
from ..i18n import Msg
from . import split
from .common import RUN_DIR

log = logging.getLogger("awgr.engine")


class SpeedMixin:
    """Ограничения скорости: tc (часть Engine)."""

    # ------------------------------------------------ ограничение скорости (tc)
    def shaping_plan(self, t: system.Target, st: dict) -> dict | None:
        """Очереди по протоколам (этап 2.3, часть 3; Р4, С12): у каждого протокола с клиентами сейчас (system.client_groups)
        свой общий лимит (protos: settings.shaping у AmneziaWG, settings.<протокол>.shaping у остальных) и свои клиенты в
        нём — общий лимит одного протокола клиентов другого не держит. Режим хоста — дерево на интерфейсе каждого сервера
        (awg0, awgw0) и свой ifb отдачи; маршрутизатор — одно дерево на связи, по ветке на протокол (по подсети). Выключенный
        протокол (его интерфейса нет, подсети нет в правилах) — без дерева: на хосте awg0 нет — его очередей не ставить
        (иначе ошибка tc раз в минуту; этап 2.3, часть 1б). Выходы — как всегда.
        None — подсеть входа не прочиталась (вход перезапускается под проходом): «не знаю», очереди остаются как стоят —
        иначе этот проход снял бы ветку протокола и следующий поставил бы снова (подводный камень 24)."""
        lim = st.get("limits") or {}
        try:
            nets = system.client_groups(t, strict=True)
        except Exception as e:  # noqa: BLE001
            log.info("speed limits: client subnet not read (%s) — queues left as they are", e)
            return None
        by_proto: dict[str, dict] = {}
        for c in self.led:
            if c.get("ip"):
                who = groups.of(st, c["public_key"])
                L = lim.get(who) or {}
                by_proto.setdefault(c.get("proto") or "awg", {})[c["ip"]] = {
                    "down": L.get("rate_down"), "up": L.get("rate_up"),
                    # клиент из устройств: очередь одна на все (shaping), на разных протоколах — предел делится (split.py)
                    **({"of": who, "on": bool(c.get("enabled", True))} if groups.is_cid(who) else {})}
        out = []
        for proto, kind, val in nets:
            dev = val if kind == "iface" else t.iface
            out.append({"dev": dev, "ifb": shaping.ifb_of(dev, t.iface), "no": protos.PROTOS.index(proto),
                        "net": val if kind == "net" else None, "total": protos.get(st, proto, "shaping"),
                        "clients": by_proto.get(proto, {}), "lan": [(n, ip) for n, ip, p in self.behind_rows() if p == proto]})
        exits = [{"num": r.num, "iface": r.iface, "down": u.get("rate_down"), "up": u.get("rate_up")}
                 for u in st["upstreams"] if (r := self.rt.get(u["id"])) and r.target_key == t.key
                 and getattr(r, "kind", "awg") != "socks5"]       # предел выхода SOCKS5 держит его программа (engine/sox.py)
        return shaping.plan_groups(out, exits)

    def _ifb_source(self, t: system.Target, ifb: str) -> str | None:
        """ifb → интерфейс, входящий трафик которого он ограничивает (awgq0 → главный интерфейс клиентов: awg0 или связь
        маршрутизатора; awgqN → выход awgrN; awgqw0 → awgw0 — сервер WireGuard на хосте, этап 2.3, часть 3)."""
        m = re.fullmatch(re.escape(shaping.IFB_PREFIX) + r"(\d+)", ifb)
        if not m:
            return shaping.server_of_ifb(ifb)
        return t.iface if m.group(1) == "0" else f"{config.IFACE_PREFIX}{int(m.group(1))}"

    @split.locked
    def _sync_shaping(self, t: system.Target, st: dict) -> None:
        """Держит очереди tc такими, как в настройках ограничения скорости. Ничего не задано — tc
        не вызывается вовсе (кроме одной уборки на цель: остатки прошлого запуска панели)."""
        p = self.shaping_plan(t, st)
        if p is None:
            return                                   # подсеть входа не прочиталась — очереди как стоят
        roots, ingress, shared = p["roots"], p["ingress"], p.get("split") or {}
        if shared or getattr(self, "_splits", None):
            self._split_take(shared)
        if not roots and self._shape_key == t.key and not self._shape:
            self.shape_state = None
            return
        if config.DRY_RUN:
            self.shape_state = {"state": "on"} if roots else None
            self._shape = {d: shaping.digest(c) for d, c in roots.items()}
            self._shape_key = t.key
            return
        now = time.time()
        sig = shaping.digest([sorted(roots.items()), sorted(ingress.items()), t.key])
        st_ = self.shape_state or {}
        if st_.get("state") == "error" and st_.get("sig") == sig and now < self._shape_retry:
            return                                   # та же ошибка — не чаще раза в минуту
        q = t.ns(["tc", "-j", "qdisc", "show"], check=False, timeout=20)
        if q.returncode != 0:
            if roots:
                self._shape_failed(sig, Msg("sh.no_tc", detail=(q.stderr or q.stdout or "").strip()[-200:]))
            else:
                self.shape_state, self._shape_key = None, t.key
            return
        ours, ing = shaping.parse_qdiscs(q.stdout)
        links = self._links(t) or set()
        # лишнее: сначала перенаправление, потом сам ifb (пакеты в пропавший ifb отбрасывались бы)
        for l in sorted(links):
            src = self._ifb_source(t, l)
            if not src or ingress.get(src) == l:
                continue
            if src in ing and src not in ingress:
                t.ns(["tc", "qdisc", "del", "dev", src, "ingress"], check=False)
            t.ns(["ip", "link", "del", l], check=False)
            self._shape.pop("ing:" + src, None)
            self._shape.pop(l, None)
        for dev in ours - set(roots):
            t.ns(["tc", "qdisc", "del", "dev", dev, "root"], check=False)
            self._shape.pop(dev, None)
        self._shape_key = t.key
        errors = []
        for ifb in ingress.values():
            if ifb not in links:
                r = t.ns(["ip", "link", "add", ifb, "type", "ifb"], check=False)
                if r.returncode != 0:
                    errors.append(Msg("sh.no_ifb", detail=(r.stderr or r.stdout or "").strip()[-200:]))
                    continue
                links.add(ifb)
                # перенаправление смотрит на прежний ifb, которого нет (`rmmod ifb`, `ip link del`): ядро выбрасывает всё, что шлют
                # клиенты, — поставить и его заново (Я6б.15)
                self._shape = {k: v for k, v in self._shape.items() if v != ifb}
            t.ns(["ip", "link", "set", ifb, "up"], check=False)
        for dev, cmds in roots.items():
            h = shaping.digest(cmds)
            if dev not in links and dev != t.iface:
                continue                              # ifb не создался (ошибка уже есть) или нет интерфейса сервера на хосте
                #                                       (служба перезапускается: дерево поставит следующий проход)
            if dev in ours and self._shape.get(dev) == h:
                continue
            if dev in ours:
                t.ns(["tc", "qdisc", "del", "dev", dev, "root"], check=False)
            err = self._tc_batch(t, dev, cmds)
            if err:
                errors.append(Msg("sh.failed", dev=dev, detail=err))
                self._shape.pop(dev, None)
                if getattr(self, "_split_now", None):
                    self._split_fresh(dev)
                t.ns(["tc", "qdisc", "del", "dev", dev, "root"], check=False)   # не оставлять половину
            else:
                self._shape[dev] = h
                if getattr(self, "_split_now", None):
                    self._split_fresh(dev)
        if shared or getattr(self, "_split_now", None):
            self._split_apply(t)
        for src, ifb in ingress.items():
            k = "ing:" + src
            if ifb not in links and src in ing:       # новый ifb не создался: без предела лучше, чем без интернета у всех
                t.ns(["tc", "qdisc", "del", "dev", src, "ingress"], check=False)
                self._shape.pop(k, None)
            if ifb not in links or (src not in links and src != t.iface):
                continue                              # перенаправлять некуда или неоткуда (awgw0 ещё нет) — следующий проход
            if src in ing and self._shape.get(k) == ifb:
                continue
            if src in ing:
                t.ns(["tc", "qdisc", "del", "dev", src, "ingress"], check=False)
            err = self._tc_batch(t, src + "-in", shaping.redirect(src, ifb))
            if err:
                errors.append(Msg("sh.failed", dev=src, detail=err))
                t.ns(["tc", "qdisc", "del", "dev", src, "ingress"], check=False)
                self._shape.pop(k, None)
            else:
                self._shape[k] = ifb
        self._shape = {k: v for k, v in self._shape.items()
                       if k in roots or (k.startswith("ing:") and k[4:] in ingress)}
        if errors:
            self._shape_failed(sig, errors[0])
        else:
            if st_.get("state") == "error":
                self.event("info", Msg("ev.shaping_ok"))
            self.shape_state = {"state": "on"} if roots else None

    def _shape_failed(self, sig: str, err: Msg) -> None:
        prev = self.shape_state or {}
        if prev.get("state") != "error" or str(prev.get("error")) != str(err):
            self.event("warn", Msg("ev.shaping_failed", error=err))
        self.shape_state = {"state": "error", "error": err, "sig": sig}
        self._shape_retry = time.time() + 60

    def _tc_batch(self, t: system.Target, name: str, cmds: list[str]) -> str | None:
        """Команды через tc -batch. → None или текст ошибки."""
        path = os.path.join(RUN_DIR, f"tc-{name}.batch")
        with open(path, "w") as f:
            f.write("\n".join(cmds) + "\n")
        r = t.ns(["tc", "-batch", path], check=False, timeout=30)
        return None if r.returncode == 0 else (r.stderr or r.stdout or "").strip()[-300:] or "tc"

    @split.locked
    def _clear_shaping(self, t: system.Target) -> None:
        """Убирает все наши очереди и ifb (удаление панели, «восстановить при остановке»)."""
        if config.DRY_RUN:
            return
        q = t.ns(["tc", "-j", "qdisc", "show"], check=False, timeout=20)
        if q.returncode != 0:
            return
        ours, ing = shaping.parse_qdiscs(q.stdout)
        for l in sorted(self._links(t) or ()):
            src = self._ifb_source(t, l)
            if src:
                if src in ing:
                    t.ns(["tc", "qdisc", "del", "dev", src, "ingress"], check=False)
                t.ns(["ip", "link", "del", l], check=False)
        for dev in ours:
            t.ns(["tc", "qdisc", "del", "dev", dev, "root"], check=False)
        self._shape, self._shape_key, self.shape_state = {}, None, None
        self._split_clear()
