"""«Готовые правила» (1.27.0, этап 5.1; владелец 2026-12-26): кнопка на «Маршрутизации» и в «Обзоре» → «Применить для России /
Китая / Ирана». Каждая страна — это три общих правила: «Сайты проверки IP» — «Блокировать», первым (одно на все страны); зоны
страны — «Напрямую» со своим DNS страны; адреса страны — «Напрямую». Здесь — только данные: зоны, DNS и список сайтов проверки IP;
правила собирает api/routing.py (country_preset)."""
from __future__ import annotations

from urllib.parse import urlsplit

from . import domains

# зоны — как их пишут люди (с точкой, своими буквами); в список доменов их разбирает domains.parse (в punycode)
PRESETS: dict[str, dict] = {
    "ru": {"zones": (".ru", ".su", ".рф"), "dns": ("77.88.8.8", "77.88.8.1")},                 # Яндекс
    "cn": {"zones": (".cn", ".中国", ".中國"), "dns": ("223.5.5.5", "223.6.6.6")},              # Alibaba
    # Shecan: 178.22.122.100 и 185.51.200.2 — действующие (владелец 2026-11-27; адрес 94.232.174.194 с сайта отменён)
    "ir": {"zones": (".ir", ".ایران"), "dns": ("178.22.122.100", "185.51.200.2")},
}

IPCHECK_FILE = "category-ip-geo-detect"
IPCHECK_URL = f"https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/{IPCHECK_FILE}"
# что из этого списка не берётся: этим пользуются обычные сайты и приложения, а не только проверяют адрес (просмотрен целиком
# 2026-12-26). Вписанное в список руками действует и отсюда:
#   dadata.ru — подсказки адреса при заказе в российских магазинах: их спрашивает сам браузер покупателя;
#   api.beacondb.net — место по Wi-Fi у телефонов без сервисов Google и у Linux
IPCHECK_SKIP = frozenset({"dadata.ru", "beacondb.net", "api.beacondb.net"})


def is_ipcheck(url: str) -> bool:
    """Ссылка на список сайтов проверки IP — и вписанная руками: ветка, зеркало и «refs/heads» в ней бывают разными."""
    return urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1] == IPCHECK_FILE


def preset(cc) -> dict | None:
    return PRESETS.get(cc) if isinstance(cc, str) else None


def zones_text(cc: str) -> str:
    return "\n".join(PRESETS[cc]["zones"])


def zones(cc: str) -> list[str]:
    return domains.parse(zones_text(cc))
