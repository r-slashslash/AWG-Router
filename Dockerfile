# AWG Router — панель управления AmneziaWG: клиенты, сервер, каскадная маршрутизация.
# Собирает amneziawg-go и awg (AWG 3.1) из исходников Amnezia, wg — из исходников WireGuard; lego берётся из официального образа.
#
# Один образ на всё (1.27.0, этап 2.5): из него же — свой контейнер AmneziaWG, вход WireGuard, маршрутизатор и вход SOCKS5;
# отдельного образа сервера (awg-server/Dockerfile) больше нет — из awg-server/ в образ идут только start.sh и router.sh.
# Своей точки входа у образа нет (CMD — панель): каждое тело создания называет свою (routernet.router_body, wginput,
# socksbox; свой контейнер установщика — docker create --entrypoint в install.sh), иначе контейнер сервера запустил бы
# панель вместо сервера. Проверки здоровья и тома у образа тоже нет — Docker наследует их в каждый контейнер, который их не
# отключил: проверка здоровья панели — в docker-compose.yml, её папка /data — том Compose (test_v127_oneimage.py).
#
# Чужой код — только по отпечатку (с 1.22.0): исходники — по хешу коммита (название версии на чужой странице
# можно незаметно переставить на другой код), образы — по sha256. Не совпало — сборка останавливается.
# Обновляя программу, меняйте и название версии (*_REF, для людей), и отпечаток (*_SHA) (это проверяет ProjectRulesTest).

ARG AWG_GO_REF=v3.1.20261221
ARG AWG_GO_SHA=1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11
ARG AWG_TOOLS_REF=v3.1.20260812
ARG AWG_TOOLS_SHA=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
ARG WG_TOOLS_REF=v1.0.20260223
ARG WG_TOOLS_SHA=49ce333da02056ae7b22ee2aeb6afe8aaed79b19
ARG LEGO_IMAGE=goacme/lego:v5.10.3@sha256:0fa29493509862be957ae838f71b1694dc62f57bd39deedad339b9d62d43bbf3

FROM ${LEGO_IMAGE} AS lego

FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS awg-go
ARG AWG_GO_SHA
RUN apk add --no-cache git
WORKDIR /src
RUN git init -q . && git remote add origin https://github.com/amnezia-vpn/amneziawg-go \
 && git fetch -q --depth 1 origin "${AWG_GO_SHA}" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${AWG_GO_SHA}"
# Очереди пакетов — 32 пачки вместо 1024 (Я12.03): буферы в них без предела, и на занятом процессоре одна большая загрузка
# занимала до полутора гигабайт — на сервере с 1 ГБ ядро убивало программу, и VPN пропадал у всех. Скорость та же. Строк стало не
# две, вид их другой или файл в сборку не идёт (новая версия программы) — сборка останавливается, а не выходит без этого
RUN f=queueconstants_default.go && sed -i -E 's/^(.?Queue(In|Out)boundSize +=) 1024$/\1 32/' "device/$f" \
 && test "$(grep -cE '^.?Queue(In|Out)boundSize += 32$' "device/$f")" = 2 && go list -f '{{.GoFiles}}' ./device | grep -qw "$f"
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/amneziawg-go .

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS awg-tools
ARG AWG_TOOLS_SHA
RUN apk add --no-cache git build-base linux-headers
# статическая сборка: этот же awg копируется на хост в режиме «AWG на хосте»
WORKDIR /src
RUN git init -q . && git remote add origin https://github.com/amnezia-vpn/amneziawg-tools \
 && git fetch -q --depth 1 origin "${AWG_TOOLS_SHA}" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${AWG_TOOLS_SHA}" \
 && make -C /src/src -j"$(nproc)" LDFLAGS=-static \
 && install -D -m 0755 /src/src/wg /out/awg \
 && install -D -m 0755 /src/src/wg-quick/linux.bash /out/awg-quick

# wireguard-tools (GPL-2.0, авторы WireGuard): wg и wg-quick — сервер обычного WireGuard на WireGuard ядра Linux (1.27.0,
# вход WireGuard; С4, С5). Где ядро без WireGuard (OpenVZ, LXC), вход поднимается через awg-quick на amneziawg-go без
# маскировки — он совместим с WireGuard. Статическая сборка: этот же wg копируется на хост в режиме «на хосте»
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS wg-tools
ARG WG_TOOLS_SHA
RUN apk add --no-cache git build-base linux-headers
WORKDIR /src
RUN git init -q . && git remote add origin https://github.com/WireGuard/wireguard-tools \
 && git fetch -q --depth 1 origin "${WG_TOOLS_SHA}" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${WG_TOOLS_SHA}" \
 && make -C /src/src -j"$(nproc)" LDFLAGS=-static \
 && install -D -m 0755 /src/src/wg /out/wg \
 && install -D -m 0755 /src/src/wg-quick/linux.bash /out/wg-quick

FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd
# по этой метке GHCR связывает готовый образ с репозиторием
LABEL org.opencontainers.image.source="https://github.com/r-slashslash/AWG-Router"
# для контейнеров серверов и маршрутизатора (как в образе сервера до этапа 2.5): dumb-init — их первый процесс, iptables — NAT
# клиентов в start.sh, kmod — загрузка модуля ядра из смонтированного /lib/modules (модули хоста сжаты, busybox их не грузит),
# iputils-arping — объявить свой адрес в связи (start.sh, router.sh)
RUN apk add --no-cache iproute2 iproute2-tc nftables util-linux-misc procps-ng ca-certificates openssl bash \
    dumb-init iptables kmod iputils-arping
COPY --from=awg-go /out/amneziawg-go /usr/bin/amneziawg-go
COPY --from=awg-tools /out/awg /usr/bin/awg
COPY --from=awg-tools /out/awg-quick /usr/bin/awg-quick
# wg и wg-quick — не в /usr/bin, там только ссылки (Я8а.14): в Ubuntu 26.04 у AppArmor есть свои правила для /usr/bin/wg, по пути
# самого файла, и контейнер панели под них попадал — читать файлы ей было нельзя, ни выходы WireGuard, ни его клиенты не работали
COPY --from=wg-tools /out/wg /out/wg-quick /opt/awg-router/bin/
RUN ln -s /opt/awg-router/bin/wg /opt/awg-router/bin/wg-quick /usr/bin/
COPY --from=lego /lego /usr/bin/lego
# скрипты запуска контейнеров серверов (start.sh: свой AmneziaWG, вход WireGuard) и маршрутизатора (router.sh) — на тех же
# местах, что в образе сервера до этапа 2.5; /opt/amnezia/awg — папка сервера своего контейнера (туда монтируется его папка)
COPY awg-server/start.sh awg-server/router.sh /opt/amnezia/
RUN mkdir -p /opt/amnezia/awg && chmod 0755 /opt/amnezia/start.sh /opt/amnezia/router.sh
WORKDIR /opt/awg-router
COPY app ./app
# Байткод заранее. В образе Python нет .pyc даже у стандартной библиотеки, а PYTHONDONTWRITEBYTECODE не даёт их
# записать: каждый запуск панели (и каждая проверка здоровья) компилировал всё заново — на VPS с одним ядром это
# 3 секунды до того, как панель ставит свои правила (у контейнера приложения AmneziaVPN всё это время клиенты шли
# мимо выходов). Импорт панели в демо-режиме компилирует ровно то, что ей нужно из стандартной библиотеки.
RUN python3 -m compileall -q app \
 && DRY_RUN=1 DATA_DIR=/tmp/awgr-build PANEL_PASSWORD=build \
    python3 -c "import app.main, app.sniproxy, app.dnsproxy, app.probe, app.tgreq, app.webfront, app.ctflush, app.socksinput, app.socksout" \
 && rm -rf /tmp/awgr-build
ENV DATA_DIR=/data PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
STOPSIGNAL SIGTERM
CMD ["python3", "-m", "app.main"]
