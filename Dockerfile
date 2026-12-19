# AWG Router — панель управления AmneziaWG: клиенты, сервер, каскадная маршрутизация.
# Собирает amneziawg-go и awg (AWG 3.1) из исходников Amnezia, hev-socks5-tunnel (выходы SOCKS5);
# lego берётся из официального образа.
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

ARG AWG_GO_REF=v3.1.20261116
ARG AWG_GO_SHA=08fe3d33bbb116be09a6183d02609311b8b0c9e8
ARG AWG_TOOLS_REF=v3.1.20260812
ARG AWG_TOOLS_SHA=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
ARG WG_TOOLS_REF=v1.0.20260223
ARG WG_TOOLS_SHA=49ce333da02056ae7b22ee2aeb6afe8aaed79b19
ARG LEGO_IMAGE=goacme/lego:v5.8.2@sha256:35bc1a435059c2404229a97485668e74c1152dd0233fbe896bfc18c3961e6392
# 2.20.0 и 2.21.0 не брали за медленный выход под пределом скорости (~2–12 Мбит/с вместо ~16, hev-socks5-core 8e3b4cd). Это
# был стенд без задержки между сервером, прокси и сайтом: от 1 мс скорость у всех сборок одна (1.27.0, Ч6.07, road() в
# domains_socks_e2e). Менять номер незачем: то, что исправляла 8e3b4cd, — в стадии hev, а в этапе 3.1 программа своя
ARG HEV_REF=2.19.3
ARG HEV_SHA=c5584feca8f6df70ee53eb2879e034b849a3d15a

FROM ${LEGO_IMAGE} AS lego

FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS awg-go
ARG AWG_GO_SHA
RUN apk add --no-cache git
WORKDIR /src
RUN git init -q . && git remote add origin https://github.com/amnezia-vpn/amneziawg-go \
 && git fetch -q --depth 1 origin "${AWG_GO_SHA}" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${AWG_GO_SHA}"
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

# hev-socks5-tunnel (MIT): TUN → SOCKS5 для выходов через прокси. Его части (подмодули git) закреплены
# самим коммитом hev: подменить их, не поменяв его хеш, нельзя.
# Стек сигналов детектора переполнения — 64 КБ вместо SIGSTKSZ (8 КБ): musl с 1.2.6 (alpine 3.24) сверяет размер
# с sysconf(_SC_MINSIGSTKSZ), а на процессорах Intel с AMX (Xeon 4-го поколения и новее) это ~13 КБ — sigaltstack
# отказывал, и hev молча завершался с кодом 254: выходы SOCKS5 не запускались вовсе
# Приветствие и логин прокси — без MSG_MORE («данные ещё будут»): hev шлёт их и тут же ждёт ответа, а ядро держало такой
# пакет 200 мс — каждое соединение через выход SOCKS5 открывалось на 0,4 с дольше (без логина — на 0,2 с)
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS hev
ARG HEV_SHA
ARG HEV_SIGSTACK=third-part/hev-task-system/src/lib/misc/hev-task-stack-detector.c
ARG HEV_HELLO=src/core/src/hev-socks5-client.c
RUN apk add --no-cache git make gcc musl-dev linux-headers
WORKDIR /src
RUN git init -q . && git remote add origin https://github.com/heiher/hev-socks5-tunnel \
 && git fetch -q --depth 1 origin "${HEV_SHA}" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${HEV_SHA}" \
 && git submodule -q update --init --recursive --depth 1 \
 && sed -i 's/SIGSTKSZ/(64 * 1024)/g' "/src/${HEV_SIGSTACK}" \
 && test "$(grep -c '(64 \* 1024)' "/src/${HEV_SIGSTACK}")" -eq 2 \
 && test "$(grep -c 'MSG_WAITALL | MSG_MORE,' "/src/${HEV_HELLO}")" -eq 2 \
 && sed -i 's/ | MSG_MORE,/,/g' "/src/${HEV_HELLO}" \
 && test "$(grep -c '| MSG_MORE' "/src/${HEV_HELLO}")" -eq 0 \
 && make -C /src -j"$(nproc)" ENABLE_STATIC=1 \
 && install -D -m 0755 /src/bin/hev-socks5-tunnel /out/hev-socks5-tunnel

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
COPY --from=wg-tools /out/wg /usr/bin/wg
COPY --from=wg-tools /out/wg-quick /usr/bin/wg-quick
COPY --from=lego /lego /usr/bin/lego
COPY --from=hev /out/hev-socks5-tunnel /usr/bin/hev-socks5-tunnel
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
