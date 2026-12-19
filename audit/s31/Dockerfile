# ВРЕМЕННЫЙ образ стенда этапа 3.1, часть 1: Python образа панели, hev (стадия Dockerfile панели) и инструменты замера
ARG PYIMG
FROM s31-hev AS hev
FROM ${PYIMG}
RUN apk add --no-cache wireguard-tools-wg
COPY audit/s31/nt /usr/local/bin/nt
COPY --from=hev /out/hev-socks5-tunnel /usr/local/bin/hev-socks5-tunnel
