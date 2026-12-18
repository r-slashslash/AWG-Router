# ВРЕМЕННЫЙ образ стенда этапа 3.1, часть 1: Python образа панели, hev (стадия Dockerfile панели) и инструменты замера
ARG PYIMG
FROM alpine:3.25 AS nt
RUN apk add --no-cache gcc musl-dev linux-headers
COPY audit/s31/nt.c /nt.c
RUN gcc -O2 -static -o /nt /nt.c
FROM s31-hev AS hev
FROM ${PYIMG}
COPY --from=nt /nt /usr/local/bin/nt
COPY --from=hev /out/hev-socks5-tunnel /usr/local/bin/hev-socks5-tunnel
