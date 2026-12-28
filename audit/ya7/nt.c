/* ВРЕМЕННЫЙ стенд этапа 3.1, часть 1: «сайт», прокси SOCKS5 и клиент замеров на C — чтобы на 1 vCPU мерить выход, а не Python стенда.
 * nt sink                      — TCP 5001 приём, 5002 отдача, 5003 эхо, 5005 сто байт сразу, 5006 «N байт по запросу», 5007 эхо и закрыть; UDP 5004 эхо
 * nt proxy IP PORT [USER PW]   — SOCKS5: CONNECT (splice) и UDP ASSOCIATE
 * nt down|up IP N SECS SKIP    — N потоков; Мбит/с после разгона SKIP
 * nt rate down|up IP MBIT SECS — ровная скорость одним соединением
 * nt cps IP CONC SECS          — новые соединения в секунду (64 байта туда-обратно, закрывает сайт)
 * nt ttfb IP CONC REPS         — CONC соединений разом: мс до первого байта
 * nt hold IP N                 — держать N соединений до конца stdin, потом проверить каждое
 * nt ping IP SECS MS           — эхо 64 байта раз в MS: задержка
 * nt udp IP FLOWS PPS SIZE SECS— эхо UDP; PPS 0 — сколько пройдёт (окно 64 на поток)
 * nt udpnew IP PPS SECS        — каждая датаграмма — новый поток (как DNS)
 * nt udpfan IP/24 PPS SECS     — один сокет к 250 адресам (как торренты)                                                        */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#define BUF (256 * 1024)
#define MAXFD 70000
static char buf[BUF], zero[BUF];
static int ep;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void die(const char *m) { perror(m); exit(2); }
static void add(int fd, uint32_t ev) { struct epoll_event e = {.events = ev, .data.fd = fd}; if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e)) die("add"); }
static void mod(int fd, uint32_t ev) { struct epoll_event e = {.events = ev, .data.fd = fd}; epoll_ctl(ep, EPOLL_CTL_MOD, fd, &e); }
static void nodelay(int s) { int o = 1; setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &o, sizeof o); }
static struct sockaddr_in sa(const char *ip, int port) { struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)}; inet_pton(AF_INET, ip, &a.sin_addr); return a; }
/* толпа стенда ходит к сайту x.x.x.77: у таких соединений очереди самого стенда крошечные — память ядра на машине одна на всех */
static void tiny(int s) { int v = 2048; setsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, sizeof v); setsockopt(s, SOL_SOCKET, SO_RCVBUF, &v, sizeof v); }
static void small(int s, int v) { setsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, sizeof v); }
static int is78(struct in_addr a) { return (ntohl(a.s_addr) & 255) == 78; } /* .78 — толпа, которая сначала скачала своё: очередь прокси к серверу 64 КБ */
static int is77(struct in_addr a) { return (ntohl(a.s_addr) & 255) == 77 || is78(a); }
static int cmp(const void *a, const void *b) { double x = *(double *)a, y = *(double *)b; return x < y ? -1 : x > y; }

/* ------------------------------------------------------------------ сайт */
enum { K_NONE, K_LISTEN, K_DISCARD, K_SOURCE, K_ECHO, K_REQ, K_ONCE, K_UDP, K_CLI, K_OUT, K_CTL, K_UC, K_UO };
static struct fdst { int kind, port, peer, st, n, pr, pw, inpipe, eof; uint64_t left; char b[600]; struct sockaddr_in ca; int ca_ok; } *F;
static int listen_on(const char *ip, int port) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), o = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &o, sizeof o);
    struct sockaddr_in a = sa(ip, port); if (bind(s, (void *)&a, sizeof a) || listen(s, 8192)) die("listen");
    memset(&F[s], 0, sizeof F[s]); F[s].kind = K_LISTEN; F[s].port = port; add(s, EPOLLIN); return s; }
static void sink(void) {
    int ports[] = {5001, 5002, 5003, 5005, 5006, 5007};
    for (int i = 0; i < 6; i++) listen_on("0.0.0.0", ports[i]);
    int u = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), o = 1, big = 8 << 20; struct sockaddr_in a = sa("0.0.0.0", 5004);
    setsockopt(u, SOL_IP, IP_PKTINFO, &o, sizeof o); setsockopt(u, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big); setsockopt(u, SOL_SOCKET, SO_SNDBUFFORCE, &big, sizeof big);
    if (bind(u, (void *)&a, sizeof a)) die("bind udp"); F[u].kind = K_UDP; add(u, EPOLLIN);
    static char ub[64][2048], cb[64][64]; struct mmsghdr mm[64]; struct iovec iv[64]; struct sockaddr_in from[64];
    struct epoll_event ev[256];
    for (;;) { int n = epoll_wait(ep, ev, 256, -1);
        for (int i = 0; i < n; i++) { int s = ev[i].data.fd; struct fdst *f = &F[s]; ssize_t k;
            if (f->kind == K_LISTEN) { for (int j = 0; j < 256; j++) { int c = accept4(s, 0, 0, SOCK_NONBLOCK); if (c < 0) break; if (c >= MAXFD) { close(c); continue; }
                    nodelay(c); { struct sockaddr_in me; socklen_t ml = sizeof me; if (!getsockname(c, (void *)&me, &ml) && is77(me.sin_addr)) { struct sockaddr_in pe; ml = sizeof pe; tiny(c); if (is78(me.sin_addr) && !getpeername(c, (void *)&pe, &ml) && ((ntohl(pe.sin_addr.s_addr) >> 8) & 255) == 2) small(c, 32768); /* без прокси: очередь — через настоящую дорогу */ } } memset(&F[c], 0, 60); F[c].left = 0; F[c].port = f->port;
                    switch (f->port) { case 5001: F[c].kind = K_DISCARD; add(c, EPOLLIN); break; case 5002: F[c].kind = K_SOURCE; if (getenv("SBUF")) small(c, atoi(getenv("SBUF"))); add(c, EPOLLOUT); break;
                    case 5003: F[c].kind = K_ECHO; add(c, EPOLLIN); break; case 5005: send(c, zero, 100, MSG_NOSIGNAL); F[c].kind = K_DISCARD; add(c, EPOLLIN); break;
                    case 5006: F[c].kind = K_REQ; add(c, EPOLLIN); break; default: F[c].kind = K_ONCE; add(c, EPOLLIN); } } }
            else if (f->kind == K_UDP) { for (int r = 0; r < 4; r++) { for (int j = 0; j < 64; j++) { iv[j] = (struct iovec){ub[j], 2048};
                        mm[j].msg_hdr = (struct msghdr){&from[j], sizeof from[j], &iv[j], 1, cb[j], 64, 0}; }
                    int g = recvmmsg(s, mm, 64, MSG_DONTWAIT, 0); if (g <= 0) break;
                    for (int j = 0; j < g; j++) { iv[j].iov_len = mm[j].msg_len; struct cmsghdr *c = CMSG_FIRSTHDR(&mm[j].msg_hdr);
                        if (c) { struct in_pktinfo *pi = (void *)CMSG_DATA(c); pi->ipi_ifindex = 0; pi->ipi_spec_dst = pi->ipi_addr; } }
                    sendmmsg(s, mm, g, 0); if (g < 64) break; } }
            else if (f->kind == K_SOURCE) { for (int j = 0; j < 8; j++) { k = send(s, zero, BUF, MSG_NOSIGNAL); if (k < 0) { if (errno != EAGAIN) close(s); break; } } }
            else if (f->kind == K_REQ && (ev[i].events & EPOLLOUT)) { while (f->left) { k = send(s, zero, f->left > BUF ? BUF : f->left, MSG_NOSIGNAL); if (k <= 0) break; f->left -= k; }
                if (!f->left) mod(s, EPOLLIN); else if (errno != EAGAIN) close(s); }
            else { k = recv(s, buf, BUF, 0); if (k <= 0) { if (k == 0 || errno != EAGAIN) close(s); continue; }
                if (f->kind == K_ECHO || f->kind == K_ONCE) { send(s, buf, k, MSG_NOSIGNAL); if (f->kind == K_ONCE) { shutdown(s, SHUT_WR); f->kind = K_DISCARD; } }
                if (f->kind == K_REQ) { for (ssize_t j = 0; j + 8 <= k; j += 8) { uint64_t v; memcpy(&v, buf + j, 8); f->left += v; } mod(s, EPOLLIN | EPOLLOUT); } } } } }

/* ------------------------------------------------------------------ прокси */
static const char *PU, *PP; static struct sockaddr_in PA;
static void pclose2(int s) { struct fdst *f = &F[s]; int p = f->peer; if (f->pr) { close(f->pr); close(f->pw); f->pr = 0; } f->kind = K_NONE; close(s);
    if (p > 0 && F[p].kind) { F[p].peer = 0; pclose2(p); } }
static void pump(int s) { struct fdst *f = &F[s], *o; int d = f->peer; ssize_t k; if (!d) return; o = &F[d]; (void)o;
    for (;;) { /* до EAGAIN: события — по перепаду, недочитанное иначе ждало бы следующего */
        if (!f->inpipe && !f->eof) { k = splice(s, 0, f->pw, 0, BUF, SPLICE_F_MOVE | SPLICE_F_NONBLOCK); if (k < 0) { if (errno == EAGAIN) return; pclose2(s); return; } if (!k) { f->eof = 1; } f->inpipe = k; }
        while (f->inpipe) { k = splice(f->pr, 0, d, 0, f->inpipe, SPLICE_F_MOVE | SPLICE_F_NONBLOCK); if (k < 0) { if (errno == EAGAIN) return; pclose2(s); return; } f->inpipe -= k; }
        if (f->eof) { if (f->eof == 1) { shutdown(d, SHUT_WR); f->eof = 2; if (F[d].eof == 2) pclose2(s); } return; } } }
static void reply(int s, int rep, struct sockaddr_in *b) { unsigned char r[10] = {5, rep, 0, 1}; if (b) { memcpy(r + 4, &b->sin_addr, 4); memcpy(r + 8, &b->sin_port, 2); } send(s, r, 10, MSG_NOSIGNAL); }
static void mkpipe(struct fdst *f) { int p[2]; if (pipe2(p, O_NONBLOCK)) die("pipe"); f->pr = p[0]; f->pw = p[1]; fcntl(p[1], F_SETPIPE_SZ, BUF); }
static void pcli(int s) { struct fdst *f = &F[s]; ssize_t k;
    if (f->st == 8) return; /* соединение с сайтом ещё открывается: байты клиента ждут в сокете */
    if (f->st == 9) { pump(s); if (F[s].kind && F[s].peer) pump(F[s].peer); return; }
    for (;;) { int need = f->st == 0 ? (f->n < 2 ? 2 : 2 + (unsigned char)f->b[1]) : f->st == 1 ? (f->n < 2 ? 2 : f->n < 3 + (unsigned char)f->b[1] ? 3 + (unsigned char)f->b[1] : 3 + (unsigned char)f->b[1] + (unsigned char)f->b[2 + (unsigned char)f->b[1]]) : f->st == 2 ? 10 : 600;
        if (f->n < need) { k = recv(s, f->b + f->n, need - f->n, 0); if (k <= 0) { if (k == 0 || errno != EAGAIN) pclose2(s); return; } f->n += k; continue; }
        if (f->st == 0) { send(s, PU ? "\x05\x02" : "\x05\x00", 2, MSG_NOSIGNAL); f->st = PU ? 1 : 2; f->n = 0; }
        else if (f->st == 1) { int ul = (unsigned char)f->b[1], pl = (unsigned char)f->b[2 + ul]; int ok = ul == (int)strlen(PU) && !memcmp(f->b + 2, PU, ul) && pl == (int)strlen(PP) && !memcmp(f->b + 3 + ul, PP, pl);
            send(s, ok ? "\x01\x00" : "\x01\x01", 2, MSG_NOSIGNAL); if (!ok) { pclose2(s); return; } f->st = 2; f->n = 0; }
        else if (f->st == 2) { if (f->b[3] != 1) { reply(s, 8, 0); pclose2(s); return; }
            if (f->b[1] == 1) { int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0); if (c < 0 || c >= MAXFD) { pclose2(s); return; } nodelay(c); struct sockaddr_in a = {.sin_family = AF_INET}; memcpy(&a.sin_addr, f->b + 4, 4); memcpy(&a.sin_port, f->b + 8, 2); if (is77(a.sin_addr)) { tiny(c); if (is78(a.sin_addr)) small(s, 32768); else tiny(s); }
                memset(&F[c], 0, 60); F[c].ca_ok = 0; F[c].kind = K_OUT; F[c].peer = s; f->peer = c; mkpipe(f); mkpipe(&F[c]); f->st = 8; if (connect(c, (void *)&a, sizeof a) && errno != EINPROGRESS) { reply(s, 5, 0); pclose2(s); return; }
                add(c, EPOLLOUT | EPOLLIN | EPOLLET); return; }
            int u = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), o = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), big = 4 << 20; if (o < 0 || o >= MAXFD) { pclose2(s); return; }
            struct sockaddr_in a = PA, b; a.sin_port = 0; socklen_t l = sizeof b; bind(u, (void *)&a, sizeof a); getsockname(u, (void *)&b, &l); setsockopt(u, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big); setsockopt(o, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big);
            memset(&F[u], 0, 60); memset(&F[o], 0, 60); F[u].ca_ok = 0; F[u].kind = K_UC; F[o].kind = K_UO; F[u].pr = 0; F[u].st = o; F[o].st = u; f->st = 10; f->peer = 0; f->port = u; f->left = o; add(u, EPOLLIN); add(o, EPOLLIN); reply(s, 0, &b); return; }
        else return; } }
static void proxy(const char *ip, int port) {
    PA = sa(ip, port); listen_on(ip, port); struct epoll_event ev[256];
    static char ub[64][2100]; struct mmsghdr mm[64]; struct iovec iv[64][2]; struct sockaddr_in from[64]; static unsigned char hd[64][10];
    for (;;) { int n = epoll_wait(ep, ev, 256, -1);
        for (int i = 0; i < n; i++) { int s = ev[i].data.fd; struct fdst *f = &F[s];
            if (f->kind == K_LISTEN) { for (int j = 0; j < 256; j++) { int c = accept4(s, 0, 0, SOCK_NONBLOCK); if (c < 0) break; if (c >= MAXFD - 10) { close(c); continue; } nodelay(c); memset(&F[c], 0, 60); F[c].ca_ok = 0; F[c].kind = K_CLI; add(c, EPOLLIN | EPOLLOUT | EPOLLET); } }
            else if (f->kind == K_OUT) { if (F[f->peer].st == 8) { int e = 0; socklen_t l = sizeof e; if (!(ev[i].events & EPOLLOUT)) continue; getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l); if (e) { int p = f->peer; reply(p, 5, 0); pclose2(s); continue; }
                    struct sockaddr_in b; l = sizeof b; getsockname(s, (void *)&b, &l); reply(f->peer, 0, &b); F[f->peer].st = 9; }
                pump(s); if (F[s].kind && F[s].peer) pump(F[s].peer); }
            else if (f->kind == K_CLI) { if (f->st == 10) { ssize_t k = recv(s, buf, BUF, 0); if (k == 0 || (k < 0 && errno != EAGAIN)) { F[f->port].kind = K_NONE; F[f->left].kind = K_NONE; close(f->port); close(f->left); f->kind = K_NONE; close(s); } } else pcli(s); }
            else if (f->kind == K_UC || f->kind == K_UO) { int o = f->st, uc = f->kind == K_UC; for (int r = 0; r < 4; r++) { for (int j = 0; j < 64; j++) { iv[j][0] = (struct iovec){ub[j], 2100}; mm[j].msg_hdr = (struct msghdr){&from[j], sizeof from[j], iv[j], 1}; }
                    int g = recvmmsg(s, mm, 64, MSG_DONTWAIT, 0), m = 0; if (g <= 0) break; if (uc) { f->ca = from[0]; f->ca_ok = 1; } else if (!F[o].ca_ok) break;
                    for (int j = 0; j < g; j++) { int len = mm[j].msg_len;
                        if (uc) { if (len < 10 || ub[j][3] != 1) continue; struct sockaddr_in *d = &from[j]; d->sin_family = AF_INET; memcpy(&d->sin_addr, ub[j] + 4, 4); memcpy(&d->sin_port, ub[j] + 8, 2); iv[j][0] = (struct iovec){ub[j] + 10, len - 10}; mm[m].msg_hdr = (struct msghdr){d, sizeof *d, iv[j], 1}; m++; }
                        else { memcpy(hd[j], "\0\0\0\1", 4); memcpy(hd[j] + 4, &from[j].sin_addr, 4); memcpy(hd[j] + 8, &from[j].sin_port, 2); iv[j][0] = (struct iovec){hd[j], 10}; iv[j][1] = (struct iovec){ub[j], len}; mm[m].msg_hdr = (struct msghdr){&F[o].ca, sizeof F[o].ca, iv[j], 2}; m++; } }
                    if (m) sendmmsg(o, mm, m, 0); if (g < 64) break; } } } } }

/* ------------------------------------------------------------------ клиент */
static int dial(const char *ip, int port) { int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0); if (s < 0) die("socket"); nodelay(s); struct sockaddr_in a = sa(ip, port); if (connect(s, (void *)&a, sizeof a) && errno != EINPROGRESS) { close(s); return -1; } return s; }
static void streams(int up, const char *ip, int n, double secs, double skip) {
    static uint64_t by[4096]; int *fd = calloc(n, sizeof *fd), err = 0; struct epoll_event ev[256]; double t0 = now(), m0 = 0; uint64_t *b0 = calloc(n, 8); int mark = 0;
    static int idx[MAXFD]; for (int i = 0; i < n; i++) { fd[i] = dial(ip, up ? 5001 : 5002); idx[fd[i]] = i; add(fd[i], up ? EPOLLOUT : EPOLLIN); }
    if (!up && getenv("HELLO")) { usleep(200000); for (int i = 0; i < n; i++) send(fd[i], getenv("HELLO"), strlen(getenv("HELLO")), MSG_NOSIGNAL); }
    for (;;) { double t = now(); if (!mark && t - t0 >= skip) { mark = 1; m0 = t; memcpy(b0, by, n * 8); } if (t - t0 >= skip + secs) break;
        int k = epoll_wait(ep, ev, 256, 50); for (int i = 0; i < k; i++) { int s = ev[i].data.fd; for (int r = 0; r < 4; r++) { ssize_t g = up ? send(s, zero, BUF, MSG_NOSIGNAL) : recv(s, buf, BUF, 0); if (g > 0) { by[idx[s]] += g; continue; } if (g == 0 || errno != EAGAIN) { err++; epoll_ctl(ep, EPOLL_CTL_DEL, s, 0); } break; } } }
    double dt = now() - m0, tot = 0, lo = 1e18, hi = 0; for (int i = 0; i < n; i++) { double v = (by[i] - b0[i]) * 8 / dt / 1e6; tot += v; if (v < lo) lo = v; if (v > hi) hi = v; }
    printf("{\"mbps\": %.2f, \"lo\": %.2f, \"hi\": %.2f, \"err\": %d}\n", tot, lo, hi, err); }
static void ratem(int up, const char *ip, double mbit, double secs) {
    int s = dial(ip, up ? 5001 : 5006); add(s, EPOLLIN | (up ? EPOLLOUT : 0)); double t0 = now(), per = 32768 * 8 / (mbit * 1e6), nx = t0; uint64_t got = 0, owe = 0; struct epoll_event ev[4];
    while (now() - t0 < secs) { double t = now(); while (nx <= t) { if (up) owe += 32768; else { uint64_t v = 32768; if (send(s, &v, 8, MSG_NOSIGNAL) != 8) break; } nx += per; }
        if (up) { while (owe) { ssize_t k = send(s, zero, owe > BUF ? BUF : owe, MSG_NOSIGNAL); if (k <= 0) break; owe -= k; got += k; } double d = nx - now(); if (d > 0) usleep(d * 1e6 + 1); else if (owe) epoll_wait(ep, ev, 4, 1); }
        else { double d = nx - now(); int k = epoll_wait(ep, ev, 4, d > 0 ? (int)(d * 1000) + 1 : 0); if (k > 0) { ssize_t g; while ((g = recv(s, buf, BUF, 0)) > 0) got += g; } } }
    printf("{\"mbps\": %.2f}\n", got * 8 / (now() - t0) / 1e6); }
static void ratex(int up, const char *ip, int n, double mbit, double secs) { /* mbit — всего на n соединений */
    int *fd = calloc(n, sizeof *fd); struct epoll_event ev[64]; for (int i = 0; i < n; i++) { fd[i] = dial(ip, up ? 5001 : 5006); if (!up) add(fd[i], EPOLLIN); }
    usleep(800000); double t0 = now(), per = 16384 * 8 / (mbit * 1e6), nx = t0; uint64_t got = 0, skip = 0; int c = 0;
    while (now() - t0 < secs) { double t = now(); while (nx <= t) { int s = fd[c]; c = (c + 1) % n; if (up) { ssize_t k = send(s, zero, 16384, MSG_NOSIGNAL); if (k > 0) got += k; else skip++; } else { uint64_t v = 16384; send(s, &v, 8, MSG_NOSIGNAL); } nx += per; }
        double d = nx - now(); if (up) { if (d > 0) usleep(d * 1e6 + 1); } else { int k = epoll_wait(ep, ev, 64, d > 0 ? (int)(d * 1000) + 1 : 0); for (int i = 0; i < k; i++) { ssize_t g; while ((g = recv(ev[i].data.fd, buf, BUF, 0)) > 0) got += g; } } }
    printf("{\"mbps\": %.2f, \"skip\": %lu}\n", got * 8 / (now() - t0) / 1e6, skip); }
static void cps(const char *ip, int conc, double secs) {
    struct epoll_event ev[256]; static char st[MAXFD]; uint64_t ok = 0, bad = 0; double t0 = now(); for (int i = 0; i < conc; i++) { int s = dial(ip, 5007); if (s >= 0) { st[s] = 0; add(s, EPOLLOUT); } }
    while (now() - t0 < secs) { int k = epoll_wait(ep, ev, 256, 100); for (int i = 0; i < k; i++) { int s = ev[i].data.fd, fin = 0; if (!st[s]) { if (send(s, zero, 64, MSG_NOSIGNAL) != 64) fin = 2; else { st[s] = 1; mod(s, EPOLLIN); } } else { ssize_t g = recv(s, buf, 128, 0); if (g > 0) st[s] = 2; else if (g == 0) fin = st[s] == 2 ? 1 : 2; else if (errno != EAGAIN) fin = 2; }
            if (fin) { if (fin == 1) ok++; else bad++; close(s); int c = dial(ip, 5007); if (c >= 0) { st[c] = 0; add(c, EPOLLOUT); } } } }
    printf("{\"cps\": %.1f, \"bad\": %lu}\n", ok / (now() - t0), bad); }
static void ttfb(const char *ip, int conc, int reps, int q) { static char sent[MAXFD]; double *all = calloc(conc * reps, 8), *last = calloc(reps, 8); int n = 0, bad = 0; struct epoll_event ev[256]; static double t0[MAXFD];
    for (int r = 0; r < reps; r++) { int open = 0; double b = now(); for (int i = 0; i < conc; i++) { int s = dial(ip, q ? 5003 : 5005); t0[s] = now(); sent[s] = 0; add(s, q ? EPOLLOUT : EPOLLIN); open++; }
        while (open && now() - b < 15) { int k = epoll_wait(ep, ev, 256, 100); for (int i = 0; i < k; i++) { int s = ev[i].data.fd; if (q && !sent[s]) { sent[s] = 1; send(s, zero, 300, MSG_NOSIGNAL); mod(s, EPOLLIN); continue; } ssize_t g = recv(s, buf, 200, 0); double t = now(); if (g > 0) all[n++] = (t - t0[s]) * 1000; else bad++; close(s); open--; if (!open) last[r] = (t - b) * 1000; } } usleep(150000); }
    qsort(all, n, 8, cmp); qsort(last, reps, 8, cmp); printf("{\"p50\": %.1f, \"p90\": %.1f, \"max\": %.1f, \"last_p50\": %.1f, \"n\": %d, \"bad\": %d}\n", n ? all[n / 2] : -1, n ? all[n * 9 / 10] : -1, n ? all[n - 1] : -1, last[reps / 2], n, bad); }
static void hold(const char *ip, int n) { int *fd = calloc(n, sizeof *fd), ok = 0, open = 0; double t0 = now(); struct epoll_event ev[256]; static char st[MAXFD]; int next = 0;
    while (ok < n && now() - t0 < 60) { while (open < 100 && next < n) { int s = dial(ip, 5003); if (s < 0) die("dial"); fd[next++] = s; st[s] = 0; add(s, EPOLLOUT); open++; }
        int k = epoll_wait(ep, ev, 256, 100); for (int i = 0; i < k; i++) { int s = ev[i].data.fd; if (!st[s]) { send(s, "x", 1, MSG_NOSIGNAL); st[s] = 1; mod(s, EPOLLIN); } else if (recv(s, buf, 10, 0) > 0) { if (st[s] == 1) { st[s] = 2; ok++; open--; } } else { epoll_ctl(ep, EPOLL_CTL_DEL, s, 0); open--; } } }
    printf("{\"held\": %d, \"secs\": %.2f}\n", ok, now() - t0); fflush(stdout); while (read(0, buf, 1) > 0) ; int alive = 0;
    for (int i = 0; i < next; i++) { struct timeval tv = {3, 0}; fcntl(fd[i], F_SETFL, 0); setsockopt(fd[i], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); if (send(fd[i], "k", 1, MSG_NOSIGNAL) == 1 && recv(fd[i], buf, 10, 0) > 0) alive++; } printf("{\"alive\": %d}\n", alive); }
static void ping(const char *ip, double secs, double ms) { int s = dial(ip, 5003); struct timeval tv = {5, 0}; fcntl(s, F_SETFL, 0); setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv); usleep(300000);
    static double a[100000]; int n = 0, bad = 0; double t0 = now(); while (now() - t0 < secs && n < 100000) { double t = now(); if (send(s, zero, 64, MSG_NOSIGNAL) != 64) { bad++; break; } int g = 0; while (g < 64) { ssize_t k = recv(s, buf, 64 - g, 0); if (k <= 0) break; g += k; } if (g < 64) { bad++; break; } double d = (now() - t) * 1000; a[n++] = d; if (ms > d) usleep((ms - d) * 1000); }
    qsort(a, n, 8, cmp); printf("{\"p50\": %.1f, \"p95\": %.1f, \"max\": %.1f, \"n\": %d, \"bad\": %d}\n", n ? a[n / 2] : -1, n ? a[n * 95 / 100] : -1, n ? a[n - 1] : -1, n, bad); }
#define RT 2000000
static void udpm(int mode, const char *ip, int flows, double pps, int size, double secs) { /* mode 0 — потоки, 1 — каждый пакет новый поток, 2 — веер */
    static float rtt[RT]; uint64_t sent = 0, got = 0; int nr = 0, *fd = calloc(flows ? flows : 1, sizeof *fd), cur = 0; struct epoll_event ev[256]; double t0, nx; char p[2048] = {0}; int big = 4 << 20, *infl = calloc(MAXFD, 4); static int ring[60000]; int rp = 0;
    struct sockaddr_in a = sa(ip, 5004); int nf = mode == 1 ? 0 : mode == 2 ? 1 : flows;
    for (int i = 0; i < nf; i++) { fd[i] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0); setsockopt(fd[i], SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big); if (mode == 0) connect(fd[i], (void *)&a, sizeof a); add(fd[i], EPOLLIN); }
    t0 = nx = now(); double end = t0 + secs, lastg = t0;
    while (now() < end + 0.5) { double t = now(); int k;
        if (t < end) { if (pps > 0) { int c = 0; while (nx <= t && c++ < 256) { memcpy(p, &t, 8); int s; if (mode == 1) { s = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0); if (s >= 0 && s < MAXFD) { connect(s, (void *)&a, sizeof a); add(s, EPOLLIN); if (ring[rp]) close(ring[rp]); ring[rp] = s; rp = (rp + 1) % 20000; send(s, p, size, 0); } }
                        else if (mode == 2) { struct sockaddr_in d = a; d.sin_addr.s_addr = (a.sin_addr.s_addr & htonl(0xffffff00)) | htonl(1 + sent % 250); sendto(fd[0], p, size, 0, (void *)&d, sizeof d); } else { send(fd[cur], p, size, 0); cur = (cur + 1) % flows; } sent++; nx += 1 / pps; } }
            else { if (t - lastg > 0.3) { memset(infl, 0, MAXFD * 4); lastg = t; } for (int i = 0; i < flows; i++) while (infl[fd[i]] < 64) { memcpy(p, &t, 8); if (send(fd[i], p, size, 0) < 0) break; infl[fd[i]]++; sent++; } } }
        double d = pps > 0 ? nx - now() : 0.001; k = epoll_wait(ep, ev, 256, d > 0.001 ? (int)(d * 1000) : pps > 0 ? 0 : 1); if (k == 0 && d > 0 && d <= 0.001 && t < end) usleep(50);
        for (int i = 0; i < k; i++) { int s = ev[i].data.fd; ssize_t g; for (int r = 0; r < 128 && (g = recv(s, p, sizeof p, 0)) >= 8; r++) { double s0; memcpy(&s0, p, 8); t = now(); if (nr < RT) rtt[nr++] = (t - s0) * 1000; got++; if (infl[s]) infl[s]--; lastg = t; } } }
    double *q = malloc(nr * 8 + 8); for (int i = 0; i < nr; i++) q[i] = rtt[i]; qsort(q, nr, 8, cmp);
    printf("{\"pps\": %.0f, \"loss\": %.4f, \"p50\": %.2f, \"p95\": %.2f, \"max\": %.2f, \"sent\": %lu}\n", got / secs, sent ? 1 - (double)got / sent : 0, nr ? q[nr / 2] : -1, nr ? q[(int)(nr * .95)] : -1, nr ? q[nr - 1] : -1, sent); }
int main(int c, char **v) { signal(SIGPIPE, SIG_IGN); struct rlimit r = {MAXFD - 1, MAXFD - 1}; if (setrlimit(RLIMIT_NOFILE, &r)) { getrlimit(RLIMIT_NOFILE, &r); r.rlim_cur = r.rlim_max; setrlimit(RLIMIT_NOFILE, &r); } memset(zero, 0x5a, BUF); ep = epoll_create1(0);
    F = calloc(MAXFD + 1, sizeof *F); if (c < 2) return 2; char *m = v[1];
    if (!strcmp(m, "sink")) sink(); else if (!strcmp(m, "proxy")) { if (c > 5) { PU = v[4]; PP = v[5]; } proxy(v[2], atoi(v[3])); }
    else if (!strcmp(m, "down") || !strcmp(m, "up")) streams(m[0] == 'u', v[2], atoi(v[3]), atof(v[4]), atof(v[5])); else if (!strcmp(m, "rate")) ratem(v[2][0] == 'u', v[3], atof(v[4]), atof(v[5]));
    else if (!strcmp(m, "cps")) cps(v[2], atoi(v[3]), atof(v[4])); else if (!strcmp(m, "ttfb")) ttfb(v[2], atoi(v[3]), atoi(v[4]), c > 5); else if (!strcmp(m, "ratem")) ratex(v[2][0] == 'u', v[3], atoi(v[4]), atof(v[5]), atof(v[6])); else if (!strcmp(m, "hold")) hold(v[2], atoi(v[3]));
    else if (!strcmp(m, "ping")) ping(v[2], atof(v[3]), atof(v[4])); else if (!strcmp(m, "udp")) udpm(0, v[2], atoi(v[3]), atof(v[4]), atoi(v[5]), atof(v[6]));
    else if (!strcmp(m, "udpnew")) udpm(1, v[2], 0, atof(v[3]), 64, atof(v[4])); else if (!strcmp(m, "udpfan")) udpm(2, v[2], 1, atof(v[3]), 200, atof(v[4])); else return 2; return 0; }
