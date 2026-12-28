/* Прибор части 7: клиент SOCKS5 на C — мерить прокси, а не Python стенда.
 * s5 down|up N SECS SKIP [МБИТ/С НА СОЕДИНЕНИЕ]   — N загрузок (сайт: nt sink, 5002 отдача, 5001 приём); Мбит/с после разгона, сколько у самой медленной
 * s5 cps CONC SECS                                — новые соединения (логин, CONNECT к 5003, 64 байта туда-обратно, закрыть) в секунду, 99-я мс
 * s5 hold N SECS                                 — держать N соединений (к эху 5003), потом проверить каждое
 * s5 udp PPS SIZE SECS                            — UDP ASSOCIATE (нет PROXY — прямо), эхо 5004: сколько вернулось, мс
 * CHUNK=N — читать обычным recv по N байт, как приложения. Окружение: PROXY=ip:порт (нет — прямо), LOGIN, PW, SITE; данные выбрасываются в ядре (MSG_TRUNC). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static char zero[1 << 18], sink[1 << 18];
static int rx(int s, void *b, int n) { int g = 0; while (g < n) { int r = recv(s, (char *)b + g, n - g, 0); if (r <= 0) return -1; g += r; } return g; }
static int dial(int port) {
  char *p = getenv("PROXY"), *site = getenv("SITE"), h[64]; int pp = port, s = socket(AF_INET, SOCK_STREAM, 0), one = 1; if (getenv("RBUF")) { int rb = atoi(getenv("RBUF")); setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rb, sizeof rb); }
  snprintf(h, 64, "%s", p ? p : site); if (p) { char *c = strrchr(h, ':'); *c = 0; pp = atoi(c + 1); }
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(pp)}; inet_pton(AF_INET, h, &a.sin_addr);
  struct timeval tv = {20, 0}; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  if (connect(s, (void *)&a, sizeof a)) { close(s); return -1; }
  if (!p) return s;
  unsigned char q[600] = {5, 1, 2}; char *l = getenv("LOGIN"), *w = getenv("PW"); int n = 0;
  if (send(s, q, 3, 0) != 3 || rx(s, q, 2) < 0 || q[1] != 2) { close(s); return -2; }
  q[n++] = 1; q[n++] = strlen(l); memcpy(q + n, l, strlen(l)); n += strlen(l); q[n++] = strlen(w); memcpy(q + n, w, strlen(w)); n += strlen(w);
  send(s, q, n, 0); if (rx(s, q, 2) < 0 || q[1]) { close(s); return -3; }
  unsigned char c[10] = {5, 1, 0, 1}; inet_pton(AF_INET, site, c + 4); c[8] = port >> 8; c[9] = port; send(s, c, 10, 0);
  if (rx(s, q, 10) < 0 || q[1]) { close(s); return -4; }
  return s;
}
static int cmpd(const void *a, const void *b) { double x = *(double *)a - *(double *)b; return x < 0 ? -1 : x > 0; }
int main(int ac, char **av) {
  signal(SIGPIPE, SIG_IGN); struct rlimit rl = {60000, 60000}; setrlimit(RLIMIT_NOFILE, &rl);
  if (!strcmp(av[1], "cps")) {
    int conc = atoi(av[2]); double secs = atof(av[3]), t0 = now(); int fds[2]; if (pipe(fds)) return 1;
    for (int i = 0; i < conc; i++) if (!fork()) { static double v[200000]; int n = 0, bad = 0; char b[64] = "x";
      while (now() - t0 < secs && n < 200000) { double t = now(); int s = dial(5003); if (s < 0) { bad++; usleep(1000); continue; } send(s, b, 64, 0); if (rx(s, b, 64) < 0) bad++; close(s); v[n++] = (now() - t) * 1000; }
      qsort(v, n, sizeof *v, cmpd); double o[4] = {n, bad, n ? v[n / 2] : 0, n ? v[(int)(n * .99)] : 0}; if (write(fds[1], o, sizeof o) < 0) {} _exit(0); }
    double N = 0, B = 0, m = 0, w = 0, o[4]; for (int i = 0; i < conc; i++) if (read(fds[0], o, sizeof o) == sizeof o) { N += o[0]; B += o[1]; m += o[2]; if (o[3] > w) w = o[3]; }
    printf("%.0f соединений/с, медиана %.1f мс, 99-я %.1f мс, ошибок %.0f\n", N / secs, m / conc, w, B); return 0; }
  if (!strcmp(av[1], "hold")) { int n = atoi(av[2]), ok = 0, alive = 0, *f = calloc(n, 4); double t = now(); char b[8] = "q"; for (int i = 0; i < n; i++) if ((f[i] = dial(5003)) >= 0) ok++;
    printf("открыто %d за %.1f с; ", ok, now() - t); fflush(stdout); sleep(atoi(av[3])); for (int i = 0; i < n; i++) if (f[i] >= 0) send(f[i], b, 1, 0); for (int i = 0; i < n; i++) if (f[i] >= 0 && rx(f[i], b, 1) == 1) alive++; printf("живы %d\n", alive); return 0; }
  if (!strcmp(av[1], "udp")) { double pps = atof(av[2]), secs = atof(av[4]); int size = atoi(av[3]), u = socket(AF_INET, SOCK_DGRAM, 0), big = 8 << 20, hd = 0; char *p = getenv("PROXY"); struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(5004)}; inet_pton(AF_INET, getenv("SITE"), &a.sin_addr);
    setsockopt(u, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big); setsockopt(u, SOL_SOCKET, SO_SNDBUFFORCE, &big, sizeof big); unsigned char q[2000] = {5, 1, 2}, r[2000];
    if (p) { struct sockaddr_in t; char h[64], *l = getenv("LOGIN"), *w = getenv("PW"); snprintf(h, 64, "%s", p); char *c = strrchr(h, ':'); *c = 0; t.sin_family = AF_INET; t.sin_port = htons(atoi(c + 1)); inet_pton(AF_INET, h, &t.sin_addr); int s = socket(AF_INET, SOCK_STREAM, 0), n = 0;
      if (connect(s, (void *)&t, sizeof t)) return 1; send(s, q, 3, 0); rx(s, r, 2); q[n++] = 1; q[n++] = strlen(l); memcpy(q + n, l, strlen(l)); n += strlen(l); q[n++] = strlen(w); memcpy(q + n, w, strlen(w)); n += strlen(w); send(s, q, n, 0); rx(s, r, 2);
      unsigned char m[10] = {5, 3, 0, 1}; send(s, m, 10, 0); rx(s, r, 10); t.sin_port = *(unsigned short *)(r + 8); memset(q, 0, 10); q[3] = 1; memcpy(q + 4, &a.sin_addr, 4); memcpy(q + 8, &a.sin_port, 2); hd = 10; a = t; }
    fcntl(u, F_SETFL, O_NONBLOCK); double t0 = now(), sum = 0; long sent = 0, got = 0; while (now() - t0 < secs + 1) { double t = now(); if (t - t0 < secs) while (sent < (t - t0) * pps) { memcpy(q + hd, &t, 8); if (sendto(u, q, hd + size, 0, (void *)&a, sizeof a) < 0) break; sent++; }
      int k, any = 0; while ((k = recv(u, r, sizeof r, 0)) > 0) { double b; memcpy(&b, r + hd, 8); sum += now() - b; got++; any = 1; } if (!any) usleep(200); }
    printf("UDP %.0f в секунду по %d байт: вернулось %.1f %%, в среднем %.1f мс\n", pps, size, 100.0 * got / sent, got ? sum / got * 1000 : 0); return 0; }
  int up = !strcmp(av[1], "up"), n = atoi(av[2]); double secs = atof(av[3]), skip = atof(av[4]), rate = ac > 5 ? atof(av[5]) * 1e6 / 8 : 0;
  int chunk = getenv("CHUNK") ? atoi(getenv("CHUNK")) : 0, ep = epoll_create1(0), bad = 0, *fd = calloc(n, sizeof *fd); double *g = calloc(n, 8), t0;
  for (int i = 0; i < n; i++) { fd[i] = dial(up ? 5001 : 5002); if (fd[i] < 0) { bad++; continue; } fcntl(fd[i], F_SETFL, O_NONBLOCK); struct epoll_event e = {.events = up ? EPOLLOUT : EPOLLIN, .data.u32 = i}; if (!rate) epoll_ctl(ep, EPOLL_CTL_ADD, fd[i], &e); }
  t0 = now(); int on = 0; double *tot = calloc(n, 8), st = 0;
  while (now() - t0 < secs) {
    if (!on && now() - t0 >= skip) { on = 1; st = now(); memset(g, 0, n * 8); }
    if (rate) { double t = now() - t0; for (int i = 0; i < n; i++) if (fd[i] >= 0) { double due = rate * t - tot[i]; if (due > 16384) { int r = up ? send(fd[i], zero, due > sizeof zero ? sizeof zero : due, 0) : recv(fd[i], 0, due, MSG_TRUNC); if (r > 0) g[i] += r, tot[i] += r; } } usleep(2000); continue; }
    struct epoll_event ev[256]; int k = epoll_wait(ep, ev, 256, 100);
    for (int j = 0; j < k; j++) { int i = ev[j].data.u32, r = up ? send(fd[i], zero, sizeof zero, 0) : (chunk ? recv(fd[i], sink, chunk, 0) : recv(fd[i], 0, 1 << 20, MSG_TRUNC)); if (r > 0) g[i] += r; else if (r == 0 || errno != EAGAIN) { epoll_ctl(ep, EPOLL_CTL_DEL, fd[i], 0); bad++; } } }
  double el = now() - st, s = 0, mn = 1e18, mx = 0; for (int i = 0; i < n; i++) { s += g[i]; if (g[i] < mn) mn = g[i]; if (g[i] > mx) mx = g[i]; }
  printf("%.1f Мбит/с, самая медленная %.1f, самая быстрая %.1f, не открылось или оборвалось %d\n", s * 8 / el / 1e6, mn * 8 / el / 1e6, mx * 8 / el / 1e6, bad); return 0;
}
