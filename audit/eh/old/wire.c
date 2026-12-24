/* wire PID_A IF_A PID_B IF_B MS MBIT QKB — линия с задержкой между двумя сетями (netem в песочнице нет): два TUN, пакеты
 * лежат MS миллисекунд в каждую сторону; MBIT — скорость (0 — без предела), QKB — очередь перед ней. Печатает "ok". */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>
#define N 65536
struct pk { double at; int n; char *b; };
static struct { struct pk q[N]; unsigned h, t; double free; long bytes; long lost; } d[2];
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static int tun(int pid, const char *name) {
    char p[64]; int self = open("/proc/self/ns/net", O_RDONLY); snprintf(p, sizeof p, "/proc/%d/ns/net", pid);
    int ns = open(p, O_RDONLY); if (ns < 0 || setns(ns, CLONE_NEWNET)) { perror("setns"); exit(2); }
    int f = open("/dev/net/tun", O_RDWR | O_NONBLOCK); struct ifreq r = {.ifr_flags = IFF_TUN | IFF_NO_PI}; strncpy(r.ifr_name, name, 15);
    if (f < 0 || ioctl(f, TUNSETIFF, &r)) { perror("tun"); exit(2); }
    setns(self, CLONE_NEWNET); close(self); close(ns); return f; }
int main(int c, char **v) {
    int f[2] = {tun(atoi(v[1]), v[2]), tun(atoi(v[3]), v[4])}; double ms = atof(v[5]) / 1e3, bps = atof(v[6]) * 125000; long qmax = atol(v[7]) * 1024;
    puts("ok"); fflush(stdout); static char b[65536];
    int tf = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    for (;;) {
        double t = now(), next = 1e18;
        for (int i = 0; i < 2; i++) {
            while (d[i].h != d[i].t && d[i].q[d[i].h % N].at <= t) { struct pk *p = &d[i].q[d[i].h % N];
                if (write(f[1 - i], p->b, p->n) < 0 && errno == EAGAIN) break;
                free(p->b); d[i].h++; }
            if (d[i].h != d[i].t && d[i].q[d[i].h % N].at < next) next = d[i].q[d[i].h % N].at; }
        struct itimerspec it = {0}; if (next < 1e17) { double w = next - now(); if (w < 1e-6) w = 1e-6; it.it_value.tv_sec = (long)w; it.it_value.tv_nsec = (long)((w - (long)w) * 1e9); }
        timerfd_settime(tf, 0, &it, 0);
        struct pollfd p[3] = {{f[0], POLLIN, 0}, {f[1], POLLIN, 0}, {tf, POLLIN, 0}}; poll(p, 3, -1);
        char x[8]; if (p[2].revents) (void)!read(tf, x, 8);
        for (int i = 0; i < 2; i++) for (int k = 0; k < 256; k++) {
            int n = read(f[i], b, sizeof b); if (n <= 0) break;
            t = now(); double go = t;
            if (bps > 0) { if (d[i].free < t) d[i].free = t; if ((d[i].free - t) * bps > qmax) { d[i].lost++; continue; } d[i].free += n / bps; go = d[i].free; }
            if (d[i].t - d[i].h >= N) { d[i].lost++; continue; }
            struct pk *q = &d[i].q[d[i].t++ % N]; q->at = go + ms; q->n = n; q->b = malloc(n); memcpy(q->b, b, n); }
    }
}
