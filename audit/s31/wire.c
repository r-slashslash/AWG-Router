/* Дорога для песочницы (tc netem здесь нет): два TUN в двух сетях, между ними задержка, потери и узкое место.
 * wire NS1 DEV1 IP1/PFX NS2 DEV2 IP2/PFX MTU DELAY_MS(в одну сторону) LOSS% RATE_MBIT(0 — без предела) QUEUE_KB
 * Пакеты идут крупными отрезками (vnet_hdr, GSO), иначе скорость мерила бы сама дорога. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <linux/virtio_net.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <netinet/in.h>
#include <time.h>
#include <unistd.h>
#define N 16384
#define MAX (65536 + 64)
struct pk { double at; int n; unsigned char *b; };
struct q { struct pk p[N]; unsigned h, t; double free; long bytes; } Q[2];
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static int mk(const char *ns, const char *dev, const char *ip, int mtu) {
    char p[128]; snprintf(p, sizeof p, "/run/netns/%s", ns);
    int f = open(p, O_RDONLY); if (f < 0 || setns(f, CLONE_NEWNET)) { perror("ns"); exit(1); }
    int t = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    struct ifreq r = {0}; strcpy(r.ifr_name, dev); r.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;
    if (ioctl(t, TUNSETIFF, &r)) { perror("tun"); exit(1); }
    ioctl(t, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6);
    int s = socket(AF_INET, SOCK_DGRAM, 0); char a[64]; strcpy(a, ip); char *sl = strchr(a, '/'); int pl = atoi(sl + 1); *sl = 0;
    struct sockaddr_in *sa = (void *)&r.ifr_addr; sa->sin_family = AF_INET; inet_pton(AF_INET, a, &sa->sin_addr);
    if (ioctl(s, SIOCSIFADDR, &r)) perror("addr");
    sa->sin_addr.s_addr = htonl(~0u << (32 - pl)); ioctl(s, SIOCSIFNETMASK, &r);
    r.ifr_mtu = mtu; ioctl(s, SIOCSIFMTU, &r);
    r.ifr_qlen = 10000; ioctl(s, SIOCSIFTXQLEN, &r);
    r.ifr_flags = IFF_UP | IFF_RUNNING; ioctl(s, SIOCSIFFLAGS, &r);
    close(s); close(f); return t;
}
int main(int c, char **v) {
    if (c < 12) return 2;
    int mtu = atoi(v[7]); double d = atof(v[8]) / 1e3, loss[2] = {atof(v[9]) / 100, atof(v[9]) / 100}, rate = atof(v[10]) * 125000; long ql = atol(v[11]) * 1024;
    int fd[2] = {mk(v[1], v[2], v[3], mtu), mk(v[4], v[5], v[6], mtu)};
    static unsigned char buf[MAX]; srand48(7);
    int tf = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    puts("ready"); fflush(stdout);
    for (;;) {
        double t = now(), next = t + 1;
        for (int i = 0; i < 2; i++) { struct q *q = &Q[i];
            while (q->h != q->t && q->p[q->h % N].at <= t) { struct pk *p = &q->p[q->h % N];
                if (write(fd[1 - i], p->b, p->n) < 0) {} free(p->b); q->bytes -= p->n; q->h++; }
            if (q->h != q->t && q->p[q->h % N].at < next) next = q->p[q->h % N].at; }
        double w = next - t; if (w < 2e-5) w = 2e-5;
        struct itimerspec ts = {.it_value = {.tv_sec = (time_t)w, .tv_nsec = (long)((w - (time_t)w) * 1e9)}}; timerfd_settime(tf, 0, &ts, 0);
        struct pollfd pf[4] = {{fd[0], POLLIN, 0}, {fd[1], POLLIN, 0}, {tf, POLLIN, 0}, {0, POLLIN, 0}}; poll(pf, 4, -1);
        if (pf[3].revents & POLLIN) { char ln[200]; int k = read(0, ln, 199); if (k <= 0) return 0; ln[k] = 0;   /* «задержка потери→ потери← Мбит/с КБ» */
            sscanf(ln, "%lf %lf %lf %lf %ld", &d, &loss[0], &loss[1], &rate, &ql); d /= 1e3; loss[0] /= 100; loss[1] /= 100; rate *= 125000; ql *= 1024; }
        for (int i = 0; i < 2; i++) { if (!(pf[i].revents & POLLIN)) continue; struct q *q = &Q[i];
            for (int k = 0; k < 64; k++) { int n = read(fd[i], buf, MAX); if (n <= 0) break; t = now();
                int segs = (n + mtu - 1) / mtu; 
                if (loss[i] > 0) { int bad = 0; for (int s = 0; s < segs; s++) bad |= drand48() < loss[i]; if (bad) continue; }
                if (q->t - q->h >= N - 1) continue;
                double at = t;
                if (rate > 0) { if (q->free < t) q->free = t; if ((q->free - t) * rate > ql) continue; q->free += n / rate; at = q->free; }
                struct pk *p = &q->p[q->t % N]; p->b = malloc(n); memcpy(p->b, buf, n); p->n = n; p->at = at + d; q->t++; q->bytes += n; }
        }
    }
}
