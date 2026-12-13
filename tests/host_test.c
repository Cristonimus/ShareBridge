/*
 * PC test of link.c: two consoles' worth of ShareBridge (sender + receiver
 * links) talk through the real relay_server.py, while two stand-ins for nim
 * run a request/response exchange shaped like the real one (16-byte
 * "LDRq"/"LDRs" headers, then content) and check every byte. As on a 1.0
 * console, the sending app bridges its nim through its link and the
 * receiving nim connects to the relay itself (the receiving app's link only
 * carries status and progress).
 *
 *   host_test SENDER_RELAY|@FILE RECEIVER_RELAY|@FILE MIB RATE_MIBS SCENARIO MIN_RECONNECTS MIN_MOVES
 *
 * @FILE: that console reads the relay address from FILE (the relay's current
 * tunnel address) and, in "retype", types the new one when it changes.
 *
 * SCENARIO: plain | suspend (receiver stops pumping 20 s at 30%) |
 *           kill-sender (sender's relay connection reset at 40%) |
 *           relay-direct-kill (receiver's relay connection reset at 40%) |
 *           retype (the @FILE console "types" the new address) |
 *           slow-reader (receiver's nim reads at RATE, sender's nim sends unthrottled) |
 *           sleep-receiver / sleep-sender (that nim drops its connection at 30/40%,
 *           like a console going to sleep: BOTH sides must stop, nobody hangs) |
 *           pc-serve* (no sending console: the relay sends an update file)
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "link.h"

/* ------------------------------------------------------------- hooks */
static __thread const char *t_name = "main";
static uint64_t g_t0;

uint64_t sb_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
bool sb_cancelled(void) { return false; }
void sb_sleep_ms(unsigned ms) { usleep(ms * 1000); }
void sb_log(const char *fmt, ...) {
    char buf[512];
    va_list a;
    va_start(a, fmt);
    vsnprintf(buf, sizeof(buf), fmt, a);
    va_end(a);
    fprintf(stderr, "%7.2f [%s] %s\n", (sb_now_ms() - g_t0) / 1000.0, t_name, buf);
}

/* ------------------------------------------------------------ config */
static const char *g_relay[2], *g_scenario, *g_addr_file[2]; /* [0] sender, [1] receiver */
static uint64_t g_total;
static double g_rate; /* MiB/s, 0 = unlimited */
static atomic_uint_fast64_t g_received, g_sent;
static atomic_bool g_sender_nim_done, g_receiver_nim_done, g_sender_nim_ok, g_receiver_nim_ok;
static atomic_int g_receiver_listen_port, g_sender_nim_port;
static SbLink g_links[2];

/* ------------------------------------------------------- nim stand-ins */
/* Shaped like the real header: u8 command at +4 (2 = content, 0 = the end),
   here followed by the chunk number in the next 3 bytes; u64 size at +8. */
typedef struct {
    char magic[4];
    uint32_t index; /* (chunk << 8) | 2, or 0 = the end */
    uint64_t size;
} Head;
#define CHUNK_REQ(i) (((uint32_t)(i) << 8) | 2)
#define END_REQ 0u

static uint64_t chunk_size(uint32_t i) {
    static const uint64_t sizes[] = { 1u << 20, 3000, 4u << 20, 70000, 2u << 20 };
    return sizes[i % 5];
}

static void fill(uint8_t *p, size_t n, uint32_t index, uint64_t offset) {
    for (size_t i = 0; i < n; i++) {
        uint64_t x = (offset + i) * 0x9E3779B97F4A7C15ULL ^ ((uint64_t)index << 32);
        x ^= x >> 29;
        p[i] = (uint8_t)(x ^ (x >> 17));
    }
}

static bool send_all(int fd, const void *p, size_t n) {
    const uint8_t *b = p;
    while (n) {
        ssize_t w = send(fd, b, n, 0);
        if (w <= 0) return false;
        b += w;
        n -= (size_t)w;
    }
    return true;
}
static bool recv_all(int fd, void *p, size_t n) {
    uint8_t *b = p;
    while (n) {
        ssize_t r = recv(fd, b, n, 0);
        if (r <= 0) return false;
        b += r;
        n -= (size_t)r;
    }
    return true;
}

static void throttle(uint64_t start_ms, uint64_t bytes) {
    if (g_rate <= 0) return;
    uint64_t due = start_ms + (uint64_t)(bytes / (g_rate * 1048576.0) * 1000.0);
    uint64_t now = sb_now_ms();
    if (due > now) usleep((useconds_t)(due - now) * 1000);
}

static int listen_any(int *port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    bind(fd, (struct sockaddr *)&a, sizeof(a));
    listen(fd, 1);
    socklen_t len = sizeof(a);
    getsockname(fd, (struct sockaddr *)&a, &len);
    *port = ntohs(a.sin_port);
    return fd;
}

/* A connection that ends like a console going to sleep: reset, no clean end. */
static void drop_hard(int fd) {
    struct linger lg = { 1, 0 };
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    close(fd);
}

/* Answers requests like the sending console's nim. Done when the receiver
   side asked for the end and then closed. arg = attempt (0, 1, ...). */
static void *sender_nim(void *arg) {
    int attempt = (int)(intptr_t)arg;
    t_name = attempt ? "S-nim2" : "S-nim";
    int port, ls = listen_any(&port);
    atomic_store(&g_sender_nim_port, port);
    int fd = accept(ls, NULL, NULL);
    close(ls);
    bool slow_reader = !strcmp(g_scenario, "slow-reader");
    bool drop = !strcmp(g_scenario, "sleep-sender") && attempt == 0;
    uint8_t *buf = malloc(1 << 16);
    uint64_t start = sb_now_ms(), sent = 0;
    bool ok = false;
    for (;;) {
        Head h;
        if (!recv_all(fd, &h, sizeof(h)) || memcmp(h.magic, "LDRq", 4)) {
            sb_log("bad or missing request");
            break;
        }
        uint32_t chunk = h.index >> 8;
        Head r = { { 'L', 'D', 'R', 's' }, h.index, h.index == END_REQ ? 0 : chunk_size(chunk) };
        if (!send_all(fd, &r, sizeof(r))) break;
        if (h.index == END_REQ) {
            char c;
            ssize_t n = recv(fd, &c, 1, 0); /* wait for the receiver's end */
            ok = n == 0;
            sb_log("end of transfer seen (%s)", ok ? "clean" : "unexpected byte");
            break;
        }
        for (uint64_t off = 0; off < r.size;) {
            size_t n = r.size - off < (1 << 16) ? (size_t)(r.size - off) : (1 << 16);
            fill(buf, n, chunk, off);
            if (!send_all(fd, buf, n)) goto out;
            off += n;
            sent += n;
            atomic_store(&g_sent, sent);
            if (!slow_reader) throttle(start, sent);
            if (drop && sent > g_total * 4 / 10) {
                sb_log("SLEEP: the sending system drops the transfer");
                drop_hard(fd);
                free(buf);
                atomic_store(&g_sender_nim_done, true); /* the system reports a failure */
                return NULL;
            }
        }
    }
out:
    free(buf);
    close(fd);
    atomic_store(&g_sender_nim_ok, ok);
    atomic_store(&g_sender_nim_done, true);
    return NULL;
}

/* PC-sender scenarios: the receiving console's nim, speaking the real
   protocol from plan.txt (tests/make_test_nsp.py) and checking each answer. */
static const char *g_plan;

static uint64_t fnv_update(uint64_t h, const uint8_t *p, size_t n) {
    while (n--) h = (h ^ *p++) * 0x100000001b3ULL;
    return h;
}

static void *receiver_plan_nim(void *arg) {
    int attempt = (int)(intptr_t)arg;
    t_name = attempt ? "R-nim2" : "R-nim";
    int port;
    while (!(port = atomic_exchange(&g_receiver_listen_port, 0))) usleep(1000);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    bool ok = connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0;
    FILE *plan = fopen(g_plan, "r");
    uint8_t *buf = malloc(1 << 16);
    uint64_t got = 0, start = sb_now_ms();
    char hex[256];
    unsigned cmd;
    unsigned long long want_size;
    char want_hash[32];
    int step = 0;
    while (ok && fscanf(plan, "%u %255s %llu %31s", &cmd, hex, &want_size, want_hash) == 4) {
        step++;
        uint8_t payload[128];
        size_t plen = 0;
        if (strcmp(hex, "-"))
            for (; hex[2 * plen] && plen < sizeof(payload); plen++) sscanf(hex + 2 * plen, "%2hhx", &payload[plen]);
        uint8_t req[16] = { 'L', 'D', 'R', 'q', (uint8_t)cmd };
        uint64_t n64 = plen;
        memcpy(req + 8, &n64, 8);
        if (!send_all(fd, req, 16) || (plen && !send_all(fd, payload, plen))) {
            ok = false;
            break;
        }
        if (cmd == 0) { /* the end: the sender closes its side, then so do we */
            char c;
            ok = recv(fd, &c, 1, 0) == 0;
            sb_log("plan: end (%s)", ok ? "sender closed cleanly" : "unexpected data after the end");
            break;
        }
        uint8_t head[16];
        if (!recv_all(fd, head, 16) || memcmp(head, "LDRs", 4) || head[4] != cmd) {
            sb_log("plan step %d: bad answer header for cmd %u", step, cmd);
            ok = false;
            break;
        }
        uint64_t size;
        memcpy(&size, head + 8, 8);
        if (size != want_size) {
            sb_log("plan step %d: cmd %u answer is %llu bytes, expected %llu", step, cmd,
                   (unsigned long long)size, want_size);
            ok = false;
            break;
        }
        uint64_t h = 0xcbf29ce484222325ULL;
        for (uint64_t off = 0; off < size;) {
            size_t n = size - off < (1 << 16) ? (size_t)(size - off) : (1 << 16);
            if (!recv_all(fd, buf, n)) {
                sb_log("plan step %d: stream ended inside the answer", step);
                ok = false;
                break;
            }
            h = fnv_update(h, buf, n);
            off += n;
            got += n;
            atomic_store(&g_received, got);
        }
        char hash[32];
        snprintf(hash, sizeof(hash), "%016llx", (unsigned long long)h);
        if (ok && strcmp(hash, want_hash)) {
            sb_log("plan step %d: cmd %u answer has the wrong content", step, cmd);
            ok = false;
        }
    }
    sb_log("plan: %s, %llu bytes in %.1f s", ok ? "every answer correct" : "FAILED",
           (unsigned long long)got, (sb_now_ms() - start) / 1000.0);
    fclose(plan);
    free(buf);
    close(fd);
    atomic_store(&g_receiver_nim_ok, ok);
    atomic_store(&g_receiver_nim_done, true);
    return NULL;
}

/* Requests chunks like the receiving console's nim and checks each byte. */
static void *receiver_nim(void *arg) {
    int attempt = (int)(intptr_t)arg;
    t_name = attempt ? "R-nim2" : "R-nim";
    int port;
    while (!(port = atomic_exchange(&g_receiver_listen_port, 0))) usleep(1000);
    bool drop = !strcmp(g_scenario, "sleep-receiver") && attempt == 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    bool ok = connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0;
    bool slow_reader = !strcmp(g_scenario, "slow-reader");
    uint8_t *buf = malloc(1 << 16), *want = malloc(1 << 16);
    uint64_t got = 0, start = sb_now_ms();
    for (uint32_t i = 0; ok && got < g_total; i++) {
        Head q = { { 'L', 'D', 'R', 'q' }, CHUNK_REQ(i), 0 }, r; /* no payload, like a real request's size */
        if (!send_all(fd, &q, sizeof(q)) || !recv_all(fd, &r, sizeof(r)) || memcmp(r.magic, "LDRs", 4) ||
            r.index != CHUNK_REQ(i) || r.size != chunk_size(i)) {
            sb_log("bad response header for chunk %u", i);
            ok = false;
            break;
        }
        for (uint64_t off = 0; off < r.size;) {
            size_t n = r.size - off < (1 << 16) ? (size_t)(r.size - off) : (1 << 16);
            if (!recv_all(fd, buf, n)) {
                sb_log("stream ended inside chunk %u", i);
                ok = false;
                break;
            }
            fill(want, n, i, off);
            if (memcmp(buf, want, n)) {
                sb_log("WRONG BYTES in chunk %u at %llu", i, (unsigned long long)off);
                ok = false;
                break;
            }
            off += n;
            got += n;
            atomic_store(&g_received, got);
            if (slow_reader) throttle(start, got);
            if (drop && got > g_total * 3 / 10) {
                sb_log("SLEEP: the receiving system drops the transfer");
                drop_hard(fd);
                free(buf);
                free(want);
                atomic_store(&g_receiver_nim_done, true); /* the system reports a failure */
                return NULL;
            }
        }
    }
    if (ok) {
        Head q = { { 'L', 'D', 'R', 'q' }, END_REQ, 0 }, r;
        ok = send_all(fd, &q, sizeof(q)) && recv_all(fd, &r, sizeof(r)) && r.index == END_REQ;
    }
    sb_log("received %llu bytes, %s in %.1f s", (unsigned long long)got, ok ? "all correct" : "FAILED",
           (sb_now_ms() - start) / 1000.0);
    free(buf);
    free(want);
    close(fd);
    atomic_store(&g_receiver_nim_ok, ok);
    atomic_store(&g_receiver_nim_done, true);
    return NULL;
}

/* ------------------------------------------------------------ consoles */
static void read_addr_file(const char *path, char *out, size_t n) {
    out[0] = 0;
    FILE *f = fopen(path, "r");
    if (!f) return;
    if (fgets(out, (int)n, f)) out[strcspn(out, "\r\n")] = 0;
    fclose(f);
}

typedef struct {
    char role;
    bool ok;
} AppArg;

/* The sending console's system connection: the app connects to its nim. */
static int connect_sender_system(void) {
    pthread_t t;
    atomic_store(&g_sender_nim_port, 0);
    pthread_create(&t, NULL, sender_nim, (void *)(intptr_t)0);
    pthread_detach(t);
    int port;
    while (!(port = atomic_load(&g_sender_nim_port))) usleep(1000);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    connect(fd, (struct sockaddr *)&a, sizeof(a));
    return fd;
}

static void *console(void *arg) {
    AppArg *app = arg;
    bool sender = app->role == 'S';
    t_name = sender ? "S-app" : "R-app";
    SbLink *l = &g_links[sender ? 0 : 1];
    const char *addr_file = g_addr_file[sender ? 0 : 1];
    char addr[128];
    if (addr_file) {
        while (read_addr_file(addr_file, addr, sizeof(addr)), !addr[0]) usleep(100000);
    } else {
        snprintf(addr, sizeof(addr), "%s", g_relay[sender ? 0 : 1]);
    }
    uint32_t room = getenv("SB_ROOM") ? (uint32_t)atoi(getenv("SB_ROOM")) : 4321;
    if (!sb_link_init(l, app->role, room, 0xC0FFEE1234567ULL, addr) || !sb_link_pair(l, NULL)) {
        sb_log("pairing failed");
        return NULL;
    }
    sb_log("paired via %s", addr);
    if (sender) {
        sb_link_attach_local(l, connect_sender_system());
    } else { /* the receiving system connects to the relay itself */
        sb_link_request_direct(l);
        uint64_t until = sb_now_ms() + 5000;
        while (!l->direct_ok && sb_now_ms() < until) sb_link_pump(l, 50);
        if (!l->direct_ok) {
            sb_log("the relay didn't confirm the direct connection");
            return NULL;
        }
        const char *colon = strrchr(addr, ':');
        atomic_store(&g_receiver_listen_port, atoi(colon + 1)); /* the nim connects to the relay */
        pthread_t t;
        pthread_create(&t, NULL, g_plan ? receiver_plan_nim : receiver_nim, (void *)(intptr_t)0);
        pthread_detach(t);
    }

    atomic_bool *nim_done = sender ? &g_sender_nim_done : &g_receiver_nim_done;
    uint64_t start = sb_now_ms(), done_at = 0;
    bool suspended = false, killed = false;
    char typed[128] = "";
    for (;;) {
        uint64_t got = atomic_load(&g_received);
        if (!sender && !suspended && !strcmp(g_scenario, "suspend") && got > g_total * 3 / 10) {
            suspended = true;
            sb_log("SUSPEND: not running for 20 s (HOME button)");
            sleep(20);
            sb_log("RESUME");
        }
        if (!sender && !killed && !strcmp(g_scenario, "relay-direct-kill") && got > g_total * 4 / 10 &&
            l->fd >= 0) {
            killed = true;
            sb_log("KILL: resetting the receiver's relay connection (its system keeps going)");
            struct linger lg = { 1, 0 };
            setsockopt(l->fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
            shutdown(l->fd, SHUT_RDWR);
        }
        if (sender && !killed && !strcmp(g_scenario, "kill-sender") && got > g_total * 4 / 10 && l->fd >= 0) {
            killed = true;
            sb_log("KILL: resetting the sender's relay connection");
            struct linger lg = { 1, 0 };
            setsockopt(l->fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
            shutdown(l->fd, SHUT_RDWR);
        }
        if (addr_file && !strcmp(g_scenario, "retype") && l->fd < 0 &&
            sb_now_ms() - l->down_since_ms > 3000) {
            char now_addr[128];
            read_addr_file(addr_file, now_addr, sizeof(now_addr));
            if (now_addr[0] && strcmp(now_addr, l->addr) && strcmp(now_addr, typed)) {
                snprintf(typed, sizeof(typed), "%s", now_addr);
                sb_log("USER types the new address %s", now_addr);
                sb_link_set_addr(l, now_addr);
            }
        }
        /* what the console's system would report (0.4 progress frames) */
        sb_link_set_progress(l, sender ? atomic_load(&g_sent) : got, g_total);
        /* the system reports a failure (the console slept): stop, as the app does */
        if (atomic_load(nim_done) && !atomic_load(sender ? &g_sender_nim_ok : &g_receiver_nim_ok)) {
            sb_log("this console's system stopped the transfer");
            break;
        }
        /* the other side stopped: so does this one (the app ends its system's task) */
        if (l->peer == SB_PEER_LEFT && !atomic_load(nim_done)) {
            sb_log("the other side stopped the transfer");
            break;
        }
        if (atomic_load(sender ? &g_sender_nim_ok : &g_receiver_nim_ok)) sb_link_allow_fin(l);
        SbLinkState st = sb_link_pump(l, 20);
        if (st == SB_LINK_FATAL) {
            sb_log("fatal: %s", l->error);
            break;
        }
        if (!sender && atomic_load(nim_done)) { /* nothing of ours to pass on */
            app->ok = atomic_load(&g_receiver_nim_ok);
            break;
        }
        if (atomic_load(nim_done)) {
            if (!done_at) done_at = sb_now_ms();
            if (sb_link_drained(l)) {
                app->ok = true;
                break;
            }
            if (sb_now_ms() - done_at > 60000) {
                sb_log("drain did not finish");
                break;
            }
        }
        if (sb_now_ms() - start > 300000) {
            sb_log("TIMEOUT");
            break;
        }
    }
    sb_log("closing: up %llu down %llu reconnects %u moves %u", (unsigned long long)l->total_up,
           (unsigned long long)l->total_down, l->reconnects, l->moves);
    sb_link_close(l, true, app->ok ? SB_BYE_OK : SB_BYE_FAILED);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 8) {
        fprintf(stderr, "usage: %s SENDER_RELAY RECEIVER_RELAY|@FILE MIB RATE SCENARIO MIN_RECONNECTS MIN_MOVES\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    if (getenv("SB_SOCKBUF")) sb_socket_buffer = atoi(getenv("SB_SOCKBUF")); /* the consoles use 1 MiB */
    g_t0 = sb_now_ms();
    for (int i = 0; i < 2; i++) {
        if (argv[1 + i][0] == '@') g_addr_file[i] = argv[1 + i] + 1;
        else g_relay[i] = argv[1 + i];
    }
    g_total = strtoull(argv[3], NULL, 10) << 20;
    g_rate = atof(argv[4]);
    g_scenario = argv[5];
    unsigned min_reconnects = (unsigned)atoi(argv[6]), min_moves = (unsigned)atoi(argv[7]);

    pthread_t as, ar;
    AppArg sa = { 'S', false }, ra = { 'R', false };
    bool pc = !strncmp(g_scenario, "pc-serve", 8); /* the relay sends: no sending console */
    g_plan = getenv("SB_PLAN");
    if (pc) {
        sa.ok = true;
        atomic_store(&g_sender_nim_ok, true);
    } else {
        pthread_create(&as, NULL, console, &sa);
    }
    pthread_create(&ar, NULL, console, &ra);
    if (!pc) pthread_join(as, NULL);
    pthread_join(ar, NULL);
    unsigned reconnects = g_links[0].reconnects + g_links[1].reconnects;
    unsigned moves = g_links[0].moves + g_links[1].moves;
    /* each console heard the other's progress through the relay */
    bool no_progress = getenv("SB_NO_PROGRESS") && atoi(getenv("SB_NO_PROGRESS"));
    bool prog_s = no_progress || pc || (g_links[0].peer_prog_ms && g_links[0].peer_total == g_total);
    bool prog_r = no_progress || (g_links[1].peer_prog_ms &&
                                  (pc ? g_links[1].peer_total > 0 : g_links[1].peer_total == g_total));
    double took = (sb_now_ms() - g_t0) / 1000.0;
    bool pass;
    if (!strncmp(g_scenario, "sleep-", 6)) /* the transfer must stop on both sides, promptly */
        pass = !sa.ok && !ra.ok && !atomic_load(&g_receiver_nim_ok) && took < 120;
    else
        pass = sa.ok && ra.ok && atomic_load(&g_sender_nim_ok) && atomic_load(&g_receiver_nim_ok) &&
               reconnects >= min_reconnects && moves >= min_moves && prog_s && prog_r;
    printf("%s: %s  data %s/%s  links %s/%s  progress %s/%s  reconnects %u (need %u)  moves %u (need %u)  "
           "%.1f s\n",
           g_scenario, pass ? "PASS" : "FAIL", atomic_load(&g_sender_nim_ok) ? "ok" : "BAD",
           atomic_load(&g_receiver_nim_ok) ? "ok" : "BAD", sa.ok ? "ok" : "BAD", ra.ok ? "ok" : "BAD",
           prog_s ? "ok" : "BAD", prog_r ? "ok" : "BAD",
           reconnects, min_reconnects, moves, min_moves, took);
    return pass ? 0 : 1;
}
