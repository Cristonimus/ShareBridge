/* ShareBridge 1.0 - the relay link. See link.h. */
#include "link.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* ---------------------------------------------------------------- wire
   Hello (32 bytes, little endian), console -> relay:
     "SBR3", u32 room, u8 role 'S'/'R', u8 channel 'I' offer / 'D' data,
     u8 flags (bit 0 = resume), u8 version 1, u32 0, u64 token,
     u64 bytes of the other console's stream this console already holds.
   Relay answers: 'W' waiting (repeated every 5 s), 'P' paired,
     'R' + u64 resumed (bytes of this console's stream the relay holds),
     'X' unknown transfer.
   Then frames, both ways: 16-byte header + payload
     u8 type, u8 flags, u16 0, u32 payload length, u64 value          */
enum {
    F_DATA = 'D',   /* value: stream position of the first payload byte */
    F_ACK = 'A',    /* value: stream bytes held; flags bit 0: end held too */
    F_FIN = 'F',    /* value: final stream length */
    F_PING = 'P',   /* nothing to say, still here */
    F_MOVE = 'M',   /* relay -> console: payload = new address */
    F_STATUS = 'S', /* relay -> console: other console 1 online, 0 away, 2 left early, 3 finished */
    F_BYE = 'B',    /* console -> relay: done with this transfer. flags (0.4): SB_BYE_*
                       (0.3 sends 0) */
    F_DIRECT = 'T',   /* 0.5. console -> relay: "my system will connect to you itself";
                         relay -> console (flags bit 0): "OK, I'll take it". */
    F_PROGRESS = 'G', /* 0.4. value: bytes done, payload: u64 total (0 = unknown).
                         console -> relay: its own system's figures; relay -> console
                         (flags bit 0): the other console's. Older ends ignore it. */
};
#define HDR 16
#define MAX_PAYLOAD 0x8000
#define RING_SIZE (4u << 20)
#define RX_CAP (8 * (HDR + MAX_PAYLOAD))  /* 0.4: bigger, fewer system calls per byte */
#define TX_CAP (16 * (HDR + MAX_PAYLOAD))
#define PROGRESS_MS 1000
#define LOCAL_CHUNK (64u << 10)
#define ACK_BYTES (256u << 10)
#define ACK_MS 200
#define PING_MS 3000
#define DEAD_MS 15000
#define CONNECT_MS 10000
#define REPLY_MS 10000
#define MOVE_RETRY_MS 15000

typedef struct {
    char magic[4];
    uint32_t room;
    char role, channel;
    uint8_t flags, version;
    uint32_t reserved;
    uint64_t token;
    uint64_t recv_offset;
} Hello;
_Static_assert(sizeof(Hello) == 32, "hello size");

typedef struct {
    uint8_t type, flags;
    uint16_t reserved;
    uint32_t length;
    uint64_t value;
} Frame;
_Static_assert(sizeof(Frame) == HDR, "frame size");

/* --------------------------------------------------------------- sockets */

bool sb_resolve(const char *text, uint16_t default_port, uint32_t *ip, uint16_t *port) {
    char host[128];
    snprintf(host, sizeof(host), "%s", text);
    *port = default_port;
    char *colon = strrchr(host, ':');
    if (colon) {
        *colon = 0;
        *port = (uint16_t)atoi(colon + 1);
    }
    struct in_addr a;
    if (inet_aton(host, &a)) {
        *ip = ntohl(a.s_addr);
        return true;
    }
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *res = NULL;
    int e = getaddrinfo(host, NULL, &hints, &res);
    if (e || !res) {
        sb_log("getaddrinfo(%s) = %d", host, e);
        return false;
    }
    *ip = ntohl(((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr);
    freeaddrinfo(res);
    return true;
}

static void set_nonblocking(int fd, bool on) {
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, on ? flags | O_NONBLOCK : flags & ~O_NONBLOCK);
}

int sb_socket_buffer;

int sb_connect(uint32_t ip, uint16_t port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (sb_socket_buffer > 0) { /* before connect, so the window scale covers it */
        int size = sb_socket_buffer;
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) < 0 ||
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) < 0)
            sb_log("socket buffer %d not accepted (errno %d), using the default", size, errno);
    }
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(ip) };
    set_nonblocking(fd, true);
    int r = connect(fd, (struct sockaddr *)&a, sizeof(a));
    if (r < 0 && errno == EINPROGRESS) {
        r = -1;
        errno = ETIMEDOUT;
        for (int waited = 0; waited < timeout_ms; waited += 100) {
            struct pollfd p = { .fd = fd, .events = POLLOUT };
            if (poll(&p, 1, 100) > 0) {
                int err = 0;
                socklen_t len = sizeof(err);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
                errno = err;
                r = err ? -1 : 0;
                break;
            }
            if (sb_cancelled()) {
                errno = ECANCELED;
                break;
            }
        }
    }
    if (r < 0) {
        int e = errno;
        sb_log("connect %u.%u.%u.%u:%u errno=%d", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255,
               ip & 255, port, e);
        close(fd);
        errno = e;
        return -1;
    }
    set_nonblocking(fd, false);
    return fd;
}

int sb_wait_readable(int fd, int timeout_ms) {
    for (int waited = 0; timeout_ms < 0 || waited < timeout_ms; waited += 100) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int r = poll(&p, 1, 100);
        if (r > 0) return 1;
        if (r < 0 && errno != EINTR) return -1;
        if (sb_cancelled()) return -1;
    }
    return 0;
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

/* Reads exactly n bytes from a blocking fd, each wait limited to timeout_ms. */
static bool recv_exact(int fd, void *p, size_t n, int timeout_ms) {
    uint8_t *b = p;
    while (n) {
        if (sb_wait_readable(fd, timeout_ms) != 1) return false;
        ssize_t r = recv(fd, b, n, 0);
        if (r <= 0) return false;
        b += r;
        n -= (size_t)r;
    }
    return true;
}

int sb_hello_open(const char *addr, uint32_t room, char role, char channel, uint8_t flags,
                  uint64_t token, uint64_t recv_offset) {
    uint32_t ip;
    uint16_t port;
    if (!sb_resolve(addr, SB_RELAY_PORT, &ip, &port)) return -1;
    int fd = sb_connect(ip, port, CONNECT_MS);
    if (fd < 0) return -1;
    Hello h = { { 'S', 'B', 'R', '3' }, room, role, channel, flags, 1, 0, token, recv_offset };
    if (!send_all(fd, &h, sizeof(h))) {
        close(fd);
        return -1;
    }
    return fd;
}

/* ------------------------------------------------------------------ rings */

static bool ring_init(SbRing *r, size_t cap) {
    r->b = malloc(cap);
    r->cap = cap;
    r->head = r->len = 0;
    return r->b != NULL;
}
static size_t ring_free(const SbRing *r) { return r->cap - r->len; }
/* Contiguous free space after the data. */
static uint8_t *ring_tail(SbRing *r, size_t *n) {
    size_t t = (r->head + r->len) % r->cap;
    *n = r->len == r->cap ? 0 : (t >= r->head ? r->cap - t : r->head - t);
    if (r->len == 0) *n = r->cap - t;
    return r->b + t;
}
/* Contiguous data starting `off` bytes into the ring. */
static uint8_t *ring_peek(SbRing *r, size_t off, size_t *n) {
    size_t i = (r->head + off) % r->cap;
    size_t left = r->len - off;
    *n = left < r->cap - i ? left : r->cap - i;
    return r->b + i;
}
static void ring_drop(SbRing *r, size_t n) {
    r->head = (r->head + n) % r->cap;
    r->len -= n;
    if (!r->len) r->head = 0;
}
static void ring_put(SbRing *r, const uint8_t *p, size_t n) {
    while (n) {
        size_t span;
        uint8_t *t = ring_tail(r, &span);
        if (span > n) span = n;
        memcpy(t, p, span);
        r->len += span;
        p += span;
        n -= span;
    }
}

/* ------------------------------------------------------------------- link */

bool sb_link_init(SbLink *l, char role, uint32_t room, uint64_t token, const char *addr) {
    memset(l, 0, sizeof(*l));
    l->role = role;
    l->room = room;
    l->token = token;
    snprintf(l->addr, sizeof(l->addr), "%s", addr);
    l->fd = l->local = -1;
    l->rx = malloc(RX_CAP);
    l->tx = malloc(TX_CAP);
    if (!l->rx || !l->tx || !ring_init(&l->up, RING_SIZE) || !ring_init(&l->down, RING_SIZE)) {
        sb_link_free(l);
        return false;
    }
    l->stat_ms = sb_now_ms();
    l->chunk = malloc(LOCAL_CHUNK);
    if (!l->chunk) {
        sb_link_free(l);
        return false;
    }
    return true;
}

void sb_link_free(SbLink *l) {
    free(l->up.b);
    free(l->down.b);
    free(l->rx);
    free(l->tx);
    free(l->chunk);
    l->up.b = l->down.b = l->rx = l->tx = l->chunk = NULL;
}

static void fail(SbLink *l, const char *why) {
    snprintf(l->error, sizeof(l->error), "%s", why);
    l->fatal = true;
    sb_log("link: FATAL %s", why);
}

static void link_down(SbLink *l, const char *why) {
    if (l->fd < 0) return;
    sb_log("link: relay connection lost (%s). up %llu/%llu acked, down %llu", why,
           (unsigned long long)l->up_base, (unsigned long long)(l->up_base + l->up.len),
           (unsigned long long)l->down_rx);
    close(l->fd);
    l->fd = -1;
    l->rx_len = l->tx_off = l->tx_len = 0;
    l->down_since_ms = l->next_try_ms = sb_now_ms();
    l->attempts = 0;
    l->peer = SB_PEER_UNKNOWN;
}

/* Starts using fd as the relay connection; relay_has = bytes of our stream it holds. */
static bool install(SbLink *l, int fd, uint64_t relay_has) {
    if (relay_has < l->up_base || relay_has > l->up_base + l->up.len) {
        close(fd);
        char why[128];
        snprintf(why, sizeof(why), "the relay holds %llu bytes, this console kept %llu-%llu",
                 (unsigned long long)relay_has, (unsigned long long)l->up_base,
                 (unsigned long long)(l->up_base + l->up.len));
        fail(l, why);
        return false;
    }
    ring_drop(&l->up, (size_t)(relay_has - l->up_base));
    l->up_base = l->up_sent = relay_has;
    set_nonblocking(fd, true);
    l->fd = fd;
    l->rx_len = l->tx_off = l->tx_len = 0;
    l->fin_sent = false;
    l->force_ack = true;
    l->prog_sent_total = UINT64_MAX; /* tell the relay again */
    l->prog_sent_ms = 0;
    l->last_rx_ms = l->last_tx_ms = sb_now_ms();
    return true;
}

/* Reconnects to addr and resumes. fd or -1; *fatal when the relay doesn't know us. */
static int resume_open(SbLink *l, const char *addr, uint64_t *relay_has, bool *fatal) {
    *fatal = false;
    int fd = sb_hello_open(addr, l->room, l->role, 'D', 1, l->token, l->down_rx);
    if (fd < 0) return -1;
    uint8_t c = 0;
    if (!recv_exact(fd, &c, 1, REPLY_MS)) {
        close(fd);
        return -1;
    }
    if (c == 'R') {
        uint8_t v[8];
        if (!recv_exact(fd, v, 8, REPLY_MS)) {
            close(fd);
            return -1;
        }
        memcpy(relay_has, v, 8);
        return fd;
    }
    if (c == 'P' && l->up_base == 0) { /* paired before any byte moved */
        *relay_has = 0;
        return fd;
    }
    close(fd);
    *fatal = c == 'X';
    sb_log("link: relay answered '%c' to resume", c >= 32 && c < 127 ? c : '?');
    return -1;
}

static void adopt_move(SbLink *l) {
    snprintf(l->addr, sizeof(l->addr), "%s", l->move_to);
    l->move_to[0] = 0;
    l->addr_changed = true;
    l->moves++;
}

static void try_reconnect(SbLink *l) {
    uint64_t now = sb_now_ms();
    if (now < l->next_try_ms) return;
    l->attempts++;
    /* After a move request, alternate between the new and the old address. */
    bool use_move = l->move_to[0] && (l->attempts & 1);
    const char *target = use_move ? l->move_to : l->addr;
    sb_log("link: reconnect try %u to %s", l->attempts, target);
    uint64_t relay_has = 0;
    bool fatal = false;
    int fd = resume_open(l, target, &relay_has, &fatal);
    if (fd >= 0) {
        if (!install(l, fd, relay_has)) return;
        if (use_move) adopt_move(l);
        l->reconnects++;
        sb_log("link: back after %llu ms via %s, relay holds %llu, resending from there",
               (unsigned long long)(sb_now_ms() - l->down_since_ms), l->addr,
               (unsigned long long)relay_has);
        return;
    }
    if (fatal) {
        fail(l, "the relay no longer knows this transfer (was it restarted?)");
        return;
    }
    unsigned wait = l->attempts < 5 ? 1000 * l->attempts : 5000;
    l->next_try_ms = sb_now_ms() + wait;
}

/* The relay asked us to move while the current connection still works. */
static void try_move(SbLink *l) {
    uint64_t now = sb_now_ms();
    if (!l->move_to[0] || now < l->next_move_ms) return;
    sb_log("link: moving to %s", l->move_to);
    uint64_t relay_has = 0;
    bool fatal = false;
    int fd = resume_open(l, l->move_to, &relay_has, &fatal);
    if (fd < 0) {
        sb_log("link: move to %s failed, keeping %s for now", l->move_to, l->addr);
        l->next_move_ms = sb_now_ms() + MOVE_RETRY_MS;
        return;
    }
    /* The relay has dropped the old connection; anything still unread on it
       is sent again on the new one, from the positions just exchanged. */
    close(l->fd);
    l->fd = -1;
    if (!install(l, fd, relay_has)) return;
    adopt_move(l);
    sb_log("link: moved to %s, relay holds %llu", l->addr, (unsigned long long)relay_has);
}

bool sb_link_pair(SbLink *l, void (*status)(const char *msg)) {
    for (;;) {
        if (sb_cancelled() || l->fatal) return false;
        int fd = sb_hello_open(l->addr, l->room, l->role, 'D', 0, l->token, 0);
        if (fd < 0) {
            if (status) status("can't reach the relay, trying again ...");
        } else {
            for (;;) {
                int r = sb_wait_readable(fd, 20000);
                if (r < 0 && sb_cancelled()) {
                    close(fd);
                    return false;
                }
                if (r <= 0) {
                    sb_log("pair: relay silent for 20 s, reconnecting");
                    break;
                }
                uint8_t c = 0;
                if (recv(fd, &c, 1, 0) != 1) {
                    sb_log("pair: relay closed the connection");
                    break;
                }
                if (c == 'P') {
                    l->paired = true;
                    return install(l, fd, 0);
                }
                if (c == 'X') {
                    close(fd);
                    fail(l, "the relay refused this transfer");
                    return false;
                }
                /* 'W': still waiting for the other console */
            }
            close(fd);
            if (status) status("lost the relay while waiting, trying again ...");
        }
        for (int i = 0; i < 20 && !sb_cancelled(); i++) sb_sleep_ms(100);
    }
}

void sb_link_attach_local(SbLink *l, int fd) {
    l->local = fd;
    set_nonblocking(fd, true);
}

void sb_link_allow_fin(SbLink *l) { l->fin_allowed = true; }

void sb_link_request_direct(SbLink *l) {
    l->want_direct = true;
    l->direct_sent = false;
}

void sb_link_set_progress(SbLink *l, uint64_t done, uint64_t total) {
    l->prog_done = done;
    l->prog_total = total;
}

void sb_link_set_addr(SbLink *l, const char *addr) {
    snprintf(l->addr, sizeof(l->addr), "%s", addr);
    l->move_to[0] = 0;
    l->next_try_ms = 0;
    l->attempts = 0;
}

/* ---------------------------------------------------------------- frames */

static size_t tx_space(SbLink *l) {
    if (l->tx_off) {
        memmove(l->tx, l->tx + l->tx_off, l->tx_len);
        l->tx_off = 0;
    }
    return TX_CAP - l->tx_len;
}

static void queue(SbLink *l, uint8_t type, uint8_t flags, uint64_t value, const void *payload,
                  uint32_t n) {
    Frame f = { type, flags, 0, n, value };
    memcpy(l->tx + l->tx_len, &f, HDR);
    if (n) memcpy(l->tx + l->tx_len + HDR, payload, n);
    l->tx_len += HDR + n;
    l->last_tx_ms = sb_now_ms();
}

static void build_tx(SbLink *l, uint64_t now) {
    size_t space = tx_space(l);
    bool fin_held = l->down_fin_known && l->down_rx == l->down_fin;
    bool ack_new = l->down_rx != l->ack_sent || fin_held != l->ack_fin_sent;
    if (space >= HDR && (l->force_ack ||
                         (ack_new && (l->down_rx - l->ack_sent >= ACK_BYTES ||
                                      now - l->last_ack_ms >= ACK_MS || fin_held)))) {
        queue(l, F_ACK, fin_held, l->down_rx, NULL, 0);
        l->ack_sent = l->down_rx;
        l->ack_fin_sent = fin_held;
        l->last_ack_ms = now;
        l->force_ack = false;
        space -= HDR;
    }
    while (space > HDR && l->up_sent < l->up_base + l->up.len) {
        size_t n;
        uint8_t *p = ring_peek(&l->up, (size_t)(l->up_sent - l->up_base), &n);
        if (n > MAX_PAYLOAD) n = MAX_PAYLOAD;
        if (n > space - HDR) n = space - HDR;
        queue(l, F_DATA, 0, l->up_sent, p, (uint32_t)n);
        l->up_sent += n;
        l->stat_up += n;
        space -= HDR + n;
    }
    if (l->local_eof && l->fin_allowed && !l->fin_sent && l->up_sent == l->up_base + l->up.len &&
        space >= HDR) {
        queue(l, F_FIN, 0, l->up_sent, NULL, 0);
        l->fin_sent = true;
        space -= HDR;
    }
    if (l->want_direct && !l->direct_sent && space >= HDR) {
        queue(l, F_DIRECT, 0, 0, NULL, 0);
        l->direct_sent = true;
        space -= HDR;
    }
    if ((l->prog_done != l->prog_sent_done || l->prog_total != l->prog_sent_total) &&
        now - l->prog_sent_ms >= PROGRESS_MS && space >= HDR + 8) {
        uint64_t total = l->prog_total;
        queue(l, F_PROGRESS, 0, l->prog_done, &total, 8);
        l->prog_sent_done = l->prog_done;
        l->prog_sent_total = l->prog_total;
        l->prog_sent_ms = now;
        space -= HDR + 8;
    }
    if (now - l->last_tx_ms >= PING_MS && space >= HDR) queue(l, F_PING, 0, 0, NULL, 0);
}

/* 0 handled, 1 no room yet (try again later), -1 protocol error. */
static int handle(SbLink *l, const Frame *f, const uint8_t *p) {
    switch (f->type) {
    case F_DATA: {
        if (f->value > l->down_rx) return -1; /* a gap: never happens on a sane relay */
        uint64_t end = f->value + f->length;
        if (end <= l->down_rx) return 0; /* already have it */
        size_t skip = (size_t)(l->down_rx - f->value), n = f->length - skip;
        /* Into the ring while the system connection takes it (dropped: discarded,
           the transfer is over anyway) */
        if (!l->local_dead) {
            if (ring_free(&l->down) < n) return 1;
            ring_put(&l->down, p + skip, n);
        }
        l->down_rx = end;
        l->stat_down += n;
        return 0;
    }
    case F_ACK:
        if (f->value > l->up_base + l->up.len) return -1;
        if (f->value > l->up_base) {
            ring_drop(&l->up, (size_t)(f->value - l->up_base));
            l->up_base = f->value;
            if (l->up_sent < l->up_base) l->up_sent = l->up_base;
        }
        if ((f->flags & 1) && l->local_eof) l->fin_acked = true;
        return 0;
    case F_FIN:
        if (f->value < l->down_rx) return -1;
        l->down_fin = f->value;
        l->down_fin_known = true;
        return 0;
    case F_MOVE:
        if (f->length == 0 || f->length >= sizeof(l->move_to)) return 0;
        memcpy(l->move_to, p, f->length);
        l->move_to[f->length] = 0;
        if (!strcmp(l->move_to, l->addr)) {
            l->move_to[0] = 0;
            return 0;
        }
        l->next_move_ms = 0;
        sb_log("link: relay asks to move to %s", l->move_to);
        return 0;
    case F_STATUS: {
        SbPeerState s = f->value == 1 ? SB_PEER_UP : f->value == 2 ? SB_PEER_LEFT
                        : f->value == 3 ? SB_PEER_DONE : SB_PEER_DOWN;
        if (s != l->peer) sb_log("link: other console %s", s == SB_PEER_UP ? "online"
                                 : s == SB_PEER_LEFT ? "left the transfer"
                                 : s == SB_PEER_DONE ? "finished" : "offline");
        l->peer = s;
        return 0;
    }
    case F_DIRECT:
        if (f->flags & 1) {
            if (!l->direct_ok) sb_log("link: the relay takes this console's system connection directly");
            l->direct_ok = true;
        }
        return 0;
    case F_PROGRESS:
        if ((f->flags & 1) && f->length >= 8) {
            l->peer_done = f->value;
            memcpy(&l->peer_total, p, 8);
            l->peer_prog_ms = sb_now_ms();
        }
        return 0;
    default: /* F_PING and anything newer */
        return 0;
    }
}

/* Parses what is buffered. true when stalled on a full down ring. */
static bool parse(SbLink *l) {
    size_t pos = 0;
    bool stalled = false;
    while (l->rx_len - pos >= HDR) {
        Frame f;
        memcpy(&f, l->rx + pos, HDR);
        if (f.length > MAX_PAYLOAD) {
            link_down(l, "bad frame from the relay");
            return false;
        }
        if (l->rx_len - pos < HDR + f.length) break;
        int r = handle(l, &f, l->rx + pos + HDR);
        if (r < 0) {
            link_down(l, "the relay sent data out of order");
            return false;
        }
        if (r > 0) {
            stalled = true;
            break;
        }
        pos += HDR + f.length;
    }
    if (pos) {
        memmove(l->rx, l->rx + pos, l->rx_len - pos);
        l->rx_len -= pos;
    }
    return stalled;
}

static bool would_block(void) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }

/* Bytes the system produced, for the relay. */
static void take_from_system(SbLink *l, const uint8_t *p, size_t n) {
    l->stat_sys_in += n;
    ring_put(&l->up, p, n);
    l->total_up += n;
}

static void local_io(SbLink *l) {
    if (l->local < 0) return;
    /* system -> up ring */
    while (!l->local_eof && ring_free(&l->up)) {
        size_t n = ring_free(&l->up) < LOCAL_CHUNK ? ring_free(&l->up) : LOCAL_CHUNK;
        ssize_t r = recv(l->local, l->chunk, n, 0);
        if (r > 0) {
            take_from_system(l, l->chunk, (size_t)r);
            if ((size_t)r < n) break;
            continue;
        }
        if (r < 0 && would_block()) break;
        int e = r < 0 ? errno : 0;
        l->local_eof = true;
        if (!l->local_end_ms) l->local_end_ms = sb_now_ms();
        if (r < 0) l->local_error = true;
        sb_log("link: this console's system closed its side (%s, errno %d) after %llu bytes",
               r == 0 ? "end" : "error", e, (unsigned long long)l->total_up);
    }
    /* down ring -> system */
    while (l->down.len && !l->local_dead) {
        size_t n;
        uint8_t *p = ring_peek(&l->down, 0, &n);
        ssize_t w = send(l->local, p, n, 0);
        if (w > 0) {
            ring_drop(&l->down, (size_t)w);
            l->total_down += (size_t)w;
            l->stat_sys_out += (size_t)w;
            continue;
        }
        if (w < 0 && would_block()) break;
        int e = errno;
        l->local_dead = true;
        l->local_error = true;
        if (!l->local_end_ms) l->local_end_ms = sb_now_ms();
        ring_drop(&l->down, l->down.len);
        sb_log("link: can't write to this console's system any more (errno %d)", e);
    }
    if (l->down_fin_known && l->down_rx == l->down_fin && !l->down.len && !l->local_shut) {
        shutdown(l->local, SHUT_WR);
        l->local_shut = true;
        sb_log("link: other console's stream complete (%llu bytes), passed the end on",
               (unsigned long long)l->down_fin);
    }
}

SbLinkState sb_link_pump(SbLink *l, int timeout_ms) {
    if (l->fatal) return SB_LINK_FATAL;
    uint64_t now = sb_now_ms();
    if (l->fd < 0) {
        try_reconnect(l);
        if (l->fatal) return SB_LINK_FATAL;
    } else {
        try_move(l);
        if (l->fatal) return SB_LINK_FATAL;
    }
    now = sb_now_ms();
    if (l->fd >= 0) build_tx(l, now);

    struct pollfd p[2];
    int n = 0, ri = -1, li = -1;
    if (l->fd >= 0) {
        ri = n;
        p[n++] = (struct pollfd){ .fd = l->fd,
                                  .events = (short)((l->rx_len < RX_CAP ? POLLIN : 0) |
                                                    (l->tx_len ? POLLOUT : 0)) };
    }
    if (l->local >= 0) {
        li = n;
        p[n++] = (struct pollfd){ .fd = l->local,
                                  .events = (short)((!l->local_eof && ring_free(&l->up) ? POLLIN : 0) |
                                                    (l->down.len && !l->local_dead ? POLLOUT : 0)) };
    }
    (void)li;
    if (n) poll(p, (nfds_t)n, timeout_ms);
    else sb_sleep_ms((unsigned)timeout_ms);
    now = sb_now_ms();

    if (l->fd >= 0 && ri >= 0) {
        if (l->rx_len < RX_CAP) {
            ssize_t r = recv(l->fd, l->rx + l->rx_len, RX_CAP - l->rx_len, 0);
            if (r > 0) {
                l->rx_len += (size_t)r;
                l->last_rx_ms = now;
            } else if (r == 0) {
                link_down(l, "the relay closed it");
            } else if (!would_block()) {
                char why[48];
                snprintf(why, sizeof(why), "receive error %d", errno);
                link_down(l, why);
            }
        }
        /* Not reading because the system is slower than the relay is not silence. */
        if (l->fd >= 0 && parse(l)) l->last_rx_ms = now;
        if (l->fd >= 0 && l->rx_len == RX_CAP) l->last_rx_ms = now;
    }
    local_io(l);
    if (l->fd >= 0 && l->rx_len) {
        if (parse(l)) l->last_rx_ms = now; /* room may have appeared */
    }
    if (l->fd >= 0 && l->tx_len) {
        ssize_t w = send(l->fd, l->tx + l->tx_off, l->tx_len, 0);
        if (w > 0) {
            l->tx_off += (size_t)w;
            l->tx_len -= (size_t)w;
        } else if (w < 0 && !would_block()) {
            char why[48];
            snprintf(why, sizeof(why), "send error %d", errno);
            link_down(l, why);
        }
    }
    if (l->fd >= 0 && now - l->last_rx_ms > DEAD_MS) link_down(l, "no sign of life for 15 s");

    if (now - l->stat_ms >= 10000) {
        uint64_t ms = now - l->stat_ms;
        /* a receiving console's link only carries status (its system talks to the
           relay itself): its figures are all zero, so only a link that is down shows */
        if (l->local >= 0 || l->fd < 0) sb_log("link: %s, to relay %llu B/s, from relay %llu B/s, to system %llu B/s, from system "
               "%llu B/s, kept %zu, pending %zu, reconnects %u, moves %u", l->fd >= 0 ? "up" : "DOWN",
               (unsigned long long)(l->stat_up * 1000 / ms), (unsigned long long)(l->stat_down * 1000 / ms),
               (unsigned long long)(l->stat_sys_out * 1000 / ms), (unsigned long long)(l->stat_sys_in * 1000 / ms),
               l->up.len, l->down.len, l->reconnects, l->moves);
        l->stat_ms = now;
        l->stat_up = l->stat_down = l->stat_sys_in = l->stat_sys_out = 0;
    }
    return l->fatal ? SB_LINK_FATAL : l->fd >= 0 ? SB_LINK_UP : SB_LINK_DOWN;
}

bool sb_link_drained(const SbLink *l) {
    return l->local_eof && l->fin_acked && l->up.len == 0;
}

void sb_link_close(SbLink *l, bool bye, uint8_t bye_flags) {
    if (l->fd >= 0 && bye) {
        size_t space = tx_space(l);
        if (space >= HDR) queue(l, F_BYE, bye_flags, 0, NULL, 0);
        uint64_t until = sb_now_ms() + 2000;
        while (l->tx_len && sb_now_ms() < until) {
            struct pollfd p = { .fd = l->fd, .events = POLLOUT };
            poll(&p, 1, 100);
            ssize_t w = send(l->fd, l->tx + l->tx_off, l->tx_len, 0);
            if (w > 0) {
                l->tx_off += (size_t)w;
                l->tx_len -= (size_t)w;
            } else if (w < 0 && !would_block()) {
                break;
            }
        }
    }
    if (l->fd >= 0) close(l->fd);
    if (l->local >= 0) close(l->local);
    l->fd = l->local = -1;
}
