/*
 * ShareBridge 1.0 - the link between a console and the relay.
 *
 * Sending console: its system's transfer (nim, TCP port 55556) is one long
 * connection between nim and this app, on the same console. That connection
 * never touches the internet, so it survives anything that happens to the
 * relay link. nim reads it with a blocking recv() and has no receive timeout,
 * keepalive or select deadline (checked in the Switch 2 23.0.1 nim: only
 * shutdown() ends it), so nim simply waits while the relay link is down.
 *
 * Receiving console: its system connects to the relay itself (the Switch 1
 * and some Switch 2s cap connections to their own address at 40 KiB/s), and
 * the link only carries status and progress.
 *
 * This file keeps the relay link alive around that: every byte sent to the
 * relay stays in memory until the relay confirms it, every byte received is
 * counted, and after a drop the app reconnects and both sides resend from
 * the confirmed positions. The relay can also ask the app to move to another
 * address (a new tunnel) before the old one ends.
 *
 * If a console sleeps, its system drops the transfer for good: the transfer
 * stops on both consoles and is started again by hand (1.0; 0.4-0.6 tried to
 * resume it).
 *
 * Plain sockets only, no libnx: the same file builds for the consoles and
 * for the PC test harness (tests/host_test.c).
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SB_RELAY_PORT 55570

/* ---- provided by the platform (main.c on a console, the test on a PC) */
uint64_t sb_now_ms(void);
bool sb_cancelled(void); /* B pressed or the app is closing */
void sb_sleep_ms(unsigned ms);
void sb_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* ---- sockets */
/* Send/receive buffer asked for on every socket sb_connect() opens (0 = the
   system default). Far-away links need big buffers: a connection can't carry
   more than one buffer per round trip. */
extern int sb_socket_buffer;
bool sb_resolve(const char *text, uint16_t default_port, uint32_t *ip, uint16_t *port);
/* Connect with a time limit; sb_cancelled() aborts. -1 with errno on failure. */
int sb_connect(uint32_t ip, uint16_t port, int timeout_ms);
/* 1 readable, 0 time limit reached, -1 cancelled or error. timeout_ms < 0: no limit. */
int sb_wait_readable(int fd, int timeout_ms);
/* Opens a relay connection and sends the 32-byte hello. Blocking fd or -1. */
int sb_hello_open(const char *addr, uint32_t room, char role, char channel, uint8_t flags,
                  uint64_t token, uint64_t recv_offset);

/* ---- the data link */
typedef struct {
    uint8_t *b;
    size_t cap, head, len;
} SbRing;

typedef enum { SB_LINK_UP, SB_LINK_DOWN, SB_LINK_FATAL } SbLinkState;
typedef enum { SB_PEER_UNKNOWN, SB_PEER_UP, SB_PEER_DOWN, SB_PEER_LEFT, SB_PEER_DONE } SbPeerState;

typedef struct {
    char addr[128];    /* relay address in use, host[:port] */
    char move_to[128]; /* address the relay asked us to move to ("" = none) */
    bool addr_changed; /* set when addr changed after a move: save it */
    uint32_t room;
    char role; /* 'S' sender, 'R' receiver */
    uint64_t token;
    int fd;    /* relay connection, -1 while down */
    int local; /* this console's system transfer connection, -1 before attach / none */
    bool paired;

    /* this console's system -> relay */
    SbRing up;        /* bytes the relay has not confirmed yet */
    uint64_t up_base; /* stream position of up's first byte */
    uint64_t up_sent; /* stream position sent on the current connection */
    bool local_eof, fin_sent, fin_acked;
    bool fin_allowed; /* the app confirmed this console's system finished OK:
                         only then is the end of its stream passed on */

    /* relay -> this console's system */
    SbRing down;      /* bytes not yet written to the system */
    uint64_t down_rx; /* stream bytes received in total */
    uint64_t down_fin;
    bool down_fin_known, local_shut, local_dead;
    bool local_error;  /* the system's connection broke (an error, not a normal end):
                          e.g. the console slept and the system dropped the transfer */
    uint64_t local_end_ms; /* when the system's side ended or broke (0 = still open) */
    uint8_t *chunk;        /* read buffer for the system connection */

    uint8_t *rx;
    size_t rx_len;
    uint8_t *tx;
    size_t tx_off, tx_len;
    uint64_t ack_sent;
    bool ack_fin_sent, force_ack;
    uint64_t last_ack_ms, last_rx_ms, last_tx_ms;

    /* 0.5: this console's system connects to the relay itself instead of to this
       app (1.0: always, on a receiving console) */
    bool want_direct, direct_sent, direct_ok;

    SbPeerState peer;
    uint64_t down_since_ms, next_try_ms, next_move_ms;
    unsigned attempts, reconnects, moves;
    char error[128]; /* why, when SB_LINK_FATAL */
    bool fatal;

    uint64_t stat_ms, stat_up, stat_down, total_up, total_down;
    uint64_t stat_sys_in, stat_sys_out; /* bytes from / to this console's system, per stats period */

    /* Transfer progress (0.4), as the systems report it: this console's goes
       to the relay (shown there, passed on to the other console), the other
       console's comes back. peer_prog_ms = 0 until the first report. */
    uint64_t prog_done, prog_total, prog_sent_done, prog_sent_total, prog_sent_ms;
    uint64_t peer_done, peer_total, peer_prog_ms;
} SbLink;

bool sb_link_init(SbLink *l, char role, uint32_t room, uint64_t token, const char *addr);
void sb_link_free(SbLink *l);
/* First pairing of the data channel. Keeps retrying until paired or cancelled.
   status() (may be NULL) gets a line to show to the user. */
bool sb_link_pair(SbLink *l, void (*status)(const char *msg));
void sb_link_attach_local(SbLink *l, int fd);
/* This console's system finished OK: pass the end of its stream on. */
void sb_link_allow_fin(SbLink *l);
/* One step: moves data both ways, reconnects or moves when needed. */
SbLinkState sb_link_pump(SbLink *l, int timeout_ms);
/* Everything this console's system sent, and its end, is held by the relay. */
bool sb_link_drained(const SbLink *l);
/* 0.5: ask the relay to take this console's system connection directly; the
   relay confirms (direct_ok) if it can. Relays older than 0.5 don't answer. */
void sb_link_request_direct(SbLink *l);
/* What this console's system reports (bytes done, total; total 0 = unknown).
   Sent to the relay about once a second while it changes. */
void sb_link_set_progress(SbLink *l, uint64_t done, uint64_t total);
/* The user typed a new relay address: use it from the next try on. */
void sb_link_set_addr(SbLink *l, const char *addr);
/* Closes both connections. bye: tell the relay this console is done;
   bye_flags (0.4): SB_BYE_* below. */
#define SB_BYE_OK 1
#define SB_BYE_FAILED 2     /* stopped for good: the other console should stop too */
void sb_link_close(SbLink *l, bool bye, uint8_t bye_flags);
