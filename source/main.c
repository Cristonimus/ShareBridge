/*
 * ShareBridge 1.0 - "Match Version with Local Users" between two consoles
 * that are not next to each other, or between a console and a PC.
 *
 * Local update sharing = a local-wireless handshake, then a plain TCP
 * exchange by the system on port 55556 (the receiver connects to the sender
 * and asks for the content list, then each content). This app replaces the
 * handshake with its own, then asks the system for the transfer:
 *   sender:   ns RequestSendApplication    (cmd 2013)
 *   receiver: ns RequestReceiveApplication (cmd 2010) + CommitReceiveApplication
 * The system still builds, signs, checks and installs everything itself.
 *
 * Two connection modes:
 *  - DIRECT: same network, no relay. The receiver's system connects to the
 *            sender's system.
 *  - RELAY:  both consoles connect OUT to a relay (relay_server.py on a PC,
 *            optionally made reachable with a Pinggy tunnel), paired by a room
 *            code, so no router settings anywhere. The sending app bridges its
 *            system's transfer through its link to the relay (link.c, which
 *            survives dropped connections and tunnel changes); the receiving
 *            console's system connects to the relay itself. A PC can also be
 *            the sender (relay_server.py sends an update file) or the receiver
 *            (it saves the update as an NSP).
 *
 * A console that sleeps stops the transfer: its system drops it for good, so
 * it is started again by hand. The app keeps the console awake meanwhile.
 *
 * Built for Switch 1 (libnx, Atmosphere) and Switch 2 (libounce, kaiHEN).
 * IPC layout notes from local-update-tool (alzxk11); transfer protocol notes
 * from the switch2-local-update technical write-up.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <switch.h>
#include <zlib.h>
#ifdef __SWITCH2__
#include <kaihen.h>
#endif

#include "link.h"
#include "patch_version.h"

#ifdef __SWITCH2__
#define PLATFORM "Switch 2 / kaiHEN"
#define PLATFORM_ID 2
#else
#define PLATFORM "Switch 1 / Atmosphere"
#define PLATFORM_ID 1
#endif

#define VERSION "1.0"
#define APP_DIR "sdmc:/switch/ShareBridge"
#define V03_APP_DIR "sdmc:/switch/ShareBridge3"
#define INFO_PORT 55555
#define CONTENT_PORT 55556
#define RELAY_PORT SB_RELAY_PORT
#define MAX_RECORDS 16
#define MAX_KEYS 18
#define MAX_TITLES 512

/* Far-away links need big network buffers: a connection carries at most one
   buffer per round trip (with the default 64-256 KB and a 250 ms round trip
   through a tunnel, that is well under 1 MB/s). */
#define NET_BUFFER (1u << 20)
#define NET_BUFFER_MAX (2u << 20)

static FILE *g_log;
static PadState g_pad;

/* ================================================================ screen

   The text console is 80 x 45. It understands the usual terminal colour
   codes; screens are redrawn in full (the console only shows a frame on
   consoleUpdate, so there is no flicker). */

#define COLS 80
#define C_RESET "\x1b[0m"
#define C_WHITE "\x1b[1;37m"
#define C_GRAY "\x1b[0;37m"
#define C_CYAN "\x1b[1;36m"
#define C_GREEN "\x1b[1;32m"
#define C_YELLOW "\x1b[1;33m"
#define C_RED "\x1b[1;31m"
#define C_BAR "\x1b[1;37;44m"
#define C_SELECT "\x1b[0;30;46m"
#define C_FILL "\x1b[46m"
#define C_TRACK "\x1b[44m"

/* Copies text without colour codes (for the log). */
static void plain(char *out, size_t n, const char *in) {
    size_t o = 0;
    for (const char *p = in; *p && o + 1 < n; p++) {
        if (*p == '\x1b' && p[1] == '[') {
            p += 2;
            while (*p && *p != 'm') p++;
            if (!*p) break;
            continue;
        }
        out[o++] = *p;
    }
    out[o] = 0;
}

static void lg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void lg(const char *fmt, ...) {
    if (!g_log) return;
    char text[600], clean[600];
    va_list a;
    va_start(a, fmt);
    vsnprintf(text, sizeof(text), fmt, a);
    va_end(a);
    plain(clean, sizeof(clean), text);
    fprintf(g_log, "%s\n", clean);
    fflush(g_log);
}

static void lrc(const char *what, Result rc) {
    lg("%s: rc=0x%08x (%04u-%04u)", what, rc, 2000 + R_MODULE(rc), R_DESCRIPTION(rc));
}

void sb_pv_log(const char *fmt, ...) {
    if (!g_log) return;
    char text[600], clean[600];
    va_list a;
    va_start(a, fmt);
    vsnprintf(text, sizeof(text), fmt, a);
    va_end(a);
    plain(clean, sizeof(clean), text);
    fprintf(g_log, "%s\n", clean);
    fflush(g_log);
}

#ifdef __SWITCH2__
/* Route NCM and AVM service lookups through kaiHEN's SM proxy (same pattern as
   local-update-tool) so Switch 2 donor games without ncm/avm NPDM permissions
   can still read/lower NCM patch metadata and reset AVM launch version. */
static Service g_hen, g_sm_proxy;
static bool g_sm_proxy_ready;

static void kaihen_sm_init(void) {
    Service ro = {0};
    Result rc = kaihenGetRoSession(&ro);
    lrc("kaihenGetRoSession", rc);
    if (R_FAILED(rc)) return;
    rc = kaihenOpenHomebrewSession(&ro, &g_hen);
    lrc("kaihenOpenHomebrewSession", rc);
    if (R_FAILED(rc)) return;
    HenStatus st = {0};
    rc = henGetStatus(&g_hen, &st);
    lrc("henGetStatus", rc);
    if (R_SUCCEEDED(rc)) {
        lg("kaiHEN protocol=%u init_rc=0x%08x", st.protocol_version, st.initialization_result);
        rc = st.initialization_result;
    }
    if (R_SUCCEEDED(rc)) {
        Handle h = INVALID_HANDLE;
        rc = henGetServiceManager(&g_hen, &h);
        lrc("henGetServiceManager", rc);
        if (R_SUCCEEDED(rc)) {
            serviceCreate(&g_sm_proxy, h);
            g_sm_proxy_ready = true;
        }
    }
}

static void kaihen_sm_exit(void) {
    g_sm_proxy_ready = false;
    /* Borrowed SM session handle: close our kernel handle directly without
       sending CMIF Close on HEN's shared SM session. */
    if (g_sm_proxy.session != INVALID_HANDLE) {
        svcCloseHandle(g_sm_proxy.session);
        memset(&g_sm_proxy, 0, sizeof(g_sm_proxy));
    }
    serviceClose(&g_hen);
}

Result __real_smGetServiceWrapper(Service *out, SmServiceName name);
Result __wrap_smGetServiceWrapper(Service *out, SmServiceName name) {
    if (g_sm_proxy_ready) {
        static const char *const names[] = { "avm", "ncm" };
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            if (smServiceNamesAreEqual(name, smEncodeName(names[i]))) {
                Handle h = INVALID_HANDLE;
                Result rc = serviceDispatchIn(&g_sm_proxy, 1, name,
                    .out_handle_attrs = { SfOutHandleAttr_HipcMove },
                    .out_handles = &h);
                if (R_SUCCEEDED(rc)) {
                    serviceCreate(out, h);
                    return rc;
                }
                lg("kaiHEN SM proxy for %s failed: rc=0x%08x (fallback to sm:)", names[i], rc);
                break;
            }
        }
    }
    return __real_smGetServiceWrapper(out, name);
}
#endif

/* Title bar across the top; clears the screen. */
static void header(const char *screen) {
    consoleClear();
    char left[COLS], line[COLS + 1];
    snprintf(left, sizeof(left), " ShareBridge " VERSION " by Cristonimus  |  %s", screen);
    int width = COLS - 2 - (int)strlen(PLATFORM); /* left part, always a gap before the platform */
    snprintf(line, sizeof(line), "%-*.*s%s ", width, width - 1, left, PLATFORM);
    printf(C_BAR "%-79.79s" C_RESET "\n\n", line);
}

static void rule(void) {
    printf(C_GRAY "  ----------------------------------------------------------------------------" C_RESET "\n");
}

static void section(const char *name) {
    printf("\n  " C_CYAN "%s" C_RESET "\n", name);
    rule();
}

/* Prints text with every "(A)", "(B)", ... button name coloured. */
static void keys(const char *text) {
    static const struct { const char *key, *color; } k[] = {
        { "(A)", C_GREEN }, { "(B)", C_RED }, { "(X)", C_CYAN }, { "(Y)", C_YELLOW },
        { "(L)", C_WHITE }, { "(R)", C_WHITE }, { "(ZL)", C_WHITE }, { "(ZR)", C_WHITE },
        { "(+)", C_WHITE },
    };
    const char *p = text;
    while (*p) {
        bool hit = false;
        for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
            size_t n = strlen(k[i].key);
            if (!strncmp(p, k[i].key, n)) {
                printf("%s%s" C_RESET, k[i].color, k[i].key);
                p += n;
                hit = true;
                break;
            }
        }
        if (!hit) putchar(*p++);
    }
}

typedef enum { M_PLAIN, M_STEP, M_OK, M_WARN, M_ERR } MsgKind;

/* One line on screen (with a coloured marker) and in the log. */
static void msg(MsgKind kind, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void msg(MsgKind kind, const char *fmt, ...) {
    char text[512];
    va_list a;
    va_start(a, fmt);
    vsnprintf(text, sizeof(text), fmt, a);
    va_end(a);
    static const char *marks[] = { "  ", C_CYAN " >" C_RESET, C_GREEN "OK" C_RESET,
                                   C_YELLOW " !" C_RESET, C_RED " X" C_RESET };
    printf("  %s ", marks[kind]);
    keys(text);
    printf("\n");
    consoleUpdate(NULL);
    lg("%s", text);
}

/* After a transfer that worked. */
static void support_note(void) {
    msg(M_PLAIN, "%s", "");
    msg(M_PLAIN, C_CYAN "If ShareBridge was useful to you, please consider supporting it:" C_RESET);
    msg(M_PLAIN, C_CYAN "ko-fi.com/A4G12CDTMO" C_RESET);
}

/* Only the buttons this app uses. Stick directions are "buttons" too, and
   a drifting stick fires them constantly. */
#define USED_BUTTONS (HidNpadButton_A | HidNpadButton_B | HidNpadButton_X | HidNpadButton_Y | \
                      HidNpadButton_L | HidNpadButton_R | HidNpadButton_ZL | HidNpadButton_ZR | \
                      HidNpadButton_Plus | HidNpadButton_Up | HidNpadButton_Down)

static u64 buttons(void) {
    padUpdate(&g_pad);
    u64 k = padGetButtonsDown(&g_pad) & USED_BUTTONS;
    if (k && g_log) {
        fprintf(g_log, "key %lx\n", k);
        fflush(g_log);
    }
    return k;
}

static bool wait_a_or_b(void) {
    for (;;) {
        if (!appletMainLoop()) return false;
        u64 k = buttons();
        if (k & HidNpadButton_A) return true;
        if (k & HidNpadButton_B) return false;
        svcSleepThread(16000000);
    }
}

static void ip_text(char *buf, u32 host_order) {
    sprintf(buf, "%u.%u.%u.%u", host_order >> 24, (host_order >> 16) & 255,
            (host_order >> 8) & 255, host_order & 255);
}

static void version_text(char *buf, u32 v) {
    sprintf(buf, "v%u", v); /* a game update's version is just a number */
}

static void mb_text(char *buf, size_t n, u64 bytes) {
    if (bytes >= 1000000000ULL) snprintf(buf, n, "%.2f GB", bytes / 1e9);
    else snprintf(buf, n, "%.1f MB", bytes / 1e6);
}

static void duration_text(char *buf, size_t n, u64 seconds) {
    if (seconds < 60) snprintf(buf, n, "%u s", (unsigned)seconds);
    else if (seconds < 3600) snprintf(buf, n, "%u min %02u s", (unsigned)(seconds / 60), (unsigned)(seconds % 60));
    else snprintf(buf, n, "%u h %02u min", (unsigned)(seconds / 3600), (unsigned)(seconds % 3600 / 60));
}

/* ================================================================ config */

typedef enum { MODE_DIRECT, MODE_RELAY } Mode;

static Mode g_mode = MODE_RELAY; /* until the config says otherwise */
static char g_peer[128];  /* DIRECT: sender's IP. RELAY: relay host[:port] */
static char g_room[16] = "1234";
static void save_config(void) {
    FILE *f = fopen(APP_DIR "/config.ini", "w");
    if (!f) return;
    fprintf(f, "; mode = direct (same network) or relay\n");
    fprintf(f, "mode = %s\n", g_mode == MODE_RELAY ? "relay" : "direct");
    fprintf(f, "; direct: the SENDER console's IP.  relay: the relay address, host:port\n");
    fprintf(f, "peer = %s\n", g_peer);
    fprintf(f, "; relay only: both consoles use the same room code\n");
    fprintf(f, "room = %s\n", g_room);
    fclose(f);
}

/* Uses 0.3's settings when this folder has none yet. */
static void load_config(void) {
    FILE *f = fopen(APP_DIR "/config.ini", "r");
    if (!f) f = fopen(V03_APP_DIR "/config.ini", "r");
    if (!f) return;
    char line[256], v[160];
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, " mode = %15s", v) == 1) g_mode = strcmp(v, "relay") ? MODE_DIRECT : MODE_RELAY;
        else if (sscanf(line, " peer = %127s", v) == 1) snprintf(g_peer, sizeof(g_peer), "%s", v);
        else if (sscanf(line, " peer_ip = %127s", v) == 1) snprintf(g_peer, sizeof(g_peer), "%s", v);
        else if (sscanf(line, " room = %15s", v) == 1) snprintf(g_room, sizeof(g_room), "%s", v);
    }
    fclose(f);
}

/* The on-screen keyboard. Falls back to the config file if it can't open
   (with kaiHEN, system pop-ups freeze while a RomFS mod is active for the
   game kaiHEN was started through - kaiHEN issue #41). */
static bool keyboard(const char *title, const char *guide, char *value, size_t size, bool numbers) {
    SwkbdConfig kbd;
    Result rc = swkbdCreate(&kbd, 0);
    lrc("swkbdCreate", rc);
    if (R_FAILED(rc)) return false;
    swkbdConfigMakePresetDefault(&kbd);
    if (numbers) swkbdConfigSetType(&kbd, SwkbdType_NumPad);
    swkbdConfigSetHeaderText(&kbd, title);
    swkbdConfigSetGuideText(&kbd, guide);
    swkbdConfigSetInitialText(&kbd, value);
    swkbdConfigSetStringLenMax(&kbd, (u32)size - 1);
    char tmp[160] = {0};
    rc = swkbdShow(&kbd, tmp, sizeof(tmp));
    lrc("swkbdShow", rc);
    swkbdClose(&kbd);
    if (R_FAILED(rc) || !tmp[0]) return false;
    snprintf(value, size, "%s", tmp);
    save_config();
    return true;
}

static u32 g_my_ip;

static u32 query_ip(void) {
    u32 raw = 0; /* network order in memory */
    Result rc = nifmInitialize(NifmServiceType_User);
    if (R_SUCCEEDED(rc)) {
        rc = nifmGetCurrentIpAddress(&raw);
        nifmExit();
    }
    lrc("nifm current IP", rc);
    return ntohl(raw);
}

static u32 local_ip(void) {
    if (!g_my_ip) g_my_ip = query_ip();
    return g_my_ip;
}

/* --------------------------------------------- hooks used by link.c */

static u64 g_latched_keys; /* buttons seen while link.c was waiting */

uint64_t sb_now_ms(void) { return armTicksToNs(armGetSystemTick()) / 1000000ULL; }
void sb_sleep_ms(unsigned ms) { svcSleepThread((u64)ms * 1000000ULL); }
bool sb_cancelled(void) {
    if (!appletMainLoop()) return true;
    u64 k = buttons();
    g_latched_keys |= k;
    return (k & HidNpadButton_B) != 0;
}
void sb_log(const char *fmt, ...) {
    if (!g_log) return;
    va_list a;
    va_start(a, fmt);
    vfprintf(g_log, fmt, a);
    va_end(a);
    fputc('\n', g_log);
    fflush(g_log);
}

/* Buttons pressed since the last call, including those link.c saw. */
static u64 keys_down(void) {
    u64 k = buttons() | g_latched_keys;
    g_latched_keys = 0;
    return k;
}

/* ============================================================== sockets */

/* Big buffers first; the system default if the network service refuses. */
static Result net_init(void) {
    SocketInitConfig c = *socketGetDefaultInitConfig();
    c.tcp_tx_buf_size = c.tcp_rx_buf_size = 0x40000;
    c.tcp_tx_buf_max_size = c.tcp_rx_buf_max_size = NET_BUFFER_MAX;
    Result rc = socketInitialize(&c);
    lrc("socketInitialize (large buffers)", rc);
    if (R_SUCCEEDED(rc)) {
        sb_socket_buffer = NET_BUFFER;
        return rc;
    }
    rc = socketInitializeDefault();
    lrc("socketInitialize (default buffers)", rc);
    return rc;
}

static bool send_all(int fd, const void *p, size_t n) {
    const u8 *b = p;
    while (n) {
        ssize_t w = send(fd, b, n, 0);
        if (w <= 0) return false;
        b += w;
        n -= (size_t)w;
    }
    return true;
}

static bool recv_all(int fd, void *p, size_t n) {
    u8 *b = p;
    while (n) {
        ssize_t r = recv(fd, b, n, 0);
        if (r <= 0) return false;
        b += r;
        n -= (size_t)r;
    }
    return true;
}

/* Waits for fd to become readable; B cancels. */
static bool wait_readable(int fd, const char *what) {
    for (;;) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int r = poll(&p, 1, 100);
        if (r > 0) return true;
        if (r < 0) {
            lg("poll(%s) errno=%d", what, errno);
            return false;
        }
        if (!appletMainLoop() || (buttons() & HidNpadButton_B)) {
            msg(M_WARN, "cancelled (%s)", what);
            return false;
        }
    }
}

/* Connect with a 10 s limit; B cancels. A connection that is silently
   dropped (PC firewall) would otherwise hang with no way out. */
static int tcp_connect(u32 ip, u16 port) {
    int fd = sb_connect(ip, port, 10000);
    if (fd < 0 && errno == ETIMEDOUT)
        msg(M_ERR, "no answer from %u.%u.%u.%u:%u after 10 s (a firewall on that PC?)",
            ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255, port);
    return fd;
}

/* The connection to this console's own system (sending): no send delay, big buffers. */
static void tune_local(int fd, const char *what) {
    int one = 1, big = (int)NET_BUFFER, v = 0;
    socklen_t len = sizeof(v);
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) < 0) lg("%s: TCP_NODELAY errno %d", what, errno);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
    int snd = 0, rcv = 0;
    len = sizeof(v); if (!getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &v, &len)) snd = v;
    len = sizeof(v); if (!getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &v, &len)) rcv = v;
    lg("%s: send buffer %d, receive buffer %d", what, snd, rcv);
}

static int tcp_listen(u32 ip, u16 port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(ip) };
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(fd, 2) < 0) {
        lg("listen %08x:%u errno=%d", ip, port, errno);
        if (fd >= 0) close(fd);
        return -1;
    }
    return fd;
}

static int tcp_accept(int ls, u32 *peer, const char *what) {
    if (!wait_readable(ls, what)) return -1;
    struct sockaddr_in a;
    socklen_t len = sizeof(a);
    int fd = accept(ls, (struct sockaddr *)&a, &len);
    if (fd >= 0 && peer) *peer = ntohl(a.sin_addr.s_addr);
    return fd;
}

/* ---- relay, offer channel: 32-byte hello (link.c), then the relay answers
   'W' (waiting, repeated) and 'P' (partner connected); after that the
   connection is a plain pipe. The data channel is the link (link.c). */
static u32 room_number(void) { return (u32)strtoul(g_room, NULL, 10); }

static int relay_open(char role, char channel) {
    u32 ip;
    u16 port;
    if (!sb_resolve(g_peer, RELAY_PORT, &ip, &port)) {
        msg(M_ERR, "can't find the relay address '%s'", g_peer);
        return -1;
    }
    int fd = sb_hello_open(g_peer, room_number(), role, channel, 0, 0, 0);
    if (fd < 0) {
        msg(M_ERR, "can't reach the relay %s (errno %d)", g_peer, errno);
        return -1;
    }
    lg("relay %c%c connected, room %u", role, channel, room_number());
    return fd;
}

static bool relay_wait_partner(int fd, const char *what) {
    for (;;) {
        if (!wait_readable(fd, what)) return false;
        char c = 0;
        if (recv(fd, &c, 1, 0) != 1) {
            msg(M_ERR, "the relay closed the connection (%s). Is it ShareBridge 1.0?", what);
            return false;
        }
        if (c == 'P') return true;
        if (c == 'X') {
            msg(M_ERR, "the relay refused (%s): check the room code", what);
            return false;
        }
    }
}

/* ===================================================== the NS requests */

/* RequestReceiveApplication. libnx and libounce send 24 bytes with the
   address at +8; firmware 23 reads storage/port/address/application at
   +0/+2/+4/+8 (16 bytes). Same fix as local-update-tool. */
typedef struct {
    u8 storage_id;
    u8 reserved;
    u16 port;
    u32 address;
    u64 application_id;
} ReceiveIn;
_Static_assert(sizeof(ReceiveIn) == 16, "receive input");

static Result request_receive(AsyncResult *a, u32 address, u16 port, u64 app,
                              const NcmContentMetaKey *keys, s32 count) {
    memset(a, 0, sizeof(*a));
    const ReceiveIn in = { NcmStorageId_Any, 0, port, address, app };
    Service ns = {0};
    Result rc = nsGetApplicationManagerInterface(&ns);
    Handle event = INVALID_HANDLE;
    if (R_SUCCEEDED(rc))
        rc = serviceDispatchIn(&ns, 2010, in,
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_In },
            .buffers = { { keys, (size_t)count * sizeof(*keys) } },
            .out_num_objects = 1, .out_objects = &a->s,
            .out_handle_attrs = { SfOutHandleAttr_HipcCopy }, .out_handles = &event);
    if (R_SUCCEEDED(rc)) eventLoadRemote(&a->event, event, false);
    serviceClose(&ns);
    return rc;
}

/* =================================================================== titles */

typedef struct {
    u64 id;
    u32 base_version;   /* 0 if unknown */
    u32 update_version; /* 0 = no update installed */
    char display[0x10]; /* NACP display version, e.g. "1.2.0" */
    char name[0x100];
    bool named;         /* false: only the ID is known */
    bool installed;     /* the game itself is on this console */
} Title;

static Title g_titles[MAX_TITLES];
static bool g_peer_is_pc; /* 0.5: receiving from relay_server.py --serve */
static int g_title_count;

/* Control data = the NACP (16 KB) followed by the icon. libnx's struct leaves
   128 KB for the icon, but Switch 2 icons (Switch 2 games, and Switch 1 games
   with a Switch 2 update: Pikmin 3's is 180 KB) are bigger, and then the
   request fails: that is why some games showed only their ID. Ask with
   plenty of room. Newer games can also store their names compressed. */
#define CONTROL_SIZE (0x4000 + 0x100000)

/* The NACP, raw: the struct differs between libnx and libounce. */
#define NACP_SIZE 0x4000
#define NACP_ENTRY 0x300            /* name 0x200 + publisher 0x100 */
#define NACP_TITLES_FORMAT 0x3215   /* [21.0.0+] 0: 16 plain entries, 1: 32 entries, deflated */
#define NACP_DISPLAY_VERSION 0x3060

static bool read_nacp(u64 id, u8 *nacp) {
    static u8 *buf;
    if (!buf) buf = malloc(CONTROL_SIZE);
    if (!buf) return false;
    static const NsApplicationControlSource sources[] = {
        NsApplicationControlSource_Storage, NsApplicationControlSource_CacheOnly,
        NsApplicationControlSource_StorageOnly,
    };
    for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
        u64 got = 0;
        Result rc = nsGetApplicationControlData(sources[i], id, (NsApplicationControlData *)buf,
                                                CONTROL_SIZE, &got);
        if (R_SUCCEEDED(rc) && got >= NACP_SIZE) {
            memcpy(nacp, buf, NACP_SIZE);
            return true;
        }
        lg("  %016lX control data (source %d): rc=0x%08x got=%lu", id, (int)sources[i], rc, got);
    }
    if (hosversionAtLeast(19, 0, 0)) { /* the small-icon variant */
        u64 got = 0;
        u32 unk = 0;
        Result rc = nsGetApplicationControlData2(NsApplicationControlSource_Storage, id,
                                                 (NsApplicationControlData *)buf, CONTROL_SIZE, 1, 0,
                                                 &got, &unk);
        if (R_SUCCEEDED(rc) && got >= NACP_SIZE) {
            memcpy(nacp, buf, NACP_SIZE);
            return true;
        }
        lg("  %016lX control data 2: rc=0x%08x got=%lu", id, rc, got);
    }
    return false;
}

/* NACP name slot for the console's language (same order on both consoles). */
static int nacp_language_slot(void) {
    static int slot = -1;
    if (slot >= 0) return slot;
    slot = 0;
    u64 code = 0;
    SetLanguage lang;
    if (R_SUCCEEDED(setInitialize())) {
        if (R_SUCCEEDED(setGetSystemLanguage(&code)) && R_SUCCEEDED(setMakeLanguage(code, &lang))) {
            static const int map[] = {
                [SetLanguage_JA] = 2, [SetLanguage_ENUS] = 0, [SetLanguage_FR] = 3,
                [SetLanguage_DE] = 4, [SetLanguage_IT] = 7, [SetLanguage_ES] = 6,
                [SetLanguage_ZHCN] = 14, [SetLanguage_KO] = 12, [SetLanguage_NL] = 8,
                [SetLanguage_PT] = 10, [SetLanguage_RU] = 11, [SetLanguage_ZHTW] = 13,
                [SetLanguage_ENGB] = 1, [SetLanguage_FRCA] = 9, [SetLanguage_ES419] = 5,
                [SetLanguage_ZHHANS] = 14, [SetLanguage_ZHHANT] = 13, [SetLanguage_PTBR] = 15,
            };
            if ((unsigned)lang < sizeof(map) / sizeof(map[0])) slot = map[lang];
        }
        setExit();
    }
    return slot;
}

/* The game's name: the console's language first, then any language it has. */
static bool nacp_name(const u8 *nacp, char *out, size_t n) {
    static u8 entries[32 * NACP_ENTRY];
    const u8 *list = nacp;
    int count = 16;
    if (nacp[NACP_TITLES_FORMAT] == 1) { /* Switch 2 style: deflated, 32 entries */
        u16 size;
        memcpy(&size, nacp, 2);
        z_stream z = {0};
        z.next_in = (Bytef *)(nacp + 2);
        z.avail_in = size <= 0x2FFE ? size : 0x2FFE;
        z.next_out = entries;
        z.avail_out = sizeof(entries);
        int r = inflateInit2(&z, -15);
        if (r == Z_OK) {
            r = inflate(&z, Z_FINISH);
            inflateEnd(&z);
        }
        if (r != Z_STREAM_END && z.total_out < NACP_ENTRY) {
            lg("  titles inflate failed (%d)", r);
            return false;
        }
        list = entries;
        count = (int)(z.total_out / NACP_ENTRY);
    }
    int want = nacp_language_slot();
    const char *pick = NULL;
    if (want < count && list[want * NACP_ENTRY]) pick = (const char *)list + want * NACP_ENTRY;
    for (int i = 0; i < count && !pick; i++)
        if (list[i * NACP_ENTRY]) pick = (const char *)list + i * NACP_ENTRY;
    if (!pick) return false;
    snprintf(out, n, "%.*s", 0x200, pick);
    return true;
}

static void title_info(Title *t) {
    snprintf(t->name, sizeof(t->name), "%016lX", t->id);
    t->display[0] = 0;
    t->named = false;
    static u8 nacp[NACP_SIZE];
    if (!read_nacp(t->id, nacp)) return;
    t->named = nacp_name(nacp, t->name, sizeof(t->name));
    if (!t->named) lg("  %016lX: no name in its control data", t->id);
    snprintf(t->display, sizeof(t->display), "%.15s", (const char *)nacp + NACP_DISPLAY_VERSION);
}

static void title_versions(Title *t) {
    NsApplicationContentMetaStatus st[32];
    s32 c = 0;
    t->base_version = t->update_version = 0;
    t->installed = false;
    if (R_FAILED(nsListApplicationContentMetaStatus(t->id, 0, st, 32, &c))) return;
    for (s32 j = 0; j < c; j++) {
        if (st[j].storageID == NcmStorageId_None) continue;
        if (st[j].meta_type == NcmContentMetaType_Application) t->installed = true;
        if (st[j].meta_type == NcmContentMetaType_Patch && st[j].version > t->update_version)
            t->update_version = st[j].version;
        if (st[j].meta_type == NcmContentMetaType_Application && st[j].version > t->base_version)
            t->base_version = st[j].version;
    }
}

/* Games with an update first (those are the ones that can be sent), then by name. */
static int cmp_title(const void *a, const void *b) {
    const Title *x = a, *y = b;
    if (!x->update_version != !y->update_version) return x->update_version ? -1 : 1;
    if (x->named != y->named) return x->named ? -1 : 1;
    return strcasecmp(x->name, y->name);
}

static bool is_on_gamecard(u64 id) {
    Result rc = nsEnsureGameCardAccess();
    if (R_FAILED(rc)) return false;
    u64 card_ids[16] = {0};
    s32 n = 0;
    rc = nsListApplicationIdOnGameCard(card_ids, 16, &n);
    if (R_FAILED(rc) || n <= 0) return false;
    if (n > 16) n = 16;
    for (s32 i = 0; i < n; i++) {
        if (card_ids[i] == id) {
            lg("%016lX: found on inserted gamecard", id);
            return true;
        }
    }
    return false;
}

/* The system knows the game: installed, or played from a cartridge (a cartridge
   game has an application record but nothing installed, until its update), or
   currently inserted in the gamecard slot. */
static bool has_record(u64 id) {
    static NsApplicationRecord recs[MAX_TITLES];
    s32 n = 0;
    Result rc = nsListApplicationRecord(recs, MAX_TITLES, 0, &n);
    for (s32 i = 0; R_SUCCEEDED(rc) && i < n; i++)
        if (recs[i].application_id == id) {
            lg("%016lX: application record found (cartridge or installed)", id);
            return true;
        }
    if (is_on_gamecard(id)) return true;
    lg("%016lX: no application record (rc=0x%08x, %d records)", id, rc, n);
    return false;
}

static void list_titles(const char *screen) {
    header(screen);
    msg(M_STEP, "Reading the installed games ...");
    static NsApplicationRecord recs[MAX_TITLES];
    s32 n = 0;
    Result rc = nsListApplicationRecord(recs, MAX_TITLES, 0, &n);
    lrc("ListApplicationRecord", rc);
    lg("records: %d", n);
    g_title_count = 0;
    for (s32 i = 0; i < n && g_title_count < MAX_TITLES; i++) {
        Title *t = &g_titles[g_title_count++];
        t->id = recs[i].application_id;
        title_info(t);
        title_versions(t);
        lg("  %016lX base=%u update=%u display=%s %s", t->id, t->base_version,
           t->update_version, t->display, t->name);
    }
    qsort(g_titles, g_title_count, sizeof(Title), cmp_title);
}

static int choose_title(const char *screen, const char *action_hint, bool require_update) {
    int sel = 0;
    const int rows = 30;
    int sendable = 0;
    for (int i = 0; i < g_title_count; i++) sendable += g_titles[i].update_version != 0;
    for (;;) {
        header(screen);
        printf("  " C_GRAY "  %-62s %10s" C_RESET "\n", "GAME", "UPDATE");
        rule();
        int first = sel - rows / 2;
        if (first > g_title_count - rows) first = g_title_count - rows;
        if (first < 0) first = 0;
        for (int i = first; i < first + rows; i++) {
            if (i >= g_title_count) {
                printf("\n");
                continue;
            }
            const Title *t = &g_titles[i];
            char v[16] = "none";
            if (t->update_version) snprintf(v, sizeof(v), "%s", t->display[0] ? t->display : "?");
            if (i == sel)
                printf("  " C_SELECT "> %-62.62s %10s " C_RESET "\n", t->name, v);
            else
                printf("    %s%-62.62s %10s" C_RESET "\n", (t->update_version || !require_update) ? C_WHITE : C_GRAY, t->name, v);
        }
        rule();
        const Title *t = &g_titles[sel];
        printf("  " C_WHITE "%.76s" C_RESET "\n", t->name);
        if (t->update_version) {
            char v[40];
            version_text(v, t->update_version);
            printf("  " C_GRAY "%016lX" C_RESET "   update %s  " C_GRAY "%s" C_RESET "\n", t->id, t->display, v);
        } else if (require_update) {
            printf("  " C_GRAY "%016lX" C_RESET "   " C_YELLOW "no update installed: nothing to send" C_RESET "\n", t->id);
        } else {
            printf("  " C_GRAY "%016lX" C_RESET "   " C_GRAY "no update installed (will still reset launch version)" C_RESET "\n", t->id);
        }
        printf("\n  ");
        char bar[128];
        snprintf(bar, sizeof(bar), "%s   (B) back   Up/Down move   (L)/(R) page", action_hint);
        keys(bar);
        printf(C_GRAY "   %d of %d" C_RESET "\n", sel + 1, g_title_count);
        printf("  " C_GRAY "%d game(s) have an update installed; they are listed first." C_RESET "\n", sendable);
        consoleUpdate(NULL);
        for (;;) {
            if (!appletMainLoop()) return -1;
            u64 k = buttons();
            if (k & HidNpadButton_Down) { if (sel + 1 < g_title_count) sel++; break; }
            if (k & HidNpadButton_Up) { if (sel > 0) sel--; break; }
            if (k & HidNpadButton_R) { sel = sel + rows < g_title_count ? sel + rows : g_title_count - 1; break; }
            if (k & HidNpadButton_L) { sel = sel > rows ? sel - rows : 0; break; }
            if ((k & HidNpadButton_A) && (!require_update || g_titles[sel].update_version)) return sel;
            if (k & HidNpadButton_B) return -1;
            svcSleepThread(16000000);
        }
    }
}

/* ====================================================== offer (handshake) */

/* Offer flags (0.4; 0.3 sends these bytes as zero padding). */
#define OFFER_MARK_CHECKED 1 /* the sender looked for the Switch 2 mark below */
#define OFFER_MARKED 2       /* ...and found it */
#define OFFER_FROM_PC 4      /* 0.5: a PC sends an update file (relay_server.py --serve);
                                it has no system-signed share records */

typedef struct {
    char magic[4]; /* "SBR3" (unchanged in 0.4, so 0.3 consoles still pair) */
    u8 platform;   /* 0.4: sender is 1 = Switch 1, 2 = Switch 2 (0 = a 0.3 sender, unknown) */
    u8 flags;      /* 0.4: OFFER_* */
    u8 reserved[2];
    u64 token;     /* names this transfer at the relay, so a dropped link can resume */
    u64 application_id;
    u32 update_version;
    u32 key_count;
    u32 record_count;
    char display[0x10];
    char name[0x100];
    NcmContentMetaKey keys[MAX_KEYS];
    NsApplicationDeliveryInfo records[MAX_RECORDS];
} Offer;
_Static_assert(offsetof(Offer, token) == 8, "offer layout must stay as in 0.3");

static const char *platform_name(u8 p) { return p == 1 ? "Switch 1" : p == 2 ? "Switch 2" : "unknown"; }

/* Games that also exist as a separate Switch 2 version (a Switch 2 Edition or
   a Switch 2 build of the update) carry ProperProgramExists, bit 3 of their
   content meta attributes (firmware 20.0.0+). The share info that ns builds
   from it makes a Switch 2 refuse updates for these games from a Switch 1
   (error 2211-0520; switchbrew ns cmd 2019, match-version-unlocker). There
   is no list of games in the firmware: this flag is the whole rule.
   true when some installed part of the game has it; *checked = could look. */
#define ATTRIBUTE_PROPER_PROGRAM_EXISTS 0x08

static bool has_switch2_mark(u64 app, bool *checked) {
    *checked = false;
    NsApplicationContentMetaStatus st[32];
    s32 c = 0;
    if (R_FAILED(nsListApplicationContentMetaStatus(app, 0, st, 32, &c))) return false;
    Result rc = ncmInitialize();
    lrc("ncmInitialize", rc);
    if (R_FAILED(rc)) return false;
    bool marked = false;
    for (s32 i = 0; i < c; i++) {
        if (st[i].storageID == NcmStorageId_None) continue;
        NcmContentMetaDatabase db;
        rc = ncmOpenContentMetaDatabase(&db, (NcmStorageId)st[i].storageID);
        if (R_FAILED(rc)) {
            lg("  open meta database %u: rc=0x%08x", st[i].storageID, rc);
            continue;
        }
        NcmContentMetaKey key = { .id = st[i].application_id, .version = st[i].version,
                                  .type = st[i].meta_type, .install_type = NcmContentInstallType_Full };
        u8 attr = 0;
        rc = ncmContentMetaDatabaseGetAttributes(&db, &key, &attr);
        lg("  meta %016lX v%u type 0x%02x storage %u: attributes 0x%02x (rc=0x%08x)", key.id,
           key.version, key.type, st[i].storageID, attr, rc);
        if (R_SUCCEEDED(rc)) {
            *checked = true;
            if (attr & ATTRIBUTE_PROPER_PROGRAM_EXISTS) marked = true;
        }
        ncmContentMetaDatabaseClose(&db);
    }
    ncmExit();
    return marked;
}

/* 0.6: the update's file list, sent after 'G' on the offer channel. A PC that
   saves the update (relay_server.py --dump) can't read a Switch 2 update's
   metadata (its NHR0 format needs keys nobody has), and without prod.keys it
   can't read a Switch 1 one either; this console's content database has the
   list in the clear. Receiving consoles never read the offer channel past 'G'
   and older relays drain it, so 0.3-0.5 peers simply ignore the list. */
#define FILE_LIST_MAX 64
#define FILE_LIST_NOT_FOUND 1 /* status: a meta key isn't installed here */
#define FILE_LIST_TOO_LONG 2  /* status: more than FILE_LIST_MAX files */

typedef struct {
    u8 content_id[16];
    u8 rights_id[16]; /* all zero: none (or rights_known == 0) */
    u64 size;
    u8 type;          /* NcmContentType */
    u8 key_index;     /* the offer.keys entry it belongs to */
    u8 id_offset;
    u8 rights_known;  /* 1: ncm answered for rights_id */
    u8 reserved[4];
} FileEntry;
_Static_assert(sizeof(FileEntry) == 48, "file list entry layout");

typedef struct {
    char magic[4];    /* "SBCL" */
    u32 count;
    u32 status;       /* 0 = complete; FILE_LIST_* or the ns/ncm result that stopped it */
    u32 reserved;
    FileEntry files[FILE_LIST_MAX];
} FileList;
#define FILE_LIST_HEAD 16

static void build_file_list(u64 app, const NcmContentMetaKey *keys, s32 nkeys, FileList *fl) {
    memset(fl, 0, sizeof(*fl));
    memcpy(fl->magic, "SBCL", 4);
    static NsApplicationContentMetaStatus st[32];
    s32 c = 0;
    Result rc = nsListApplicationContentMetaStatus(app, 0, st, 32, &c);
    lrc("file list: ListApplicationContentMetaStatus", rc);
    if (R_FAILED(rc)) {
        fl->status = rc;
        return;
    }
    rc = ncmInitialize();
    lrc("file list: ncmInitialize", rc);
    if (R_FAILED(rc)) {
        fl->status = rc;
        return;
    }
    for (s32 k = 0; k < nkeys && !fl->status; k++) {
        const NcmContentMetaKey *key = &keys[k];
        s32 i = 0;
        while (i < c && !(st[i].application_id == key->id && st[i].version == key->version &&
                          st[i].meta_type == key->type && st[i].storageID != NcmStorageId_None))
            i++;
        if (i == c) {
            lg("file list: meta %016lX v%u type 0x%02x not installed here", key->id, key->version, key->type);
            fl->status = FILE_LIST_NOT_FOUND;
            break;
        }
        NcmStorageId storage = (NcmStorageId)st[i].storageID;
        NcmContentMetaDatabase db;
        NcmContentStorage cs;
        rc = ncmOpenContentMetaDatabase(&db, storage);
        lrc("file list: open meta database", rc);
        if (R_FAILED(rc)) {
            fl->status = rc;
            break;
        }
        rc = ncmOpenContentStorage(&cs, storage);
        lrc("file list: open content storage", rc);
        if (R_FAILED(rc)) {
            ncmContentMetaDatabaseClose(&db);
            fl->status = rc;
            break;
        }
        for (s32 start = 0;;) {
            NcmContentInfo info[16];
            s32 got = 0;
            rc = ncmContentMetaDatabaseListContentInfo(&db, &got, info, 16, key, start);
            if (R_FAILED(rc)) {
                lrc("file list: ListContentInfo", rc);
                fl->status = rc;
                break;
            }
            for (s32 j = 0; j < got; j++) {
                if (fl->count == FILE_LIST_MAX) {
                    fl->status = FILE_LIST_TOO_LONG;
                    break;
                }
                FileEntry *e = &fl->files[fl->count++];
                memcpy(e->content_id, info[j].content_id.c, 16);
                ncmContentInfoSizeToU64(&info[j], &e->size);
                e->type = info[j].content_type;
                e->key_index = (u8)k;
                e->id_offset = info[j].id_offset;
                NcmRightsId rid;
                memset(&rid, 0, sizeof(rid));
                Result rr = ncmContentStorageGetRightsIdFromContentId(&cs, &rid, &info[j].content_id,
                                                                      FsContentAttributes_All);
                if (R_FAILED(rr)) /* firmwares that want the plain attribute */
                    rr = ncmContentStorageGetRightsIdFromContentId(&cs, &rid, &info[j].content_id,
                                                                   FsContentAttributes_None);
                if (R_SUCCEEDED(rr)) {
                    memcpy(e->rights_id, rid.rights_id.c, 16);
                    e->rights_known = 1;
                }
                char idt[33], rt[33];
                for (int b = 0; b < 16; b++) {
                    snprintf(idt + b * 2, 3, "%02x", e->content_id[b]);
                    snprintf(rt + b * 2, 3, "%02x", e->rights_id[b]);
                }
                lg("file list: %s type %u size %lu rights %s (rc=0x%08x)", idt, e->type, e->size,
                   e->rights_known ? rt : "?", rr);
            }
            if (fl->status || got < 16) break;
            start += got;
        }
        ncmContentStorageClose(&cs);
        ncmContentMetaDatabaseClose(&db);
    }
    ncmExit();
    lg("file list: %u files, status 0x%08x", fl->count, fl->status);
}

/* Text from the other side, made safe to print: no control characters
   (terminal codes), always terminated. UTF-8 stays as it is. */
static void printable(char *text, size_t size) {
    text[size - 1] = 0;
    for (char *c = text; *c; c++)
        if ((unsigned char)*c < 0x20 || *c == 0x7f) *c = '?';
}

static void game_card(const Offer *o) {
    char v[40];
    version_text(v, o->update_version);
    printf("  " C_GRAY "GAME    " C_RESET C_WHITE "%.68s" C_RESET "\n", o->name);
    printf("  " C_GRAY "UPDATE  " C_RESET "%s  " C_GRAY "%s   %016lX" C_RESET "\n", o->display, v,
           o->application_id);
    rule();
}

static void banner(const char *role, const Offer *o) {
    header(role);
    game_card(o);
    printf("\n");
    consoleUpdate(NULL);
    char v[40];
    version_text(v, o->update_version);
    lg("[%s] %s %016lX update %s %s", role, o->name, o->application_id, o->display, v);
}

/* ======================================== transfer: progress + bridging */

#define RESULT_CANCELLED MAKERESULT(Module_Libnx, 200)
#define RESULT_LINK_FAILED MAKERESULT(Module_Libnx, 201)
#define RESULT_PEER_LEFT MAKERESULT(Module_Libnx, 202)
#define RESULT_SYSTEM_STOPPED MAKERESULT(Module_Libnx, 203)
#define DRAIN_MS 60000
#define DRAW_MS 500

/* ---- keeping the console awake, and noticing a wake-up */

static bool g_woke; /* the console was asleep since this was last cleared */
static AppletHookCookie g_hook;

static void on_applet(AppletHookType hook, void *param) {
    (void)param;
    if (hook == AppletHookType_OnResume) {
        g_woke = true;
        lg("applet: resumed (back from sleep or from the HOME menu)");
    }
}

/* No auto-sleep and no screen dimming while a transfer runs, so the console
   can be left alone. The power button still works (and is handled below). */
static void keep_awake(bool on) {
    Result rc = appletSetMediaPlaybackState(on);
    lrc(on ? "keep awake: media playback on" : "keep awake: media playback off", rc);
    rc = appletSetAutoSleepDisabled(on);
    lrc(on ? "keep awake: auto sleep disabled" : "keep awake: auto sleep allowed", rc);
}

/* Bytes over the last 20 s, for the speed and the time left. */
#define SPEED_SAMPLES 41
typedef struct {
    u64 t[SPEED_SAMPLES], b[SPEED_SAMPLES];
    int n;
} Speed;

static void speed_add(Speed *s, u64 now, u64 bytes) {
    if (s->n && bytes < s->b[s->n - 1]) s->n = 0; /* restarted from 0 */
    if (s->n && now - s->t[s->n - 1] < 500) return;
    if (s->n == SPEED_SAMPLES) {
        memmove(s->t, s->t + 1, sizeof(s->t[0]) * (SPEED_SAMPLES - 1));
        memmove(s->b, s->b + 1, sizeof(s->b[0]) * (SPEED_SAMPLES - 1));
        s->n--;
    }
    s->t[s->n] = now;
    s->b[s->n] = bytes;
    s->n++;
}

/* Bytes per second; < 0 until there are 3 s of samples. */
static double speed_rate(const Speed *s) {
    if (s->n < 2) return -1;
    u64 dt = s->t[s->n - 1] - s->t[0];
    if (dt < 3000) return -1;
    return (double)(s->b[s->n - 1] - s->b[0]) * 1000.0 / (double)dt;
}

/* What one console's system reports. */
typedef struct {
    bool known;        /* any figures at all */
    u64 done, total;   /* total 0 = not known yet */
    Speed speed;
} Progress;

/* Last lines of what happened during the transfer. */
#define EVENTS 6
static char g_events[EVENTS][120];
static int g_event_count;
static u64 g_transfer_start;

static void event(MsgKind kind, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void event(MsgKind kind, const char *fmt, ...) {
    char text[72];
    va_list a;
    va_start(a, fmt);
    vsnprintf(text, sizeof(text), fmt, a);
    va_end(a);
    lg("%s", text);
    static const char *colors[] = { C_RESET, C_CYAN, C_GREEN, C_YELLOW, C_RED };
    u64 s = (sb_now_ms() - g_transfer_start) / 1000;
    if (g_event_count == EVENTS) {
        memmove(g_events[0], g_events[1], sizeof(g_events[0]) * (EVENTS - 1));
        g_event_count--;
    }
    snprintf(g_events[g_event_count++], sizeof(g_events[0]), C_GRAY "%3u:%02u  " C_RESET "%s%s" C_RESET,
             (unsigned)(s / 60), (unsigned)(s % 60), colors[kind], text);
}

static void progress_bar(double fraction) {
    const int width = 64;
    int filled = (int)(fraction * width + 0.5);
    if (filled < 0) filled = 0;
    if (filled > width) filled = width;
    printf("  " C_FILL "%*s" C_TRACK "%*s" C_RESET, filled, "", width - filled, "");
}

/* One console's block: label, bar, percentage, sizes, speed, time left. */
static void draw_progress(const char *label, const Progress *p, bool with_eta, bool finished) {
    printf("\n  " C_CYAN "%s" C_RESET "\n", label);
    if (!p->known) {
        printf("  " C_GRAY "no figures from it yet" C_RESET "\n\n");
        return;
    }
    char done[24], total[24], speed[24] = "-- MB/s", left[64] = "";
    /* the system's count can pass the total a little while it finishes */
    mb_text(done, sizeof(done), p->total && p->done > p->total ? p->total : p->done);
    double rate = speed_rate(&p->speed);
    if (rate >= 0) snprintf(speed, sizeof(speed), "%.2f MB/s", rate / 1e6);
    if (p->total) {
        double f = (double)p->done / (double)p->total;
        if (f > 1 || finished) f = 1;
        mb_text(total, sizeof(total), p->total);
        progress_bar(f);
        printf("  " C_WHITE "%5.1f%%" C_RESET "\n", f * 100.0);
        if (with_eta) {
            if (finished || p->done >= p->total) snprintf(left, sizeof(left), C_GREEN "done" C_RESET);
            else if (rate > 0) {
                char d[24];
                duration_text(d, sizeof(d), (u64)((double)(p->total - p->done) / rate) + 1);
                snprintf(left, sizeof(left), C_WHITE "about %s left" C_RESET, d);
            } else snprintf(left, sizeof(left), C_GRAY "estimating ..." C_RESET);
        }
        printf("  %s of %s     %s     %s\n", done, total, speed, left);
    } else {
        printf("  " C_GRAY "size not known yet" C_RESET "\n");
        printf("  %s so far     %s\n", done, speed);
    }
}

typedef struct {
    const Offer *offer;
    bool sending;
    SbLink *link;
    Progress mine, peer;
    const char *link_text;
    bool finishing;
} TransferView;

static void draw_transfer(const TransferView *v, bool footer) {
    header(v->sending ? "SENDING" : "RECEIVING");
    game_card(v->offer);
    if (v->link) printf("  " C_GRAY "via relay %s, room %s" C_RESET "\n", g_peer, g_room);
    else printf("  " C_GRAY "direct, same network" C_RESET "\n");

    /* The time left comes from the receiving console: what has arrived. On
       the sender, its own figures run ahead by what is still on the way. */
    bool peer_eta = v->sending && v->peer.known && v->peer.total;
    draw_progress(v->sending ? "THIS CONSOLE  sent" : "THIS CONSOLE  received", &v->mine,
                  !peer_eta, v->finishing);
    if (v->link)
        draw_progress(v->sending ? "OTHER CONSOLE  received" : g_peer_is_pc ? "THE PC  sent"
                                                                             : "OTHER CONSOLE  sent", &v->peer,
                      peer_eta, false);

    char el[24];
    duration_text(el, sizeof(el), (sb_now_ms() - g_transfer_start) / 1000);
    printf("\n  " C_GRAY "CONNECTION  " C_RESET "%s\n", v->link_text ? v->link_text : "");
    printf("  " C_GRAY "ELAPSED     " C_RESET "%s\n\n", el);
    rule();
    for (int i = 0; i < EVENTS; i++) printf("  %s\n", i < g_event_count ? g_events[i] : "");
    rule();
    if (footer) {
        printf("  ");
        if (v->link && v->link->fd < 0) keys("(B) cancel    (R) type a new relay address");
        else if (v->finishing) printf(C_GRAY "finishing with the relay ..." C_RESET);
        else keys("(B) cancel");
        printf("\n");
    }
    consoleUpdate(NULL);
}

static void link_text(const SbLink *l, u64 now, char *buf, size_t n) {
    if (!l) snprintf(buf, n, C_GREEN "direct" C_RESET);
    else if (l->fd < 0)
        snprintf(buf, n, C_YELLOW "RECONNECTING  %llu s, try %u" C_RESET,
                 (unsigned long long)((now - l->down_since_ms) / 1000), l->attempts);
    else if (l->peer == SB_PEER_DOWN) snprintf(buf, n, C_YELLOW "relay OK, other console away" C_RESET);
    else if (l->peer == SB_PEER_LEFT) snprintf(buf, n, C_RED "relay OK, other console LEFT" C_RESET);
    else snprintf(buf, n, C_GREEN "relay OK" C_RESET);
}

/* Stops the system's transfer task (the caller closes it). */
static void end_task(AsyncResult *a) {
    asyncResultCancel(a);
    asyncResultWait(a, 10000000000ULL);
}

/* Runs until the system reports the result. With a relay link it then keeps
   the link going until everything this console's system sent, and its end,
   is safe at the relay: the other console may still need it to finish.

   A console that sleeps makes its system drop the transfer for good: that
   ends it here (and the relay tells the other console to stop). */
static Result run_transfer(AsyncResult *a, const Offer *offer, bool sending, SbLink *link) {
    static TransferView v;
    memset(&v, 0, sizeof(v));
    v.offer = offer;
    v.sending = sending;
    v.link = link;
    g_event_count = 0;
    g_transfer_start = sb_now_ms();
    g_woke = false;
    event(M_STEP, sending ? "sending" : "receiving");

    u64 app = offer->application_id;
    u64 last_draw = 0, last_log = sb_now_ms(), done_at = 0;
    bool done = false, progress_failed = false, woke = false;
    Result result = 0;
    SbLinkState shown = SB_LINK_UP;
    SbPeerState peer_shown = SB_PEER_UNKNOWN;
    static char ltext[96];
    for (;;) {
        if (g_woke) {
            g_woke = false;
            woke = true;
            event(M_WARN, "this console was asleep or in the HOME menu");
        }
        if (link) {
            SbLinkState st = sb_link_pump(link, 20);
            if (link->addr_changed) {
                link->addr_changed = false;
                snprintf(g_peer, sizeof(g_peer), "%s", link->addr);
                save_config();
                event(M_STEP, "moved to the relay's new address (saved)");
            }
            if (st == SB_LINK_FATAL) {
                event(M_ERR, "relay link failed: %s", link->error);
                draw_transfer(&v, false);
                if (!done) end_task(a);
                return done ? result : RESULT_LINK_FAILED;
            }
            if (st != shown) {
                shown = st;
                if (st == SB_LINK_UP) event(M_OK, "relay connection is back, carrying on");
                else event(M_WARN, "lost the relay connection; reconnecting (only a pause)");
            }
            if (link->peer != peer_shown) {
                peer_shown = link->peer;
                if (peer_shown == SB_PEER_DOWN) event(M_WARN, "the other side is away; waiting for it");
                else if (peer_shown == SB_PEER_LEFT) event(M_ERR, "the other side stopped the transfer");
                else if (peer_shown == SB_PEER_UP) event(M_OK, "the other side is connected");
                else if (peer_shown == SB_PEER_DONE) event(M_OK, "the other side has finished");
            }
            if (!done && link->peer == SB_PEER_LEFT) { /* it won't come back: stop here too */
                draw_transfer(&v, false);
                end_task(a);
                return RESULT_PEER_LEFT;
            }
        } else {
            svcSleepThread(50000000);
        }
        u64 now = sb_now_ms();
        if (!done) {
            Result rc = asyncResultWait(a, 0);
            if (R_SUCCEEDED(rc)) {
                result = asyncResultGet(a);
                lrc("transfer result", result);
                if (R_FAILED(result)) {
                    if (woke) event(M_ERR, "the transfer stopped while this console was asleep");
                    else event(M_ERR, "the system reports an error (0x%08x)", result);
                    draw_transfer(&v, false);
                    return result;
                }
                event(M_OK, "this console's system has finished");
                if (!link || link->local < 0) { /* nothing of ours to pass on */
                    v.finishing = true;
                    draw_transfer(&v, false);
                    return result;
                }
                sb_link_allow_fin(link); /* now its end can be passed on */
                done = true;
                done_at = now;
                v.finishing = true;
                lg("finishing: passing the last bytes on to the relay");
            } else if (rc != KERNELRESULT(TimedOut)) {
                lrc("asyncResultWait", rc);
                end_task(a);
                return rc;
            } else if (link && link->local_end_ms) {
                /* Its connection ended but no result yet: a broken connection
                   (the console slept) gets 15 s, a normal-looking end 2 minutes. */
                u64 limit = link->local_error ? 15000 : 120000;
                if (now - link->local_end_ms > limit) {
                    lg("the system's connection ended %llu ms ago without a result",
                       (unsigned long long)(now - link->local_end_ms));
                    event(M_ERR, woke ? "the transfer stopped while this console was asleep"
                                      : "this console's system stopped the transfer");
                    draw_transfer(&v, false);
                    end_task(a);
                    return RESULT_SYSTEM_STOPPED;
                }
            }
        }
        if (done) {
            if (sb_link_drained(link)) {
                lg("finished: the relay has everything (%llu ms)", (unsigned long long)(now - done_at));
                draw_transfer(&v, false);
                return result;
            }
            if (now - done_at > DRAIN_MS) {
                lg("finished without the relay confirming the end (after %d ms)", DRAIN_MS);
                draw_transfer(&v, false);
                return result;
            }
        }
        if (now - last_draw >= DRAW_MS) {
            last_draw = now;
            if (!done) {
                NsSystemUpdateProgress p = {0};
                Result prc = sending ? nsGetSendApplicationProgress(app, &p)
                                     : nsGetReceiveApplicationProgress(app, &p);
                if (R_SUCCEEDED(prc)) {
                    v.mine.known = true;
                    v.mine.done = p.current_size > 0 ? (u64)p.current_size : 0;
                    v.mine.total = p.total_size > 0 ? (u64)p.total_size : 0;
                } else {
                    if (!progress_failed) lrc("progress", prc);
                    progress_failed = true;
                    if (link && link->local >= 0) { /* at least the bytes that went through this app */
                        v.mine.known = true;
                        v.mine.done = sending ? link->total_up : link->total_down;
                    }
                }
                speed_add(&v.mine.speed, now, v.mine.done);
                if (link) sb_link_set_progress(link, v.mine.done, v.mine.total);
            }
            if (link && link->peer_prog_ms) {
                v.peer.known = true;
                v.peer.done = link->peer_done;
                v.peer.total = link->peer_total;
                speed_add(&v.peer.speed, now, v.peer.done);
            }
            link_text(link, now, ltext, sizeof(ltext));
            v.link_text = ltext;
            draw_transfer(&v, true);
            if (now - last_log >= 10000) {
                last_log = now;
                lg("progress: here %llu/%llu, other side %llu/%llu",
                   (unsigned long long)v.mine.done, (unsigned long long)v.mine.total,
                   (unsigned long long)v.peer.done, (unsigned long long)v.peer.total);
            }
        }
        u64 k = keys_down();
        if (!appletMainLoop() || (k & HidNpadButton_B)) {
            if (done) {
                return result;
            }
            event(M_WARN, "cancelled with B");
            draw_transfer(&v, false);
            end_task(a);
            return RESULT_CANCELLED;
        }
        if (link && link->fd < 0 && (k & HidNpadButton_R)) {
            if (keyboard("Relay address", "the new address the relay printed, host:port", g_peer,
                         sizeof(g_peer), false)) {
                sb_link_set_addr(link, g_peer);
                event(M_STEP, "trying %s", g_peer);
            }
        }
    }
}

static void result_line(const char *what, Result rc) {
    if (R_SUCCEEDED(rc)) msg(M_OK, "%s: OK", what);
    else if (rc == RESULT_CANCELLED) msg(M_WARN, "%s: cancelled", what);
    else if (rc == RESULT_PEER_LEFT) msg(M_ERR, "%s: stopped, the other side stopped the transfer", what);
    else if (rc == RESULT_SYSTEM_STOPPED) msg(M_ERR, "%s: stopped, this console's system ended the transfer", what);
    else msg(M_ERR, "%s: FAILED  (rc=0x%08x, %04u-%04u)", what, rc, 2000 + R_MODULE(rc), R_DESCRIPTION(rc));
}

static void link_screen_status(const char *text) { msg(M_STEP, "%s", text); }

/* Pairs the data channel at the relay; NULL when cancelled. */
static SbLink *open_link(char role, u64 token) {
    static SbLink link;
    if (!sb_link_init(&link, role, room_number(), token, g_peer)) {
        msg(M_ERR, "not enough memory for the transfer buffers");
        return NULL;
    }
    msg(M_STEP, "connecting the transfer through the relay ...   (B) cancel");
    if (!sb_link_pair(&link, link_screen_status)) {
        if (link.fatal) msg(M_ERR, "%s", link.error);
        sb_link_close(&link, false, 0);
        sb_link_free(&link);
        return NULL;
    }
    return &link;
}

static void close_link(SbLink *link, bool bye, Result rc) {
    if (!link) return;
    sb_link_close(link, bye, R_SUCCEEDED(rc) ? SB_BYE_OK : SB_BYE_FAILED);
    lg("link closed: from this console %llu bytes, to it %llu, reconnects %u, moves %u",
       (unsigned long long)link->total_up, (unsigned long long)link->total_down,
       link->reconnects, link->moves);
    sb_link_free(link);
}

/* ================================================================== SEND */

static void do_send(void) {
    list_titles("SEND");
    if (!g_title_count) {
        msg(M_ERR, "No installed games found (see the log).");
        return;
    }
    int sel = choose_title("SEND: choose a game", "(A) send this update", true);
    if (sel < 0) return;
    const Title *t = &g_titles[sel];

    static Offer offer;
    memset(&offer, 0, sizeof(offer));
    memcpy(offer.magic, "SBR3", 4);
    offer.platform = PLATFORM_ID;
    bool checked = false;
    if (has_switch2_mark(t->id, &checked)) offer.flags |= OFFER_MARKED;
    if (checked) offer.flags |= OFFER_MARK_CHECKED;
    offer.token = randomGet64() | 1; /* never 0 */
    offer.application_id = t->id;
    offer.update_version = t->update_version;
    snprintf(offer.name, sizeof(offer.name), "%s", t->name);
    snprintf(offer.display, sizeof(offer.display), "%s", t->display);
    banner("SEND", &offer);

    /* ns only hands out share info and accepts share requests while its
       background request server is stopped (else 2016-0892). */
    NsRequestServerStopper stopper;
    Result src = nsGetRequestServerStopper(&stopper);
    lrc("GetRequestServerStopper", src);
    bool stopper_ok = R_SUCCEEDED(src);
    int info = -1;

    s32 nrec = 0;
    Result rc = nsGetApplicationDeliveryInfo(offer.records, MAX_RECORDS, t->id, 2, &nrec);
    lrc("GetApplicationDeliveryInfo", rc);
    if (R_FAILED(rc) || nrec <= 0) {
        result_line("read the update's share info", rc);
        goto done;
    }
    offer.record_count = (u32)nrec;
    s32 nkeys = 0;
    rc = nsListContentMetaKeyToDeliverApplication(offer.keys, MAX_KEYS, 0, offer.records, nrec, &nkeys);
    lrc("ListContentMetaKeyToDeliverApplication", rc);
    if (R_FAILED(rc) || nkeys <= 0) {
        result_line("list what to send", rc);
        goto done;
    }
    offer.key_count = (u32)nkeys;
    for (s32 i = 0; i < nkeys; i++)
        lg("key %d: id=%016lX version=%u type=0x%02x", i, offer.keys[i].id, offer.keys[i].version,
           offer.keys[i].type);
    static FileList files;
    build_file_list(t->id, offer.keys, nkeys, &files);

    u32 me = local_ip();
    char metext[20];
    ip_text(metext, me);
    u32 receiver = 0;
    if (g_mode == MODE_DIRECT) {
        int ls = tcp_listen(0, INFO_PORT);
        if (ls < 0) {
            msg(M_ERR, "can't listen on port %d (errno %d)", INFO_PORT, errno);
            goto done;
        }
        msg(M_STEP, "DIRECT. On the receiver, enter this console's IP:  " C_WHITE "%s" C_RESET, metext);
        msg(M_STEP, "waiting for the receiver ...   (B) cancel");
        info = tcp_accept(ls, &receiver, "waiting for the receiver");
        close(ls);
    } else {
        msg(M_STEP, "RELAY %s, room " C_WHITE "%s" C_RESET, g_peer, g_room);
        msg(M_STEP, "waiting for the receiver ...   (B) cancel");
        info = relay_open('S', 'I');
        if (info >= 0 && !relay_wait_partner(info, "waiting for the receiver")) {
            close(info);
            info = -1;
        }
    }
    if (info < 0) goto done;
    msg(M_OK, "receiver connected");

    char ready = 0;
    if (!send_all(info, &offer, sizeof(offer))) {
        msg(M_ERR, "lost the receiver");
        goto done;
    }
    msg(M_STEP, "waiting for the receiver to confirm ...");
    if (!wait_readable(info, "receiver confirmation") || !recv_all(info, &ready, 1) || ready != 'R') {
        msg(M_WARN, "the receiver cancelled");
        goto done;
    }

    /* DIRECT: the receiver's system connects straight to ours, from the IP
       we accepted. RELAY: this app connects to our own system, from our own
       IP, and pipes that connection to the relay. */
    u32 client = g_mode == MODE_DIRECT ? receiver : me;
    char ctext[20];
    ip_text(ctext, client);
    lg("send: client address %s", ctext);

    AsyncResult a;
    rc = nsRequestSendApplication(&a, client, CONTENT_PORT, t->id, offer.keys, nkeys);
    lrc("RequestSendApplication", rc);
    char go = R_SUCCEEDED(rc) ? 'G' : 'X';
    send_all(info, &go, 1);
    if (R_FAILED(rc)) {
        result_line("system send request", rc);
        goto done;
    }
    /* 0.6: the file list, for a PC that saves the update (consoles ignore it) */
    send_all(info, &files, FILE_LIST_HEAD + files.count * sizeof(FileEntry));
    SbLink *link = NULL;
    if (g_mode == MODE_RELAY) {
        link = open_link('S', offer.token);
        if (!link) {
            asyncResultClose(&a);
            goto done;
        }
        int local = -1;
        for (int i = 0; i < 50 && local < 0; i++) {
            local = tcp_connect(me, CONTENT_PORT);
            if (local < 0) svcSleepThread(100000000);
        }
        if (local < 0) {
            msg(M_ERR, "couldn't reach this console's own transfer service (errno %d)", errno);
            close_link(link, true, RESULT_CANCELLED);
            asyncResultClose(&a);
            goto done;
        }
        tune_local(local, "system connection");
        sb_link_attach_local(link, local);
    }
    rc = run_transfer(&a, &offer, true, link);
    result_line("send", rc);
    close_link(link, true, rc);
    asyncResultClose(&a);
    if (R_SUCCEEDED(rc)) {
        msg(M_OK, C_GREEN "Sent. The other side installs or saves it now." C_RESET);
        support_note();
    } else {
        msg(M_WARN, "To try again: restart this console first (a stopped transfer can keep");
        msg(M_PLAIN, "the system's only transfer slot busy until a restart).");
    }
done:
    if (stopper_ok) nsRequestServerStopperClose(&stopper);
    if (info >= 0) close(info);
}

/* =============================================================== RECEIVE */

static void do_receive(void) {
    header("RECEIVE");
    if (!g_peer[0]) {
        msg(M_WARN, "Set the %s first (main screen, (R)).",
            g_mode == MODE_DIRECT ? "sender's IP" : "relay address");
        return;
    }
    int info = -1;
    u32 sender = 0;
    u16 port = INFO_PORT;
    if (g_mode == MODE_DIRECT) {
        if (!sb_resolve(g_peer, INFO_PORT, &sender, &port)) {
            msg(M_ERR, "Can't understand the address '%s'", g_peer);
            return;
        }
        msg(M_STEP, "DIRECT: connecting to the sender %s ...", g_peer);
        info = tcp_connect(sender, port);
        if (info < 0) msg(M_ERR, "can't connect (errno %d). Is the sender waiting?", errno);
    } else {
        msg(M_STEP, "RELAY %s, room " C_WHITE "%s" C_RESET, g_peer, g_room);
        msg(M_STEP, "waiting for the sender ...   (B) cancel");
        info = relay_open('R', 'I');
        if (info >= 0 && !relay_wait_partner(info, "waiting for the sender")) {
            close(info);
            info = -1;
        }
    }
    if (info < 0) return;
    if (!wait_readable(info, "the sender's offer")) {
        close(info);
        return;
    }
    static Offer offer;
    bool ok_offer = recv_all(info, &offer, sizeof(offer));
    bool from_pc = ok_offer && (offer.flags & OFFER_FROM_PC);
    if (!ok_offer || memcmp(offer.magic, "SBR3", 4) ||
        offer.key_count == 0 || offer.key_count > MAX_KEYS ||
        (offer.record_count == 0 && !from_pc) || offer.record_count > MAX_RECORDS) {
        msg(M_ERR, "bad or missing offer (is the other side on ShareBridge 1.0?)");
        close(info);
        return;
    }
    g_peer_is_pc = from_pc;
    printable(offer.name, sizeof(offer.name));
    printable(offer.display, sizeof(offer.display));
    Title mine = { .id = offer.application_id };
    title_info(&mine);
    title_versions(&mine);
    if (from_pc && mine.named) /* this console's own name for the game */
        snprintf(offer.name, sizeof(offer.name), "%s", mine.name);
    banner("RECEIVE", &offer);
    for (u32 i = 0; i < offer.key_count; i++) {
        if (offer.keys[i].type != NcmContentMetaType_Patch ||
            offer.keys[i].id != (offer.application_id | 0x800)) {
            msg(M_ERR, "that is not a plain game update, stopping");
            close(info);
            return;
        }
    }
    if (from_pc && !mine.installed && !has_record(offer.application_id)) {
        /* Updates only, for games this console has: never a whole game from a file. */
        msg(M_ERR, "this console doesn't know this game (not installed, and its cartridge");
        msg(M_PLAIN, "was never used here). ShareBridge only installs updates for games you have.");
        close(info);
        return;
    }

    NsRequestServerStopper stopper;
    Result src = nsGetRequestServerStopper(&stopper);
    lrc("GetRequestServerStopper", src);
    bool stopper_ok = R_SUCCEEDED(src);

    char v[40];
    if (mine.update_version) {
        version_text(v, mine.update_version);
        msg(M_PLAIN, "This console has:  update %s  " C_GRAY "%s" C_RESET, mine.display, v);
    } else {
        msg(M_PLAIN, "This console has:  no update for this game");
    }
    if (mine.update_version >= offer.update_version)
        msg(M_WARN, "that is not older than the update on offer");

    static NsApplicationDeliveryInfo here[MAX_RECORDS];
    s32 nhere = 0;
    Result rc = nsGetApplicationDeliveryInfo(here, MAX_RECORDS, offer.application_id, 0, &nhere);
    lrc("local GetApplicationDeliveryInfo", rc);
    if (from_pc) {
        /* no system-signed share records from a PC: nothing to pre-check */
    } else if (R_SUCCEEDED(rc) && nhere > 0) {
        bool can = false;
        rc = nsCanDeliverApplication(offer.records, offer.record_count, here, nhere, &can);
        lrc("CanDeliverApplication(sender, here)", rc);
        /* Informational only: on these firmwares it answers 2016-0830 even for
           transfers that then work, and nothing below depends on it. */
        if (R_FAILED(rc))
            msg(M_PLAIN, C_GRAY "System pre-check:  %04u-%04u (normal here, not needed)" C_RESET,
                2000 + R_MODULE(rc), R_DESCRIPTION(rc));
        else
            msg(M_PLAIN, C_GRAY "System pre-check:  %s" C_RESET, can ? "OK" : "says no (not needed)");
    } else {
        msg(M_ERR, "Is the game installed on this console? (rc=0x%08x)", rc);
    }
    /* Switch 1 <-> Switch 2 for a game with a separate Switch 2 version: the
       consoles' own update sharing refuses these. Warn; the user decides. */
    bool here_checked = false;
    bool here_marked = has_switch2_mark(offer.application_id, &here_checked);
    bool cross = offer.platform && offer.platform != PLATFORM_ID;
    bool marked = (offer.flags & OFFER_MARKED) || here_marked;
    lg("from %s (flags 0x%02x), here %s: cross-generation %d, Switch 2 mark %d (here: %d, checked %d)",
       platform_name(offer.platform), offer.flags, platform_name(PLATFORM_ID), cross, marked,
       here_marked, here_checked);
    if (from_pc)
        msg(M_PLAIN, "Sent from:         a PC (an update file made for a %s)", platform_name(offer.platform));
    else if (offer.platform)
        msg(M_PLAIN, "Sent from a:       %s", platform_name(offer.platform));
    if (offer.platform == 2 && PLATFORM_ID == 1) {
        /* Switch 2 format files (NHR0) mean nothing to a Switch 1 */
        msg(M_ERR, "This is a Switch 2 update: a Switch 1 can't install it.");
        goto done;
    }
    if (from_pc && cross && !marked && !(offer.flags & OFFER_MARK_CHECKED)) {
        msg(M_PLAIN, C_GRAY "A Switch 1 update. The PC couldn't check whether this game also has a" C_RESET);
        msg(M_PLAIN, C_GRAY "Switch 2 version (that needs prod.keys there); if it does, use that one." C_RESET);
    }
    printf("\n");
    if (cross && marked) {
        printf("  " C_YELLOW "!! CAREFUL: %s -> %s, AND THIS GAME HAS A SEPARATE SWITCH 2 VERSION" C_RESET "\n",
               platform_name(offer.platform), platform_name(PLATFORM_ID));
        rule();
        printf("  Nintendo doesn't let the consoles share updates for this game between a\n");
        printf("  Switch 1 and a Switch 2: their own \"Match Version\" stops with error\n");
        printf("  2211-0520. We don't know exactly why Nintendo does this. The transfer may\n");
        printf("  fail, or this console may end up with an update that wasn't made for it\n");
        printf("  (the game could then misbehave or not start until it's updated online).\n");
        printf("  " C_YELLOW "Not recommended." C_RESET "\n");
        rule();
        printf("  ");
        keys("(B) cancel (recommended)          (X) receive it anyway\n");
        consoleUpdate(NULL);
        lg("cross-generation warning shown");
        bool go_on = false;
        for (;;) {
            if (!appletMainLoop()) break;
            u64 k = buttons();
            if (k & HidNpadButton_X) { go_on = true; break; }
            if (k & HidNpadButton_B) break;
            svcSleepThread(16000000);
        }
        if (!go_on) {
            msg(M_PLAIN, "cancelled");
            goto done;
        }
        msg(M_WARN, "receiving anyway, as asked");
    } else {
        msg(M_PLAIN, "(A) receive and install this update     (B) cancel");
        if (!wait_a_or_b()) goto done;
    }

    char ready = 'R', go = 0;
    msg(M_STEP, "asking the sender to start ...");
    if (!send_all(info, &ready, 1) || !wait_readable(info, "sender start") ||
        !recv_all(info, &go, 1) || go != 'G') {
        msg(M_ERR, "the sender could not start (%c). See the sender's screen.", go ? go : '?');
        goto done;
    }

    /* DIRECT: our system connects to the sender's system. RELAY: our system
       connects to the relay itself (the Switch 1 and some Switch 2s cap
       connections to their own address at 40 KiB/s, so 0.3-0.6's way through
       this app could crawl); this app only keeps the status link. */
    u32 target = sender;
    u16 target_port = CONTENT_PORT;
    SbLink *link = NULL;
    if (g_mode == MODE_RELAY) {
        link = open_link('R', offer.token);
        if (!link) goto done;
        sb_link_request_direct(link);
        u64 until = sb_now_ms() + 5000;
        while (!link->direct_ok && !link->fatal && sb_now_ms() < until) sb_link_pump(link, 50);
        if (!link->direct_ok || !sb_resolve(g_peer, RELAY_PORT, &target, &target_port)) {
            msg(M_ERR, "the relay didn't take this console's transfer. Is it relay_server.py 1.0?");
            close_link(link, true, RESULT_CANCELLED);
            goto done;
        }
        lg("this console's system connects to the relay directly");
    }
    AsyncResult a;
    rc = request_receive(&a, target, target_port, offer.application_id, offer.keys,
                         (s32)offer.key_count);
    lrc("RequestReceiveApplication", rc);
    if (R_FAILED(rc)) {
        result_line("system receive request", rc);
        close_link(link, true, rc);
        goto done;
    }
    rc = run_transfer(&a, &offer, false, link);
    result_line("receive", rc);
    close_link(link, true, rc);
    if (R_SUCCEEDED(rc)) {
        rc = nsCommitReceiveApplication(offer.application_id);
        lrc("CommitReceiveApplication", rc);
        result_line("install", rc);
        if (R_SUCCEEDED(rc)) {
            SbPatchAdjustInfo adj = {0};
            Result prc = sb_adjust_patch_system_version(offer.application_id, offer.keys,
                                                        offer.key_count, &adj);
            lrc("AdjustPatchSystemVersion", prc);
            if (R_FAILED(prc)) {
                msg(M_WARN, "Firmware requirement check failed (0x%08x). See log.", prc);
            } else if (adj.lowered) {
                char from_s[24], to_s[24];
                sb_format_sysver(from_s, sizeof(from_s), adj.max_original_sysver);
                sb_format_sysver(to_s, sizeof(to_s), adj.installed_sysver);
                msg(M_OK, "Firmware requirement lowered (%s -> %s) on %u record(s)",
                    from_s, to_s, adj.lowered);
            } else {
                msg(M_OK, "Firmware requirement OK (no lowering needed)");
            }

            bool launch_reset = false;
            u32 prev_launch_req = 0;
            Result lvrc = sb_maybe_reset_launch_version(offer.application_id,
                                                        mine.update_version,
                                                        offer.update_version,
                                                        &launch_reset,
                                                        &prev_launch_req);
            lrc("MaybeResetLaunchVersion", lvrc);
            if (R_FAILED(lvrc)) {
                msg(M_WARN, "Launch version reset failed (0x%08x). See log.", lvrc);
            } else if (launch_reset) {
                msg(M_OK, "Launch version requirement reset (downgrade allowed)");
            }

            msg(M_OK, C_GREEN "Installed :D" C_RESET);
            support_note();
        }
    } else {
        msg(M_WARN, "To try again: restart this console first (a stopped transfer can keep");
        msg(M_PLAIN, "the system's only transfer slot busy until a restart).");
    }
    asyncResultClose(&a);
done:
    if (stopper_ok) nsRequestServerStopperClose(&stopper);
    close(info);
}

/* =================================================== LOWER INSTALLED */

static void do_lower_installed(void) {
    list_titles("LOWER VERSION");
    if (!g_title_count) {
        msg(M_ERR, "No games found (see the log).");
        return;
    }
    int sel = choose_title("LOWER VERSION: choose a game",
                           "(A) lower firmware & launch version", false);
    if (sel < 0) return;
    const Title *t = &g_titles[sel];

    header("LOWER VERSION");
    char v[40];
    version_text(v, t->update_version);
    printf("  " C_GRAY "GAME    " C_RESET C_WHITE "%.68s" C_RESET "\n", t->name);
    printf("  " C_GRAY "UPDATE  " C_RESET "%s  " C_GRAY "%s   %016lX" C_RESET "\n",
           t->display[0] ? t->display : "none", v, t->id);
    rule();
    printf("\n");
    consoleUpdate(NULL);
    lg("[LOWER] %s %016lX update=%u", t->name, t->id, t->update_version);

    if (t->update_version) {
        SbPatchAdjustInfo adj = {0};
        Result prc = sb_adjust_installed_patches(t->id, &adj);
        lrc("AdjustInstalledPatches", prc);
        if (R_FAILED(prc)) {
            msg(M_ERR, "Firmware requirement lowering failed (0x%08x). See log.", prc);
        } else if (adj.lowered) {
            char from_s[24], to_s[24];
            sb_format_sysver(from_s, sizeof(from_s), adj.max_original_sysver);
            sb_format_sysver(to_s, sizeof(to_s), adj.installed_sysver);
            msg(M_OK, "Firmware requirement lowered (%s -> %s) on %u of %u patch record(s)",
                from_s, to_s, adj.lowered, adj.checked);
        } else {
            char req_s[24], inst_s[24];
            sb_format_sysver(req_s, sizeof(req_s), adj.max_original_sysver);
            sb_format_sysver(inst_s, sizeof(inst_s), adj.installed_sysver);
            msg(M_OK, "Firmware requirement already OK (patch needs %s, console is %s)",
                req_s, inst_s);
        }
    } else {
        msg(M_PLAIN, "No installed patch record (skipping NCM firmware check)");
    }

    Result lvrc = sb_reset_launch_version(t->id);
    lrc("ResetLaunchVersion", lvrc);
    if (R_FAILED(lvrc)) {
        msg(M_WARN, "Launch version reset failed (0x%08x). See log.", lvrc);
    } else {
        msg(M_OK, "Launch version requirement reset to 0");
    }
}

/* ================================================================== main */

/* "   Label         value ...                      (K) action" */
static void setting(const char *label, const char *color, const char *value, const char *action) {
    printf("   " C_GRAY "%-13s " C_RESET "%s%-46.46s" C_RESET "  ", label, color, value);
    keys(action);
    printf("\n");
}

static void main_screen(void) {
    char me[20];
    ip_text(me, local_ip());
    header("share game updates");

    section("CONNECTION");
    if (g_mode == MODE_RELAY) {
        setting("Mode", C_WHITE, "RELAY   far away, both connect to a relay", "(L) change");
        setting("Relay", g_peer[0] ? C_WHITE : C_YELLOW, g_peer[0] ? g_peer : "(not set)", "(R) edit");
        setting("Room code", C_WHITE, g_room, "(ZR) edit");
    } else {
        setting("Mode", C_WHITE, "DIRECT  same network", "(L) change");
        setting("Sender's IP", g_peer[0] ? C_WHITE : C_YELLOW, g_peer[0] ? g_peer : "(not set)", "(R) edit");
        printf("   " C_GRAY "%-13s only the receiver needs the sender's IP" C_RESET "\n", "");
    }
    setting("This console", C_RESET, me, "");

    section("WHAT TO DO");
    printf("   "); keys("(X)  SEND an update from this console\n");
    printf("   "); keys("(Y)  RECEIVE an update on this console (from a console or a PC)\n");
    printf("   "); keys("(ZL) LOWER firmware / launch requirement for an installed update\n");
    printf("   "); keys("(+)  quit\n");

    printf("\n\n  " C_GRAY "Use ShareBridge 1.0 on both consoles and on the PC." C_RESET "\n");
    printf("  " C_GRAY "RECEIVE automatically lowers required firmware (NCM) & launch version." C_RESET "\n");
    printf("  " C_GRAY "Log: " APP_DIR "/log.txt" C_RESET "\n");
    consoleUpdate(NULL);
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    padInitializeDefault(&g_pad);
    mkdir("sdmc:/switch", 0777);
    mkdir(APP_DIR, 0777);
    g_log = fopen(APP_DIR "/log.txt", "a");
    lg("==== ShareBridge " VERSION " (" PLATFORM ") HOS %u.%u.%u", HOSVER_MAJOR(hosversionGet()),
       HOSVER_MINOR(hosversionGet()), HOSVER_MICRO(hosversionGet()));
    load_config();
#ifdef __SWITCH2__
    kaihen_sm_init();
#endif
    lrc("nsInitialize", nsInitialize());
    appletHook(&g_hook, on_applet, NULL);
    lrc("resume message", appletSetRestartMessageEnabled(true));
    net_init();
    local_ip();
    lg("main screen");

    for (;;) {
        main_screen();
        u64 k = 0;
        while (appletMainLoop() && !(k = buttons())) svcSleepThread(16000000);
        if (!appletMainLoop() || (k & HidNpadButton_Plus)) break;
        if (k & HidNpadButton_L) {
            g_mode = g_mode == MODE_RELAY ? MODE_DIRECT : MODE_RELAY;
            save_config();
            continue;
        }
        if (k & HidNpadButton_R) {
            if (g_mode == MODE_DIRECT)
                keyboard("Sender's IP", "e.g. 192.168.1.20", g_peer, sizeof(g_peer), false);
            else
                keyboard("Relay address", "host:port, as the relay printed it", g_peer,
                         sizeof(g_peer), false);
            continue;
        }
        if (k & HidNpadButton_ZR) {
            if (g_mode == MODE_RELAY)
                keyboard("Room code", "the same number on both consoles", g_room, sizeof(g_room), true);
            continue;
        }
        if (!(k & (HidNpadButton_X | HidNpadButton_Y | HidNpadButton_ZL))) continue;
        keep_awake(true);
        if (k & HidNpadButton_X) do_send();
        else if (k & HidNpadButton_Y) do_receive();
        else do_lower_installed();
        keep_awake(false);
        printf("\n");
        msg(M_PLAIN, C_GRAY "Press any button to go back." C_RESET);
        while (appletMainLoop() && !buttons()) svcSleepThread(16000000);
    }
    socketExit();
    nsExit();
#ifdef __SWITCH2__
    kaihen_sm_exit();
#endif
    if (g_log) fclose(g_log);
    consoleExit(NULL);
    return 0;
}
