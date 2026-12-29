/*
 * coreburnd -- Fenwick Systems legacy field-logging daemon, god
 * tier. Every mitigation this ladder has: NX, canary, PIE, ASLR (the
 * platform default throughout -- nothing here ever disabled it),
 * FORTIFY_SOURCE, and full RELRO. The bug chains two primitives this
 * ladder has already built separately: a format-string READ (tiers
 * 3/4's technique) supplies BOTH leaks a tcache-poisoning WRITE
 * (tier 7's technique) needs, instead of an honest LEAK/STAT command
 * handing them over for free.
 *
 * NOTE <len>\n<data> passes attacker bytes straight to dprintf() with
 * no arguments -- the same bug as tiers 3 and 4. Two locals are
 * planted immediately before that call: `dispatch_leak` (the current
 * value of `g_dispatch`, a PIE-relative code pointer) and
 * `heap_leak` (slot 0's own heap address, if allocated). Scanning
 * %N$p finds both.
 *
 * ALLOC/FREE/WRITE manage the same heap "note" slots as tier 7, with
 * the same bug: WRITE never checks whether a slot was already FREEd,
 * so writing into one corrupts glibc's tcache bookkeeping directly.
 * Forge the safe-linking-encoded `next` field (using `heap_leak` for
 * the XOR mask) to point at `g_dispatch` (using `dispatch_leak` to
 * compute its address), and the second same-size ALLOC after that
 * lands on `g_dispatch` itself.
 *
 * FORTIFY_SOURCE hardens libc calls with compile-time-known buffer
 * sizes against overflow -- it has nothing to say about a format
 * string with no arguments, or about what's sitting in freed heap
 * memory. Full RELRO locks the GOT; the write never goes near it.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7608
#define MAX_NOTES 4
#define NOTE_MIN 24
#define NOTE_MAX 120

static const char *DEBUG_BUILD_TAG = "DBG_BUILD=HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "coreburn-god-allhardened";
static char FLAG_PREFIX[16] = "HLC";

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "%s{%.10s}", FLAG_PREFIX, hex);
}

static void send_line(int fd, const char *s) { write(fd, s, strlen(s)); }

static ssize_t read_until(int fd, char *out, size_t cap, char stop) {
    size_t i = 0;
    while (i + 1 < cap) {
        ssize_t n = read(fd, out + i, 1);
        if (n <= 0) return -1;
        i++;
        if (out[i - 1] == stop) break;
    }
    out[i] = '\0';
    return (ssize_t)i;
}

static int readn(int fd, char *out, size_t want) {
    size_t got = 0;
    while (got < want) {
        ssize_t n = read(fd, out + got, want - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static void default_dispatch(int fd) {
    send_line(fd, "no special action configured.\n");
}

/* Set once, early in handle_client, before any heap poisoning starts --
 * win_shell must never call hlc_flag()/HMAC() itself (that call mallocs
 * its own scratch state, which would pop the already-corrupted tcache
 * entry and abort -- the exact bug found and fixed in the legendary
 * tier). */
static char g_flag4[64];

static void win_shell(int fd) {
    char msg[256];
    int ml = snprintf(msg, sizeof(msg),
        "WIN: g_dispatch hijacked via a format-string leak + tcache poisoning. Flag 4: %s\n"
        "Spawning a shell on this connection...\n", g_flag4);
    write(fd, msg, ml);
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "/bin/sh -i <&%d >&%d 2>&%d", fd, fd, fd);
    system(cmd);
    close(fd);
    _exit(0);
}

/* Full RELRO protects the GOT, not ordinary .data -- the actual
 * target here. 16-byte aligned so a forged tcache chunk landing here
 * passes glibc's own alignment check on the popped pointer. volatile
 * so -O2 can't constant-propagate every call through it down to a
 * direct call to default_dispatch and delete the storage entirely --
 * confirmed happening via `nm` showing no g_dispatch symbol at all
 * without this. */
static void (*volatile g_dispatch)(int) __attribute__((aligned(16))) = default_dispatch;

/* Never called directly -- forged into g_dispatch instead. Referenced
 * here (unreachable) only so the linker keeps it at a discoverable
 * symbol/address. */
static void (*keep_win_shell_symbol)(int) __attribute__((used)) = win_shell;

static void handle_client(int fd) {
    char *notes[MAX_NOTES] = {0};
    unsigned int note_sizes[MAX_NOTES] = {0};
    int note_freed[MAX_NOTES] = {0};
    int checkpoint_awarded = 0;

    /* Precompute every flag this connection could ever need, up front --
     * see win_shell()'s own comment for why. */
    char f1[64], f3[64];
    hlc_flag(1, f1, sizeof(f1));
    hlc_flag(3, f3, sizeof(f3));
    hlc_flag(4, g_flag4, sizeof(g_flag4));

    char banner[896];
    snprintf(banner, sizeof(banner),
        "=== FENWICK SYSTEMS coreburnd (god/allhardened build) ===\n"
        "Recon flag: %s\n"
        "NX + canary + PIE + FORTIFY + full RELRO on this build. Challenge\n"
        "binary: GET /coreburnd on the file port.\n"
        "Commands: HELP, ALLOC <idx> <size>, WRITE <idx> <len>\\n<data>,\n"
        "FREE <idx>, NOTE <len>\\n<data>, PROVE <hex>, DISPATCH\n",
        f1);
    send_line(fd, banner);

    char line[128];
    for (;;) {
        ssize_t n = read_until(fd, line, sizeof(line), '\n');
        if (n <= 0) break;
        while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = '\0';

        if (strncmp(line, "HELP", 4) == 0) {
            send_line(fd, "ALLOC <idx 0..3> <size 24..120> -- allocate a note.\n"
                          "WRITE <idx> <len>\\n<data> -- write up to that note's own size.\n"
                          "FREE <idx> -- release it. NOTE <len>\\n<data> -- logged verbatim.\n"
                          "PROVE <hex> -- checkpoint. DISPATCH -- call g_dispatch.\n");
        } else if (strncmp(line, "ALLOC ", 6) == 0) {
            unsigned int idx = 0, size = 0;
            if (sscanf(line + 6, "%u %u", &idx, &size) != 2 ||
                idx >= MAX_NOTES || size < NOTE_MIN || size > NOTE_MAX) {
                send_line(fd, "ERR usage: ALLOC <idx 0..3> <size 24..120>\n");
                continue;
            }
            if (notes[idx] != NULL && !note_freed[idx]) {
                send_line(fd, "ERR slot in use\n");
                continue;
            }
            notes[idx] = malloc(size);
            note_sizes[idx] = size;
            note_freed[idx] = 0;
            send_line(fd, "ok\n");
        } else if (strncmp(line, "WRITE ", 6) == 0) {
            unsigned int idx = 0, len = 0;
            if (sscanf(line + 6, "%u %u", &idx, &len) != 2 || idx >= MAX_NOTES) {
                send_line(fd, "ERR usage: WRITE <idx> <len>\\n<data>\n");
                continue;
            }
            if (notes[idx] == NULL || len == 0 || len > note_sizes[idx]) {
                send_line(fd, "ERR bad write\n");
                continue;
            }
            char buf[NOTE_MAX];
            if (readn(fd, buf, len) < 0) break;
            /* VULN: no check against note_freed[idx] -- a freed slot's
             * memory is still writable through its own tracked pointer. */
            memcpy(notes[idx], buf, len);
            send_line(fd, "ok\n");
        } else if (strncmp(line, "FREE ", 5) == 0) {
            unsigned int idx = 0;
            if (sscanf(line + 5, "%u", &idx) != 1 || idx >= MAX_NOTES) {
                send_line(fd, "ERR usage: FREE <idx>\n");
                continue;
            }
            if (notes[idx] == NULL || note_freed[idx]) {
                send_line(fd, "ERR nothing to free\n");
                continue;
            }
            free(notes[idx]);
            note_freed[idx] = 1;
            send_line(fd, "ok\n");
        } else if (strncmp(line, "NOTE ", 5) == 0) {
            unsigned int len = 0;
            char notebuf[896];
            if (sscanf(line + 5, "%u", &len) != 1 || len == 0 || len >= sizeof(notebuf)) {
                send_line(fd, "ERR usage: NOTE <len>\\n<data>\n");
                continue;
            }
            if (readn(fd, notebuf, len) < 0) break;
            notebuf[len] = '\0';
            /* A real array, not a bare local -- guarantees these two
             * values get an actual addressable stack slot (adjacent to
             * each other) instead of possibly staying register-resident
             * and unreachable through the scan below, the way two plain
             * `volatile void *` locals turned out to be in testing. */
            volatile void *leak_slot[2];
#ifdef COREBURN_DEBUG_SENTINEL
            leak_slot[0] = (void *)0x4141414141414141ULL;
            leak_slot[1] = (void *)0x4242424242424242ULL;
#else
            leak_slot[0] = (void *)g_dispatch;
            leak_slot[1] = notes[0];
#endif
            dprintf(fd, notebuf); /* VULN: attacker data used directly as a
                                      format string, with no arguments supplied */
        } else if (strncmp(line, "PROVE ", 6) == 0) {
            unsigned long long submitted = strtoull(line + 6, NULL, 16);
            unsigned long long actual = (unsigned long long)(uintptr_t)(void *)g_dispatch;
            if (!checkpoint_awarded && submitted == actual) {
                checkpoint_awarded = 1;
                char msg[128];
                snprintf(msg, sizeof(msg), "CHECKPOINT: g_dispatch leak confirmed. Flag 3: %s\n", f3);
                send_line(fd, msg);
            } else {
                send_line(fd, "ERR incorrect\n");
            }
        } else if (strncmp(line, "DISPATCH", 8) == 0) {
            g_dispatch(fd); /* VULN: called through unconditionally */
        } else {
            send_line(fd, "ERR unknown command\n");
        }
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    const char *prefix = getenv("FLAG_PREFIX");
    if (prefix) snprintf(FLAG_PREFIX, sizeof(FLAG_PREFIX), "%s", prefix);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "coreburnd listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
