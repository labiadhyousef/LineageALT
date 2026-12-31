/*
 * hl_guest_heartbeat — fail-safe guest heartbeat for hl_wd.
 *
 * Writes a timestamp to the shared heartbeat file every interval. It exits if
 * the write fails (so the host supervisor sees a stale heartbeat and recovers)
 * and if its parent (the guest init script) dies. It never writes kernel
 * watchdog controls and never touches /proc/hangdetect.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <stdint.h>

static const char *g_heartbeat_file;
static int g_parent_pid = 0;
static int g_interval_ms = 10000;

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int write_heartbeat(void) {
    char buf[160];
    int n = snprintf(buf, sizeof(buf), "%llu %u\n",
                     (unsigned long long)now_ms(), (unsigned)getpid());
    if (n <= 0) return -1;
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_heartbeat_file);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    int off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, (size_t)(n - off));
        if (w < 0) { if (errno == EINTR) continue; close(fd); return -1; }
        off += (int)w;
    }
    if (close(fd) != 0) return -1;
    if (rename(tmp, g_heartbeat_file) != 0) return -1;
    return 0;
}

static void on_signal(int sig) {
    (void)sig;
    _exit(0);
}

static void usage(void) {
    fprintf(stderr,
            "usage: hl_guest_heartbeat --heartbeat-file F "
            "[--parent-pid PID] [--interval-ms MS]\n");
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--heartbeat-file") && i + 1 < argc) g_heartbeat_file = argv[++i];
        else if (!strcmp(argv[i], "--parent-pid") && i + 1 < argc) g_parent_pid = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--interval-ms") && i + 1 < argc) g_interval_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { usage(); return 0; }
        else {
            fprintf(stderr, "hl_guest_heartbeat: unknown/incomplete argument: %s\n", argv[i]);
            usage();
            return 2;
        }
    }
    if (!g_heartbeat_file || !*g_heartbeat_file) {
        fprintf(stderr, "hl_guest_heartbeat: --heartbeat-file is required\n");
        return 2;
    }
    if (g_interval_ms < 500) g_interval_ms = 500;

    prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (g_parent_pid > 0 && getppid() != g_parent_pid) _exit(0);

    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    for (;;) {
        if (g_parent_pid > 0 && getppid() != g_parent_pid) _exit(0);
        if (write_heartbeat() != 0) _exit(1);
        struct timespec ts;
        ts.tv_sec = g_interval_ms / 1000;
        ts.tv_nsec = (long)(g_interval_ms % 1000) * 1000000L;
        while (nanosleep(&ts, &ts) == -1 && errno == EINTR) { }
    }
}